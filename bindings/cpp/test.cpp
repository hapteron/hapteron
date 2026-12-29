// The same tests as in the other languages. Compile it together with the C library: see bindings/test.sh. With
// HAPTEROND and HAPTERON, the paths of the two programs, it also tests keys in another process.
#include "hapteron.hpp"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <random>
#include <thread>
#ifndef _WIN32
#include <csignal>
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

using namespace hapteron;

#define CHECK(x) do { if (!(x)) { std::fprintf(stderr, "line %d: %s\n", __LINE__, #x); std::exit(1); } } while (0)

template <class Call> static void refuses(const char *why, Call call, int line) {
    try {
        call();
    } catch (const std::exception &e) {
        if (std::string(why) != e.what()) {
            std::fprintf(stderr, "line %d: %s\n", line, e.what());
            std::exit(1);
        }
        return;
    }
    std::fprintf(stderr, "line %d: this was not refused\n", line);
    std::exit(1);
}
#define REFUSES(why, ...) refuses(why, [&] { __VA_ARGS__; }, __LINE__)

static const char *const ARGUMENT = "an argument is missing or wrong", *const NOT_NOW = "too early or too late";

static place at_100(std::int32_t hash = HPT_SHA_256, const std::optional<std::string> &store = {}) {
    place p("test", hash, store);
    p.set_time(100);
    return p;
}
static std::shared_ptr<key> new_key(std::int32_t algorithm) { return std::make_shared<key>(key::generate(algorithm)); }

// A signer whose key the library never sees: here, another process or a security module would sign the digest.
class elsewhere final : public signer {
    key key_;
    bytes authority_;

public:
    mutable std::vector<int> signed_;
    bool broken = false;
    explicit elsewhere(std::int32_t algorithm) : key_(key::generate(algorithm)) {
        authority_ = authority_of(algorithm, {key_.authority().data() + 5, key_.authority().size() - 5});
    }
    const bytes &authority() const override { return authority_; }
    bytes prove(const place &place, std::uint8_t kind, view content) const override {
        if (broken) throw std::runtime_error("the security module does not answer");
        signed_.push_back(kind);
        CHECK(place.digest(kind, content).size() == 32);
        bytes proof = key_.prove(place, kind, content);
        return proof_of({proof.data() + 1, proof.size() - 1});
    }
};

static void keys() {
    place p = at_100(), another("elsewhere");
    for (auto algorithm : {HPT_ML_DSA_44, HPT_ML_DSA_65, HPT_ML_DSA_87, HPT_ED25519, HPT_P256}) {
        REFUSES("not a key for this algorithm", key(algorithm, "x"));
        bytes secret = key::new_private(algorithm);
        key k(algorithm, secret);
        CHECK(k.authority() == key(algorithm, secret).authority());
        CHECK(view(secret) != key::new_private(algorithm));
        bytes proof = k.prove(p, HPT_MESSAGE, "x");
        p.verify(k.authority(), HPT_MESSAGE, "x", proof);
        REFUSES("invalid signature", p.verify(k.authority(), HPT_MESSAGE, "y", proof));
        REFUSES("invalid signature", p.verify(k.authority(), HPT_OPEN, "x", proof));
        REFUSES("invalid signature", another.verify(k.authority(), HPT_MESSAGE, "x", proof));
        REFUSES("unknown algorithm", place("test").without(algorithm).verify(k.authority(), HPT_MESSAGE, "x", proof));
    }
    REFUSES("unknown algorithm", key(1, "x"));
    REFUSES("a file or a socket cannot be used", key::open("/nowhere/at/all"));
    try {
        key(1, "x");
    } catch (const refused &e) {
        CHECK(e.code() == HPT_R_UNKNOWN_MODULE);
    }
}

// An algorithm that the library does not have. This one is good for nothing but tests: anybody can sign.
static void an_algorithm_from_outside() {
    const std::int32_t toy = -70999;
    auto sign = [](view key, view digest) {
        bytes s = digest.copy();
        for (std::size_t i = 0; i < s.size(); i++) s[i] ^= key.data()[i % key.size()];
        return s;
    };
    int asked = 0;
    place p("test"), plain("test");
    p.with_signature(toy, [&](view key, view digest, view signature) {
        asked++;
        return view(sign(key, digest)) == signature;
    });
    bytes who = authority_of(toy, "key"), proof = proof_of(sign("key", p.digest(HPT_MESSAGE, "x")));
    p.verify(who, HPT_MESSAGE, "x", proof);
    REFUSES("invalid signature", p.verify(who, HPT_MESSAGE, "y", proof));
    REFUSES("unknown algorithm", plain.verify(who, HPT_MESSAGE, "x", proof));
    CHECK(asked == 2);
    plain.with_signature(toy, [](view, view, view) -> bool { throw std::runtime_error("out of order"); });
    REFUSES("invalid signature", plain.verify(who, HPT_MESSAGE, "x", proof));
}

static void one_signature_for_many() {
    place p = at_100();
    elsewhere outside(HPT_ML_DSA_65);
    key plain = key::generate(HPT_ML_DSA_65), shared = key::shared(p, key::generate(HPT_ML_DSA_65));
    std::vector<std::string> texts;
    for (int i = 0; i < 1000; i++) texts.push_back(std::to_string(i));
    std::vector<view> contents(texts.begin(), texts.end());
    for (const signer *s : std::initializer_list<const signer *>{&outside, &plain, &shared}) {
        auto proofs = prove_all(p, *s, HPT_MESSAGE, contents);
        CHECK(proofs.size() == contents.size());
        for (std::size_t i = 0; i < proofs.size(); i++) {
            CHECK(proofs[i].size() < 3310 + 330);
            p.verify(s->authority(), HPT_MESSAGE, contents[i], proofs[i]);
        }
    }
    CHECK(prove_all(p, outside, HPT_MESSAGE, {}).empty());
    CHECK(outside.signed_ == std::vector<int>{HPT_LIST});
    REFUSES("the signer works for another place", shared.prove(place("elsewhere"), HPT_MESSAGE, "x"));

    std::vector<std::thread> threads;
    for (int t = 0; t < 16; t++)
        threads.emplace_back([&, t] {
            for (int i = 0; i < 20; i++) {
                std::string content = std::to_string(t) + " " + std::to_string(i);
                p.verify(shared.authority(), HPT_MESSAGE, content, shared.prove(p, HPT_MESSAGE, content));
            }
        });
    for (auto &t : threads) t.join();
}

static void groups() {
    place p = at_100();
    auto main = new_key(HPT_ML_DSA_65), other = new_key(HPT_ED25519);
    group both(2, {main, other}), any(1, {main->authority(), other});
    CHECK(both.authority() == threshold(2, {main->authority(), other->authority()}));
    CHECK(p.id(both.authority()).size() == 32);
    p.verify(both.authority(), HPT_MESSAGE, "x", both.prove(p, HPT_MESSAGE, "x"));
    p.verify(any.authority(), HPT_MESSAGE, "x", any.prove(p, HPT_MESSAGE, "x"));
    REFUSES("too few members took part", p.verify(both.authority(), HPT_MESSAGE, "x", any.prove(p, HPT_MESSAGE, "x")));
}

static void grants() {
    place p = at_100();
    auto main = new_key(HPT_ML_DSA_65), other = new_key(HPT_ED25519);
    auto worker = std::make_shared<limited>(p, HPT_MESSAGE, other);
    bytes g = make_grant(p, *main, worker->authority(), 50, 150);
    grant says = grant::read(g);
    CHECK(says.grantor == main->authority() && says.grantee == worker->authority());
    CHECK(says.since == 50 && says.until == 150 && says.epoch == 0);
    CHECK(header::read(g)->type == HPT_FRAME_GRANT && header::read(g)->length == g.size());
    granted shown(g, worker), brief(g, worker, true);
    auto verify = [&](const signer &s, std::uint8_t kind = HPT_MESSAGE) {
        p.verify(main->authority(), kind, "x", s.prove(p, kind, "x"));
    };
    verify(shown);
    REFUSES("outside a restriction", verify(shown, HPT_OPEN));
    REFUSES("not the key that was expected", granted(g, other));
    REFUSES("not recorded", verify(brief));
    p.record(g);
    verify(brief);
    // a proof that was made without knowing about the grant
    bytes finished = worker->prove(p, HPT_MESSAGE, "x"), proof = granted_proof(p, g, finished, true);
    p.verify(main->authority(), HPT_MESSAGE, "x", granted_proof(p, g, finished));
    CHECK(proof.size() < 200);

    for (std::uint64_t now : {50, 150}) {
        p.set_time(now);
        p.check_grant(g);
        p.verify(main->authority(), HPT_MESSAGE, "x", proof);
    }
    for (std::uint64_t now : {49, 151}) {
        p.set_time(now);
        REFUSES(NOT_NOW, p.check_grant(g));
        REFUSES(NOT_NOW, p.verify(main->authority(), HPT_MESSAGE, "x", proof));
    }
    p.set_time(100);
    REFUSES("opened by somebody else", revocation(p, *other, g));
    bytes end = revocation(p, *main, g), forged = end;
    CHECK(header::read(end)->type == HPT_FRAME_REVOCATION && revocation_author(end) == main->authority());
    REFUSES("malformed bytes", revocation_author(g));
    forged.back() ^= 1;
    REFUSES("invalid signature", p.revoke(forged));
    for (int i = 0; i < 2; i++) p.revoke(end);
    REFUSES("revoked", p.check_grant(g));
    REFUSES("revoked", p.record(g));
    REFUSES("revoked", verify(shown));
    REFUSES("revoked", verify(brief));
}

static void the_end_of_everything() {
    auto main = new_key(HPT_ML_DSA_65), other = new_key(HPT_ED25519);
    auto path = std::filesystem::temp_directory_path() / ("hapteron-cpp-" + std::to_string(std::random_device()()));
    place uninformed = at_100();
    std::optional<granted> before;
    for (int i = 0; i < 3; i++) {
        place p = at_100(HPT_SHA_256, path.string()), second = at_100(HPT_SHA_256, path.string());
        auto verify = [&](const place &where, const signer &s) {
            where.verify(main->authority(), HPT_MESSAGE, "x", s.prove(p, HPT_MESSAGE, "x"));
        };
        if (!before) {
            before.emplace(make_grant(p, *main, other->authority(), 0, 200), other);
            verify(p, *before);
            p.revoke(revocation_of_all(p, *main));
        }
        REFUSES("the author has ended all grants and streams of this epoch", verify(p, *before));
        bytes g = make_grant(p, *main, other->authority(), 0, 200);
        CHECK(grant::read(g).epoch == 1);
        granted after(g, other);
        std::this_thread::sleep_for(std::chrono::milliseconds(150));  // a place looks into the file ten times a second
        verify(second, after);
        REFUSES("the author has ended an epoch, and nobody told this place", verify(uninformed, after));
        verify(p, *main);  // a single message goes on to count
    }
    std::filesystem::remove(path);
    REFUSES("a file or a socket cannot be used", place("test", HPT_SHA_256, "/nowhere/at/all"));
}

static void who_signed() {
    place p = at_100();
    auto main = new_key(HPT_ML_DSA_65), other = new_key(HPT_ED25519), third = new_key(HPT_P256);
    auto both = std::make_shared<group>(group(2, {other, main->authority(), third}));
    granted signer(make_grant(p, *main, both->authority(), 0, 150), both);
    bytes digest = p.digest(HPT_MESSAGE, "x");
    signers one = p.verify_digest(main->authority(), digest, main->prove(p, HPT_MESSAGE, "x"));
    CHECK(one.keys == std::vector<bytes>{main->authority()} && one.until == UINT64_MAX);
    signers two = p.verify_digest(main->authority(), digest, signer.prove(p, HPT_MESSAGE, "x"));
    CHECK((two.keys == std::vector<bytes>{other->authority(), third->authority()}) && two.until == 150);
    bytes wrong = main->prove(p, HPT_MESSAGE, "y");
    REFUSES("invalid signature", p.verify_digest(main->authority(), digest, wrong));
}

static void a_content_in_pieces() {
    place p = at_100();
    key k = key::generate(HPT_ML_DSA_65);
    bytes content(100000);
    for (std::size_t i = 0; i < content.size(); i++) content[i] = std::uint8_t(i * i >> 7);
    digester d(p, HPT_MESSAGE);
    for (std::size_t i = 0; i < content.size(); i += 999)
        d.add({content.data() + i, std::min<std::size_t>(999, content.size() - i)});
    bytes digest = d.finish();
    CHECK(digest == p.digest(HPT_MESSAGE, content));
    p.verify(k.authority(), HPT_MESSAGE, content, k.prove_digest(digest));
    REFUSES(ARGUMENT, d.add("x"));
    REFUSES(ARGUMENT, d.finish());
    REFUSES(ARGUMENT, key::shared(p, std::move(k)).prove_digest(digest));
}

static terms from_to(std::uint64_t since, std::uint64_t until) {
    terms t;
    t.since = since, t.until = until;
    return t;
}

static void what_does_not_fit() {
    place p = at_100();
    key k = key::generate(HPT_ML_DSA_65);
    const auto early = std::uint64_t(-1);
    REFUSES(ARGUMENT, p.set_time(early));
    REFUSES(ARGUMENT, make_grant(p, k, "x", early, 200));
    REFUSES(ARGUMENT, make_grant(p, k, "x", 0, early));
    REFUSES(ARGUMENT, source(p, k, from_to(0, early)));
    REFUSES(ARGUMENT, source(p, k, from_to(early, 200)));
    REFUSES(ARGUMENT, invitation(p, &k, early));
    REFUSES(ARGUMENT, threshold(-1, {k.authority()}));
    REFUSES(ARGUMENT, threshold((std::uint64_t(1) << 32) + 1, {k.authority()}));
    REFUSES("an authority that anybody or nobody could satisfy", threshold(257, {k.authority()}));
    REFUSES("an authority that anybody or nobody could satisfy", group(257, {k.authority()}));
    REFUSES(NOT_NOW, make_grant(p, k, "x", 0, 99));
    REFUSES(NOT_NOW, source(p, k, from_to(0, 99)));
    REFUSES(NOT_NOW, invitation(p, &k, 99));
    CHECK(p.time() == 100);
    p.set_time(0);  // back to the clock
    const auto now = std::uint64_t(std::time(nullptr));
    CHECK(p.time() > now - 60 && p.time() < now + 60);
}

// The two ends of a stream that answers an invitation. Without a seal, there is no key.
struct ends {
    source from;
    reader to;
};
static ends open_stream(const place &p, const signer &author, std::int32_t seal, terms t = {}) {
    key me = key::generate(HPT_ED25519);
    std::vector<hpt_offer> offers;
    if (seal) offers = {{seal, HPT_X_WING}, {HPT_AES_256_GCM, HPT_ML_KEM_768}};
    invitation asked(p, &me, 200, offers);
    answer agreed(p, asked.frame());
    CHECK(agreed.reader() == me.authority());
    t.label = view("test").copy(), t.until = 200, t.introduce = true;
    source from(p, author, t, std::move(agreed));
    expect e;
    e.author_id = p.id(author.authority()), e.me = me.authority(), e.invitation = &asked, e.keep = 10;
    reader to(p, e, from.frame());
    CHECK(to.author() == author.authority() && to.stream() == from.stream() && view(to.label()) == "test");
    CHECK(to.signers() == std::vector<bytes>{author.authority()} && to.until() == 200 && from.until() == 200);
    bool encrypted = seal == HPT_AES_256_GCM || seal == HPT_CHACHA20_POLY1305;
    CHECK(to.encrypted() == encrypted && from.encrypted() == encrypted);
    return {std::move(from), std::move(to)};
}

static void in_order() {
    for (std::int32_t seal : {0, int(HPT_HMAC_SHA_256), int(HPT_AES_256_GCM)}) {
        place p = at_100();
        elsewhere author(HPT_ML_DSA_65);
        terms t;
        t.window = 50;
        ends s = open_stream(p, author, seal, t);
        for (int i = 0; i < 120; i++) {
            if (s.from.room() == 0) {
                author.broken = true;
                REFUSES("the security module does not answer", s.from.checkpoint(author));
                author.broken = false;
                auto frames = s.from.checkpoint(author);
                CHECK(frames.size() == 1 && s.to.take(frames[0]).kind == HPT_EVENT_CHECKPOINT);
                s.to.settle();
                CHECK(s.to.proven() == std::uint64_t(i));
            }
            std::string message = "message " + std::to_string(i);
            bytes frame = s.from.data(message), damaged = frame, again = frame;
            CHECK(frame.size() == message.size() + s.from.overhead());
            CHECK((view(frame).text().find(message) == std::string_view::npos) == (seal == HPT_AES_256_GCM));
            damaged.back() ^= 1;
            if (seal) REFUSES("invalid tag", s.to.take(damaged));
            event got = s.to.take(frame);
            CHECK(got.kind == (seal ? HPT_EVENT_MESSAGE : HPT_EVENT_UNPROVEN) && got.message == message);
            CHECK(got.position == std::uint64_t(i));
            REFUSES("already read", s.to.take(again));
        }
        bytes end = s.from.checkpoint(author, true)[0];
        auto head = header::read(end);
        CHECK(head && head->length == end.size() && head->type == HPT_FRAME_CHECKPOINT && head->last);
        CHECK(view(head->stream.data(), 8) == view(s.to.stream().data(), 8) && head->position == 100);
        s.to.take(end);
        CHECK(!s.to.ended());
        s.to.settle();
        CHECK(s.to.proven() == 120 && s.to.ended());

        bytes evidence = s.to.evidence(77);
        shown shown = p.check_evidence(author.authority(), "message 77", evidence);
        CHECK(shown.position == 77 && shown.stream == s.from.stream() && view(shown.label) == "test");
        REFUSES("invalid signature", p.check_evidence(author.authority(), "message 78", evidence));
        p.revoke(revocation(p, author, s.from.frame()));
        REFUSES("revoked", p.check_evidence(author.authority(), "message 77", evidence));
    }
}

static void any_order() {
    for (std::int32_t seal : {HPT_AES_256_GMAC, HPT_CHACHA20_POLY1305}) {
        place p = at_100();
        key author = key::generate(HPT_ML_DSA_65);
        terms t;
        t.order = HPT_ANY, t.window = 0;
        ends s = open_stream(p, author, seal, t);
        std::vector<bytes> frames;
        for (int i = 0; i < 40; i++) frames.push_back(s.from.data(std::to_string(i)));
        bytes first = frames[0], nothing;
        frames.push_back(s.from.end());
        std::shuffle(frames.begin(), frames.end(), std::random_device());
        int messages = 0, others = 0;
        for (auto &f : frames) {
            event got = s.to.take(f);
            if (got.kind != HPT_EVENT_MESSAGE) {
                CHECK(got.kind == HPT_EVENT_END && ++others == 1);
                continue;
            }
            messages++;
            CHECK(got.message == std::to_string(got.position));
        }
        CHECK(messages == 40 && s.to.ended());
        REFUSES("already read", s.to.take(first));
        REFUSES("malformed bytes", s.to.take(nothing));
        REFUSES("not possible with this kind of stream", s.from.checkpoint(author));
    }
}

static void any_order_for_everybody() {
    place p = at_100();
    key author = key::generate(HPT_ML_DSA_65);
    terms t;
    t.order = HPT_ANY, t.window = 50;
    ends s = open_stream(p, author, 0, t);
    for (int i = 0; i < 40; i++) s.from.add(std::to_string(i));
    auto frames = s.from.checkpoint(author);
    CHECK(frames.size() == 41);
    bytes checkpoint = frames[0], again = checkpoint, early = frames[1];
    frames.erase(frames.begin());
    REFUSES("no checkpoint covers this message", s.to.take(early));
    s.to.take(checkpoint);
    s.to.settle();
    std::shuffle(frames.begin(), frames.end(), std::random_device());
    frames.resize(20);
    for (auto &f : frames) {
        bytes copy = f;
        event got = s.to.take(copy);
        CHECK(got.kind == HPT_EVENT_MESSAGE && got.message == std::to_string(got.position));
        bytes evidence = s.to.evidence(got.position, f);
        CHECK(p.check_evidence(author.authority(), got.message, evidence).position == got.position);
    }
    REFUSES("already read", s.to.take(again));
    REFUSES("not possible with this kind of stream", s.from.data("x"));
}

static void a_checkpoint_of_somebody_else() {
    place p = at_100();
    key author = key::generate(HPT_ML_DSA_65), other = key::generate(HPT_ED25519);
    for (std::int32_t seal : {0, int(HPT_AES_256_GCM)}) {
        ends s = open_stream(p, author, seal);
        bytes frame = s.from.data("a");
        s.to.take(frame);
        REFUSES("invalid signature", s.from.checkpoint(other));
        s.from.cut();
        REFUSES("invalid signature", s.from.confirm(author.prove(p, HPT_MESSAGE, "x")));
        s.from.put_back();
        for (auto &f : s.from.checkpoint(author)) s.to.take(f);
        s.to.settle();
        CHECK(s.to.proven() == 1);
    }
}

static void a_stream_with_a_grant() {
    place p = at_100();
    auto main = new_key(HPT_ML_DSA_65), other = new_key(HPT_ED25519);
    source from(p, granted(make_grant(p, *main, other->authority(), 0, 150), other), from_to(0, 1000));
    expect e;
    e.author = main->authority();
    reader to(p, e, from.frame());
    CHECK(from.until() == 150 && to.until() == 150 && to.signers() == std::vector<bytes>{other->authority()});
    bytes one = from.data("a"), two = from.data("b");
    to.take(one);
    p.set_time(151);
    REFUSES(NOT_NOW, to.take(two));
}

static void frames_one_after_another() {
    place p = at_100();
    key author = key::generate(HPT_ML_DSA_65);
    ends s = open_stream(p, author, 0);
    std::vector<bytes> frames;
    for (int i = 0; i < 3; i++) frames.push_back(s.from.data(std::to_string(i)));
    bytes checkpoint = s.from.checkpoint(author)[0], arrived;
    frames.push_back(checkpoint);
    for (const auto &f : frames) arrived.insert(arrived.end(), f.begin(), f.end());
    std::size_t at = 0;
    for (std::uint8_t kind : {HPT_EVENT_UNPROVEN, HPT_EVENT_UNPROVEN, HPT_EVENT_UNPROVEN, HPT_EVENT_CHECKPOINT}) {
        std::size_t length = header::read({arrived.data() + at, arrived.size() - at})->length;
        CHECK(s.to.take(arrived.data() + at, length).kind == kind);
        at += length;
    }
    CHECK(at == arrived.size());

    const std::array<std::uint8_t, 8> nothing{};
    CHECK(!header::read({checkpoint.data(), 7}) && !header::read({}));
    auto head = header::read({checkpoint.data(), 8});
    CHECK(head->length == checkpoint.size() && head->type == HPT_FRAME_CHECKPOINT && !head->last);
    CHECK(head->stream == nothing && head->position == 0);
    REFUSES("malformed bytes", header::read("nothing of this kind"));
}

static void signing_somewhere_else() {
    place p = at_100();
    key author = key::generate(HPT_ML_DSA_65);
    ends s = open_stream(p, author, 0);
    std::vector<bytes> frames{s.from.data("a")};
    bytes content = s.from.cut();
    frames.push_back(s.from.data("b"));  // the stream goes on while somebody signs
    for (auto &f : s.from.confirm(author.prove(p, HPT_CHECKPOINT, content))) frames.push_back(f);
    for (auto &f : frames) s.to.take(f);
    s.to.settle();
    CHECK(s.to.proven() == 1);
}

static void wrong_readers() {
    place p = at_100();
    key author = key::generate(HPT_ML_DSA_65), me = key::generate(HPT_ED25519);
    terms t = from_to(0, 200);
    t.audience = me.authority();
    source from(p, author, t);
    invitation asked(p, &me);
    expect fine;
    fine.author = author.authority(), fine.me = me.authority();
    reader(p, fine, from.frame());
    REFUSES("malformed bytes", reader(p, fine, view()));
    auto wrong = [&](auto change) {
        expect e = fine;
        change(e);
        reader(p, e, from.frame());
    };
    REFUSES("opened by somebody else", wrong([&](expect &e) { e.author = me.authority(); }));
    REFUSES("meant for another reader", wrong([](expect &e) { e.me.clear(); }));
    REFUSES("answers another invitation", wrong([&](expect &e) { e.invitation = &asked; }));
    REFUSES("the window is larger than allowed", wrong([](expect &e) { e.window = 9; }));
    REFUSES(ARGUMENT, wrong([](expect &e) { e.author.clear(); }));
}

static void invitations() {
    place p = at_100();
    key author = key::generate(HPT_ML_DSA_65), me = key::generate(HPT_ED25519);
    invitation asked(p, &me), plain(p, nullptr, 0, {});
    for (auto algorithm : {HPT_AES_256_GCM, HPT_X_WING})
        REFUSES("unknown algorithm", answer(at_100().without(algorithm), asked.frame()));
    REFUSES("the reader did not say who it is", answer(p, invitation(p).frame()));

    answer agreed(p, asked.frame());
    source from(p, author, from_to(0, 200), std::move(agreed));
    CHECK(from.encrypted());
    // an answer is for one stream, and the second one would have no key
    REFUSES(ARGUMENT, source(p, author, from_to(0, 200), std::move(agreed)));
    CHECK(!source(p, author, from_to(0, 200), answer(p, plain.frame())).encrypted());

    for (const bytes &frame : {asked.frame(), plain.frame()}) {  // ten minutes
        p.set_time(700);
        answer(p, frame);
        p.set_time(701);
        REFUSES(NOT_NOW, answer(p, frame));
    }
}

static void a_message_in_the_same_buffer() {
    place p = at_100();
    key author = key::generate(HPT_ML_DSA_65);
    std::uint8_t buffer[200];
    const std::string message = "a message";
    auto put = [&](std::size_t i) {
        std::memcpy(buffer + i, message.data(), message.size());
        return view(buffer + i, message.size());
    };
    for (std::int32_t seal : {0, int(HPT_AES_256_GCM)}) {
        ends s = open_stream(p, author, seal);
        for (std::size_t i = 0; i < 60; i++) {  // the message is where the frame begins, or somewhere after that
            std::size_t n = s.from.data(put(i), buffer, sizeof buffer);
            CHECK(s.to.take(buffer, n).message == message);
        }
        std::size_t n = s.from.data({buffer, 0}, buffer, sizeof buffer);
        CHECK(s.to.take(buffer, n).message.empty());
        REFUSES("the buffer is too small", s.from.data(put(0), buffer, message.size()));
    }
    // if there is no room, the message can be sent again after a checkpoint
    terms t;
    t.window = 1;
    ends s = open_stream(p, author, HPT_AES_256_GCM, t);
    s.from.data("");
    view kept = put(0);
    REFUSES("too many messages are waiting for a checkpoint", s.from.data(kept, buffer, sizeof buffer));
    CHECK(kept == message);
}

template <class T> static T gone(T &from) { return std::move(from); }

// What is done with an object that was moved from is refused, and nothing crashes.
static void moved() {
    place p = at_100(), nowhere = at_100();
    gone(nowhere);
    CHECK(nowhere.time() == 0);
    REFUSES(ARGUMENT, nowhere.set_time(1));
    REFUSES(ARGUMENT, nowhere.with_signature(-70999, [](view, view, view) { return true; }));
    REFUSES(ARGUMENT, nowhere.digest(HPT_MESSAGE, "x"));

    key k = key::generate(HPT_ED25519), me = key::generate(HPT_ED25519);
    REFUSES(ARGUMENT, k.prove(nowhere, HPT_MESSAGE, "x"));
    invitation asked(p, &me);
    source from(p, k, from_to(0, 200), answer(p, asked.frame()));
    source everybody(p, k, from_to(0, 200));
    expect e;
    e.author = k.authority(), e.me = me.authority(), e.invitation = &asked;
    reader to(p, e, from.frame());
    gone(asked);
    REFUSES(ARGUMENT, reader(p, e, everybody.frame()));  // this one does not answer the invitation

    gone(from);
    CHECK(from.overhead() == 0);
    from.room();
    REFUSES(ARGUMENT, from.data("x"));
    REFUSES(ARGUMENT, from.add("x"));
    REFUSES(ARGUMENT, from.checkpoint(k));
    REFUSES(ARGUMENT, from.confirm("x"));
    REFUSES(ARGUMENT, from.put_back());
    REFUSES(ARGUMENT, from.end());
    gone(to);
    bytes frame = everybody.data("x");
    CHECK(to.proven() == 0 && !to.ended());
    REFUSES(ARGUMENT, to.take(frame));
    REFUSES(ARGUMENT, to.settle());
    REFUSES(ARGUMENT, to.evidence(0));

    digester d(p, HPT_MESSAGE);
    gone(d);
    REFUSES(ARGUMENT, d.add("x"));
    REFUSES(ARGUMENT, d.finish());

    auto inner = new_key(HPT_ED25519);
    bytes g = make_grant(p, k, inner->authority(), 0, 200);
    limited one(p, HPT_MESSAGE, inner);
    granted two(g, inner);
    group three(1, {inner});
    gone(one), gone(two), gone(three), gone(inner), gone(k);
    for (const signer *s : std::initializer_list<const signer *>{&one, &two, &three, &k})
        REFUSES(ARGUMENT, s->prove(p, HPT_MESSAGE, "x"));
    REFUSES(ARGUMENT, k.prove_digest("x"));
    REFUSES(ARGUMENT, prove_all(p, k, HPT_MESSAGE, {"x", "y"}));
    REFUSES(ARGUMENT, key::shared(p, std::move(k)));
    REFUSES(ARGUMENT, limited(p, HPT_MESSAGE, inner));
    REFUSES(ARGUMENT, granted(g, inner));
}

#ifndef _WIN32
static pid_t server = 0;
static std::string folder;

// The keys are in a hapterond. This process never sees them.
static void another_process() {
    const char *tool = std::getenv("HAPTERON"), *daemon = std::getenv("HAPTEROND");
    if (!tool || !daemon) {
        std::puts("without HAPTEROND and HAPTERON, keys in another process are not tested");
        return;
    }
    char name[] = "/tmp/hapteron-XXXXXX";  // the path of a socket has to be short
    CHECK(mkdtemp(name));
    folder = name;
    std::atexit([] {
        if (server > 0) kill(server, SIGKILL), waitpid(server, nullptr, 0);
        std::filesystem::remove_all(folder);
    });
    std::string file = folder + "/key", socket = folder + "/socket", authority;
    std::FILE *said = popen(("'" + std::string(tool) + "' keygen ml-dsa-65 " + file).c_str(), "r");
    for (int c = std::fgetc(said); c > ' '; c = std::fgetc(said)) authority += char(c);
    CHECK(pclose(said) == 0);
    server = fork();
    if (server == 0) {
        dup2(open("/dev/null", O_WRONLY), 1);
        execl(daemon, daemon, "test", socket.c_str(), ("main=" + file).c_str(), nullptr);
        _exit(127);
    }
    std::optional<key> k;
    for (int i = 0; !k; i++) {
        try {
            k = key::remote(socket, "main");
        } catch (const refused &) {
            CHECK(i < 1000 && waitpid(server, nullptr, WNOHANG) == 0);
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    }
    std::string digits;
    for (auto b : k->authority()) (digits += "0123456789abcdef"[b >> 4]) += "0123456789abcdef"[b & 15];
    CHECK(digits == authority);
    place p("test");
    p.verify(k->authority(), HPT_MESSAGE, "x", k->prove(p, HPT_MESSAGE, "x"));
    REFUSES("outside a restriction", k->prove(p, HPT_REVOKE, "x"));
    REFUSES("the signer works for another place", k->prove(place("elsewhere"), HPT_MESSAGE, "x"));

    std::vector<std::string> texts;
    for (int i = 0; i < 500; i++) texts.push_back(std::to_string(i));
    std::vector<view> contents(texts.begin(), texts.end());
    auto proofs = prove_all(p, *k, HPT_MESSAGE, contents);
    for (std::size_t i = 0; i < 500; i++) p.verify(k->authority(), HPT_MESSAGE, contents[i], proofs[i]);
    key alone = key::remote(socket, "main", true);
    for (const auto &proof : prove_all(p, alone, HPT_MESSAGE, {"a", "b", "c"}))
        CHECK(proof.size() == 3310);  // this is no list, because it has only one byte more than the signature
    CHECK(key::open(file).authority() == k->authority());

    source from(p, *k, from_to(0, p.time() + 60));
    expect e;
    e.author = k->authority();
    reader to(p, e, from.frame());
    for (int i = 0; i < 1000; i++) {
        bytes frame = from.data(std::to_string(i));
        to.take(frame);
    }
    for (auto &f : from.checkpoint(*k, true)) to.take(f);
    to.settle();
    CHECK(to.proven() == 1000);
}
#endif

int main() {
    keys();
    an_algorithm_from_outside();
    one_signature_for_many();
    groups();
    grants();
    the_end_of_everything();
    who_signed();
    a_content_in_pieces();
    what_does_not_fit();
    in_order();
    any_order();
    any_order_for_everybody();
    a_checkpoint_of_somebody_else();
    a_stream_with_a_grant();
    frames_one_after_another();
    signing_somewhere_else();
    wrong_readers();
    invitations();
    a_message_in_the_same_buffer();
    moved();
#ifndef _WIN32
    another_process();
#endif
    std::puts("fine");
}
