// The same tests as in the other languages. Compile it together with the C library: see bindings/test.sh.
#include "hapteron.hpp"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <thread>

using namespace hapteron;

#define CHECK(x) do { if (!(x)) { std::fprintf(stderr, "line %d: %s\n", __LINE__, #x); std::exit(1); } } while (0)

template <class Call> static void refuses(const char *why, Call call, int line) {
    try {
        call();
    } catch (const refused &e) {
        if (*why && std::string(why) != e.what()) {
            std::fprintf(stderr, "line %d: %s\n", line, e.what());
            std::exit(1);
        }
        return;
    }
    std::fprintf(stderr, "line %d: this was not refused\n", line);
    std::exit(1);
}
#define REFUSES(why, ...) refuses(why, [&] { __VA_ARGS__; }, __LINE__)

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

static void proofs(place &p) {
    for (auto algorithm : {HPT_ML_DSA_44, HPT_ML_DSA_65, HPT_ML_DSA_87, HPT_ED25519, HPT_P256}) {
        bytes secret = key::new_private(algorithm);
        key k(algorithm, secret);
        CHECK(k.authority() == key(algorithm, secret).authority());
        bytes proof = k.prove(p, HPT_MESSAGE, "x");
        p.verify(k.authority(), HPT_MESSAGE, "x", proof);
        REFUSES("invalid signature", p.verify(k.authority(), HPT_MESSAGE, "y", proof));
        REFUSES("invalid signature", p.verify(k.authority(), HPT_OPEN, "x", proof));
        REFUSES("invalid signature", place("elsewhere").verify(k.authority(), HPT_MESSAGE, "x", proof));
        REFUSES("unknown algorithm", place("test").without(algorithm).verify(k.authority(), HPT_MESSAGE, "x", proof));
    }
    REFUSES("unknown algorithm", key(1, "x"));

    elsewhere outside(HPT_ML_DSA_65);
    key plain = key::generate(HPT_ML_DSA_65), shared = key::shared(p, key::generate(HPT_ML_DSA_65));
    std::vector<std::string> texts;
    for (int i = 0; i < 1000; i++) texts.push_back(std::to_string(i));
    std::vector<view> contents(texts.begin(), texts.end());
    for (const signer *s : std::initializer_list<const signer *>{&outside, &plain, &shared}) {
        auto proofs = prove_all(p, *s, HPT_MESSAGE, contents);
        CHECK(proofs.size() == contents.size());
        for (std::size_t i = 0; i < proofs.size(); i++) p.verify(s->authority(), HPT_MESSAGE, contents[i], proofs[i]);
    }
    CHECK(outside.signed_ == std::vector<int>{HPT_LIST});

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

static void combined(place &p) {
    auto main = std::make_shared<key>(key::generate(HPT_ML_DSA_65));
    auto other = std::make_shared<key>(key::generate(HPT_ED25519));
    group both(2, {main, other}), any(1, {main->authority(), other});
    CHECK(both.authority() == threshold(2, {main->authority(), other->authority()}));
    CHECK(p.id(both.authority()).size() == 32);
    p.verify(both.authority(), HPT_MESSAGE, "x", both.prove(p, HPT_MESSAGE, "x"));
    p.verify(any.authority(), HPT_MESSAGE, "x", any.prove(p, HPT_MESSAGE, "x"));
    REFUSES("too few members took part", p.verify(both.authority(), HPT_MESSAGE, "x", any.prove(p, HPT_MESSAGE, "x")));

    auto worker = std::make_shared<limited>(p, HPT_MESSAGE, other);
    auto verify = [&](const signer &s, std::uint8_t kind = HPT_MESSAGE) {
        p.verify(main->authority(), kind, "x", s.prove(p, kind, "x"));
    };
    grant g = make_grant(p, *main, worker->authority(), 50, 150);
    granted shown(g, worker), brief(g, worker, true);
    verify(shown);
    REFUSES("outside a restriction", verify(shown, HPT_OPEN));
    REFUSES("", verify(brief));
    p.record(g);
    verify(brief);
    CHECK(brief.prove(p, HPT_MESSAGE, "x").size() < 200);
    p.set_time(151);
    REFUSES("too early or too late", verify(shown));
    p.set_time(100);
    REFUSES("", p.revoke(main->authority(), HPT_GRANT, g.content, revocation(p, *other, HPT_GRANT, g.content)));
    p.revoke(main->authority(), HPT_GRANT, g.content, revocation(p, *main, HPT_GRANT, g.content));
    REFUSES("revoked", verify(shown));
    REFUSES("revoked", verify(brief));

    auto path = (std::filesystem::temp_directory_path() / ("hapteron-cpp-" + std::to_string(std::rand()))).string();
    std::filesystem::remove(path);
    std::optional<granted> before;
    for (int i = 0; i < 3; i++) {
        place stored("test", HPT_SHA_256, path);
        stored.set_time(100);
        auto check = [&](const signer &s) {
            stored.verify(main->authority(), HPT_MESSAGE, "x", s.prove(stored, HPT_MESSAGE, "x"));
        };
        if (!before) {
            before.emplace(make_grant(stored, *main, other->authority(), 0, 200), other);
            check(*before);
            stored.revoke_all(main->authority(), revocation_of_all(stored, *main));
        }
        REFUSES("", check(*before));
        check(granted(make_grant(stored, *main, other->authority(), 0, 200), other));
    }
    std::filesystem::remove(path);
}

static void stream(place &p, std::uint8_t order, std::int32_t seal, std::uint32_t window) {
    elsewhere author(HPT_ML_DSA_65);
    auto me = key::generate(HPT_ED25519);
    std::vector<hpt_offer> offers;
    if (seal) offers = {{seal, HPT_X_WING}, {HPT_AES_256_GCM, HPT_ML_KEM_768}};
    invitation invitation(p, &me, 200, offers);
    answer a(p, invitation.frame());
    CHECK(a.reader() == me.authority());
    terms t;
    t.order = order, t.window = window, t.label = view("test").copy(), t.until = 200, t.introduce = true;
    source source(p, author, t, std::move(a));
    expect e;
    e.author = me.authority(), e.me = me.authority(), e.invitation = &invitation, e.window = window, e.keep = 10;
    REFUSES("opened by somebody else", reader(p, e, source.frame()));
    e.author.clear(), e.author_id = p.id(author.authority());
    reader reader(p, e, source.frame());
    CHECK(reader.author == author.authority() && reader.stream == source.stream() && view(reader.label) == "test");

    bool apart = order == HPT_ANY && !seal;
    std::vector<bytes> frames;
    auto deliver = [&](bool last) {
        author.broken = true;
        bool failed = false;
        try {
            source.checkpoint(author, last);
        } catch (const std::runtime_error &) {
            failed = true;
        }
        CHECK(failed);
        author.broken = false;
        auto all = source.checkpoint(author, last);
        event got = reader.take(all[0]);
        CHECK(got.kind == HPT_EVENT_CHECKPOINT);
        reader.settle();
        frames.insert(frames.end(), all.begin() + 1, all.end());
    };
    for (int i = 0; i < 120; i++) {
        std::string message = "message " + std::to_string(i);
        if (window && source.room() == 0) {
            deliver(false);
            CHECK(apart || reader.proven() == std::uint64_t(i));
        }
        if (apart) {
            source.add(message);
            continue;
        }
        bytes frame = source.data(message), damaged = frame, again = frame;
        CHECK(frame.size() == message.size() + source.overhead());
        damaged.back() ^= 1;
        if (seal) REFUSES("invalid tag", reader.take(damaged));
        event got = reader.take(frame);
        CHECK(got.kind == (seal ? HPT_EVENT_MESSAGE : HPT_EVENT_UNPROVEN) && got.message == message);
        CHECK(got.position == std::uint64_t(i));
        REFUSES("already read", reader.take(again));
    }
    if (!window) {
        bytes end = source.end();
        CHECK(reader.take(end).kind == HPT_EVENT_END);
        return;
    }
    deliver(!apart);
    if (apart) {
        CHECK(frames.size() == 120);
        for (std::size_t i = frames.size(); i-- > 0;) {
            bytes copy = frames[i];
            event got = reader.take(copy);
            CHECK(got.kind == HPT_EVENT_MESSAGE && got.message == "message " + std::to_string(i));
        }
    } else {
        CHECK(reader.proven() == 120);
    }
    bytes evidence = reader.evidence(77, apart ? view(frames[77]) : view());
    shown shown = p.check_evidence(author.authority(), "message 77", evidence);
    CHECK(shown.position == 77 && shown.stream == source.stream() && view(shown.label) == "test");
    REFUSES("", p.check_evidence(author.authority(), "message 78", evidence));
    p.revoke(author.authority(), HPT_OPEN, source.content(), revocation(p, author, HPT_OPEN, source.content()));
    REFUSES("revoked", p.check_evidence(author.authority(), "message 77", evidence));
}

// An algorithm that the library does not have. This one is good for nothing but tests: anybody can sign.
static void outside() {
    const std::int32_t toy = -70999;
    auto sign = [](view key, view digest) {
        bytes s = digest.copy();
        for (std::size_t i = 0; i < s.size(); i++) s[i] ^= key.data()[i % key.size()];
        return s;
    };
    int asked = 0;
    place p("test"), plain("test");
    p.with_signature(toy, [&](view key, view digest, view signature) { return ++asked, view(sign(key, digest)) == signature; });
    bytes who = authority_of(toy, "key"), proof = proof_of(sign("key", p.digest(HPT_MESSAGE, "x")));
    p.verify(who, HPT_MESSAGE, "x", proof);
    REFUSES("invalid signature", p.verify(who, HPT_MESSAGE, "y", proof));
    REFUSES("unknown algorithm", plain.verify(who, HPT_MESSAGE, "x", proof));
    if (asked != 2) std::abort();
    plain.with_signature(toy, [](view, view, view) -> bool { throw std::runtime_error("out of order"); });
    REFUSES("invalid signature", plain.verify(who, HPT_MESSAGE, "x", proof));
}

int main() {
    place p("test");
    outside();
    p.set_time(100);
    proofs(p);
    combined(p);
    stream(p, HPT_EVERY, 0, 50);
    stream(p, HPT_ANY, 0, 50);
    stream(p, HPT_EVERY, HPT_AES_256_GCM, 50);
    stream(p, HPT_EVERY, HPT_HMAC_SHA_256, 0);
    stream(p, HPT_ANY, HPT_AES_256_GMAC, 0);
    stream(p, HPT_ANY, HPT_CHACHA20_POLY1305, 0);
    std::puts("fine");
}
