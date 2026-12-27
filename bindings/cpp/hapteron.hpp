// hapteron for C++17 and later. This file is all there is to it: link the C library (bindings/lib) as well.
//
//     hapteron::place place("example");
//     auto key = hapteron::key::generate(HPT_ML_DSA_65);
//     auto proof = key.prove(place, HPT_MESSAGE, "hello");
//     place.verify(key.authority(), HPT_MESSAGE, "hello", proof);      // throws hapteron::refused if anything is wrong
//
// A signer is anything that says its authority and makes proofs: a key, several signers in a group, or a class of your own
// whose key is somewhere else. See authority_of and proof_of for that.
#pragma once

#include "hapteron.h"

#include <chrono>
#include <cstring>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace hapteron {

using bytes = std::vector<std::uint8_t>;

// The answer is no. code() is the reason as a number.
class refused : public std::runtime_error {
    std::int32_t code_;

public:
    explicit refused(std::int32_t code) : std::runtime_error(hpt_reason(code)), code_(code) {}
    std::int32_t code() const noexcept { return code_; }
};

// Bytes that belong to somebody else.
class view {
    hpt_view v_{nullptr, 0};

public:
    view() = default;
    view(const std::uint8_t *data, std::size_t length) : v_{data, length} {}
    view(const bytes &b) : v_{b.data(), b.size()} {}
    view(std::string_view s) : v_{reinterpret_cast<const std::uint8_t *>(s.data()), s.size()} {}
    view(const std::string &s) : view(std::string_view(s)) {}
    view(const char *s) : view(std::string_view(s)) {}
    const std::uint8_t *data() const { return v_.data; }
    std::size_t size() const { return v_.length; }
    bool empty() const { return v_.length == 0; }
    bytes copy() const { return empty() ? bytes() : bytes(data(), data() + size()); }
    std::string_view text() const { return {reinterpret_cast<const char *>(data()), size()}; }
    operator hpt_view() const { return v_; }
    friend bool operator==(view a, view b) {
        return a.size() == b.size() && (a.empty() || std::memcmp(a.data(), b.data(), a.size()) == 0);
    }
    friend bool operator!=(view a, view b) { return !(a == b); }
};

namespace detail {

inline void check(std::int32_t code) {
    if (code != 0) throw refused(code);
}

// An hpt_bytes that is released in any case.
struct result {
    hpt_bytes b{nullptr, 0};
    result() = default;
    result(const result &) = delete;
    result &operator=(const result &) = delete;
    ~result() { hpt_release(b); }
    bytes copy() const { return view(b.data, b.length).copy(); }
};

template <class Call> bytes get(Call call) {
    result r;
    check(call(&r.b));
    return r.copy();
}

template <class Call> std::vector<bytes> get_all(std::size_t count, Call call) {
    std::vector<result> r(count);
    std::vector<hpt_bytes> raw(count, hpt_bytes{nullptr, 0});
    check(call(raw.data()));
    for (std::size_t i = 0; i < count; i++) r[i].b = raw[i];
    std::vector<bytes> all;
    for (auto &one : r) all.push_back(one.copy());
    return all;
}

template <class T, void (*Free)(T *)> struct release {
    void operator()(T *p) const { Free(p); }
};
template <class T, void (*Free)(T *)> using handle = std::unique_ptr<T, release<T, Free>>;

}  // namespace detail

class place;

// Something that speaks for an authority.
class signer {
public:
    virtual ~signer() = default;
    virtual const bytes &authority() const = 0;
    virtual bytes prove(const place &place, std::uint8_t kind, view content) const = 0;
};

// The grantor gave its word to the grantee, from one second to another, both included.
struct grant {
    bytes grantor, grantee;
    std::uint64_t since, until;
    bytes evidence, content;
};

// What evidence proves: the message has this position in this stream.
struct shown {
    std::uint64_t position;
    bytes stream, label;
};

// Where statements count: a name, the algorithms, the time, and what was revoked. What is signed for one domain does not
// count in another. store is a file that remembers grants and revocations. Without it, they are remembered in memory only.
class place {
    detail::handle<hpt_place, hpt_place_free> h_;

public:
    explicit place(view domain, std::int32_t hash = HPT_SHA_256, const std::optional<std::string> &store = {}) {
        hpt_place *h = nullptr;
        detail::check(hpt_place_new(domain, hash, store ? store->c_str() : nullptr, &h));
        h_.reset(h);
    }
    const hpt_place *raw() const { return h_.get(); }

    // Use this time instead of the clock, in seconds since 1970. 0 goes back to the clock.
    void set_time(std::uint64_t now) { hpt_place_set_time(h_.get(), now); }
    // This algorithm does not count here any more. Call this first.
    place &without(std::int32_t algorithm) {
        detail::check(hpt_place_without(h_.get(), algorithm));
        return *this;
    }
    // A signature algorithm that the library does not have. check says whether a signature of this digest is right, and an
    // exception counts as a no. Several threads may call it at the same time. The number is up to you: those below -65536
    // are for private use. Call this first.
    using signature_check = std::function<bool(view public_key, view digest, view signature)>;
    place &with_signature(std::int32_t algorithm, signature_check check) {
        hpt_check ask = [](void *c, const std::uint8_t *k, std::size_t kn, const std::uint8_t *d, std::size_t dn,
                           const std::uint8_t *s, std::size_t sn) -> std::int32_t {
            try {
                return (*static_cast<signature_check *>(c))(view(k, kn), view(d, dn), view(s, sn)) ? 1 : 0;
            } catch (...) {
                return 0;
            }
        };
        auto release = [](void *c) { delete static_cast<signature_check *>(c); };
        auto *context = new signature_check(std::move(check));
        detail::check(hpt_place_with_signature(h_.get(), algorithm, ask, context, release));
        return *this;
    }
    // The hash of an authority, which is always short.
    bytes id(view authority) const {
        return detail::get([&](hpt_bytes *out) { return hpt_id(raw(), authority, out); });
    }
    // What the signature of a key covers.
    bytes digest(std::uint8_t kind, view content) const {
        return detail::get([&](hpt_bytes *out) { return hpt_digest(raw(), kind, content, out); });
    }
    // Throws refused unless this authority authorised this content.
    void verify(view authority, std::uint8_t kind, view content, view proof) const {
        detail::check(hpt_verify(raw(), authority, kind, content, proof));
    }
    // Throws refused unless this was a message of a stream of this author.
    shown check_evidence(view author, view message, view evidence) const {
        std::uint64_t position = 0;
        detail::result stream, label;
        detail::check(hpt_check_evidence(raw(), author, message, evidence, &position, &stream.b, &label.b));
        return {position, stream.copy(), label.copy()};
    }
    // Remember a grant, so that proofs need not show it any more.
    void record(const grant &g) const {
        detail::check(hpt_record(raw(), view(g.grantor), view(g.grantee), g.since, g.until, view(g.evidence)));
    }
    // End a grant or a stream for good. See revocation.
    void revoke(view author, std::uint8_t kind, view content, view evidence) const {
        detail::check(hpt_revoke(raw(), author, kind, content, evidence));
    }
    // End everything that this author signed so far. See revocation_of_all.
    void revoke_all(view author, view evidence) const { detail::check(hpt_revoke_all(raw(), author, evidence)); }
};

// ---- Signers ----

// A private key that the library holds. Many threads can use it at the same time.
class key final : public signer {
    detail::handle<hpt_key, hpt_key_free> h_;
    bytes authority_;

    explicit key(hpt_key *h) : h_(h) {
        authority_ = detail::get([&](hpt_bytes *out) { return hpt_key_authority(h, out); });
    }

public:
    key(std::int32_t algorithm, view private_key) : key([&] {
        hpt_key *h = nullptr;
        detail::check(hpt_key_new(algorithm, private_key, &h));
        return h;
    }()) {}
    // A new private key, to keep in a safe place.
    static bytes new_private(std::int32_t algorithm) {
        return detail::get([&](hpt_bytes *out) { return hpt_keygen(algorithm, out); });
    }
    // A new key that is gone when the program ends.
    static key generate(std::int32_t algorithm) { return key(algorithm, new_private(algorithm)); }
#ifndef _WIN32
    // A key that a hapterond keeps in another process.
    static key remote(const std::string &socket, const std::string &name) {
        hpt_key *h = nullptr;
        detail::check(hpt_key_remote(socket.c_str(), name.c_str(), &h));
        return key(h);
    }
#endif
    // For many threads: what they want to have signed at the same time shares a signature.
    static key shared(const place &place, key inner, std::size_t most = 100000) {
        hpt_key *h = nullptr;
        detail::check(hpt_key_shared(place.raw(), inner.h_.release(), most, &h));
        return key(h);
    }
    const bytes &authority() const override { return authority_; }
    bytes prove(const place &place, std::uint8_t kind, view content) const override {
        return detail::get([&](hpt_bytes *out) { return hpt_key_prove(place.raw(), h_.get(), kind, content, out); });
    }
    std::vector<bytes> prove_all(const place &place, std::uint8_t kind, const std::vector<view> &contents) const {
        std::vector<hpt_view> v(contents.begin(), contents.end());
        return detail::get_all(v.size(), [&](hpt_bytes *out) {
            return hpt_key_prove_all(place.raw(), h_.get(), kind, v.data(), v.size(), out);
        });
    }
};

// The authority of a key that something else keeps.
inline bytes authority_of(std::int32_t algorithm, view public_key) {
    return detail::get([&](hpt_bytes *out) { return hpt_authority(algorithm, public_key, out); });
}
// The proof that a signature of place::digest makes.
inline bytes proof_of(view signature) {
    return detail::get([&](hpt_bytes *out) { return hpt_proof(signature, out); });
}
// The authority of at least `need` of these authorities.
inline bytes threshold(std::uint8_t need, const std::vector<view> &members) {
    std::vector<hpt_view> v(members.begin(), members.end());
    return detail::get([&](hpt_bytes *out) { return hpt_threshold(need, v.data(), v.size(), out); });
}

// At least `need` of these together. A member is a signer, or just the authority of one that does not take part.
class group final : public signer {
public:
    struct member {
        std::shared_ptr<const signer> present;
        bytes absent;
        template <class S, class = std::enable_if_t<std::is_base_of_v<signer, S>>>
        member(S s) : present(std::make_shared<S>(std::move(s))) {}
        template <class S, class = std::enable_if_t<std::is_base_of_v<signer, S>>>
        member(std::shared_ptr<S> s) : present(std::move(s)) {}
        member(bytes authority) : absent(std::move(authority)) {}
    };

private:
    std::vector<member> members_;
    bytes authority_;

public:
    group(std::uint8_t need, std::vector<member> members) : members_(std::move(members)) {
        std::vector<view> names;
        for (const auto &m : members_) names.push_back(m.present ? m.present->authority() : m.absent);
        authority_ = threshold(need, names);
    }
    const bytes &authority() const override { return authority_; }
    bytes prove(const place &place, std::uint8_t kind, view content) const override {
        std::vector<bytes> parts;
        for (const auto &m : members_) parts.push_back(m.present ? m.present->prove(place, kind, content) : bytes());
        std::vector<hpt_view> v;
        for (const auto &p : parts) v.push_back(view(p));
        return detail::get([&](hpt_bytes *out) { return hpt_threshold_proof(v.data(), v.size(), out); });
    }
};

// A signer for only one kind of statement in one place.
class limited final : public signer {
    std::shared_ptr<const signer> signer_;
    bytes authority_;

public:
    limited(const place &place, std::uint8_t kind, std::shared_ptr<const signer> inner) : signer_(std::move(inner)) {
        authority_ = detail::get(
            [&](hpt_bytes *out) { return hpt_limited(place.raw(), kind, view(signer_->authority()), out); });
    }
    const bytes &authority() const override { return authority_; }
    bytes prove(const place &place, std::uint8_t kind, view content) const override {
        bytes proof = signer_->prove(place, kind, content);
        return detail::get([&](hpt_bytes *out) { return hpt_limited_proof(content, view(proof), out); });
    }
};

// Let the signer `grantor` give its word to the authority `grantee`.
inline grant make_grant(const place &place, const signer &grantor, view grantee, std::uint64_t since, std::uint64_t until) {
    bytes content = detail::get([&](hpt_bytes *out) {
        return hpt_grant(place.raw(), view(grantor.authority()), grantee, since, until, out);
    });
    bytes evidence = grantor.prove(place, HPT_GRANT, content);
    return {grantor.authority(), grantee.copy(), since, until, std::move(evidence), std::move(content)};
}

// A signer that got a grant. It speaks for the grantor. With recorded, proofs are short, but they convince only places that
// have recorded the grant.
class granted final : public signer {
    grant grant_;
    std::shared_ptr<const signer> signer_;
    bool recorded_;

public:
    granted(grant g, std::shared_ptr<const signer> inner, bool recorded = false)
        : grant_(std::move(g)), signer_(std::move(inner)), recorded_(recorded) {}
    const bytes &authority() const override { return grant_.grantor; }
    bytes prove(const place &place, std::uint8_t kind, view content) const override {
        bytes proof = signer_->prove(place, kind, content);
        view evidence = recorded_ ? view() : view(grant_.evidence);
        return detail::get([&](hpt_bytes *out) {
            return hpt_granted_proof(
                place.raw(), view(grant_.grantee), grant_.since, grant_.until, evidence, view(proof), out);
        });
    }
};

// Proofs for many statements of one kind, with one signature if possible.
inline std::vector<bytes> prove_all(
    const place &place, const signer &signer, std::uint8_t kind, const std::vector<view> &contents) {
    if (auto k = dynamic_cast<const key *>(&signer)) return k->prove_all(place, kind, contents);
    if (contents.size() < 2) {
        std::vector<bytes> all;
        for (auto c : contents) all.push_back(signer.prove(place, kind, c));
        return all;
    }
    std::vector<hpt_view> v(contents.begin(), contents.end());
    bytes list = detail::get([&](hpt_bytes *out) { return hpt_list(place.raw(), kind, v.data(), v.size(), out); });
    bytes proof = signer.prove(place, HPT_LIST, list);
    return detail::get_all(v.size(), [&](hpt_bytes *out) {
        return hpt_list_proofs(place.raw(), kind, v.data(), v.size(), view(proof), out);
    });
}

// The evidence for place::revoke. kind and content are those of the statement that began it: HPT_GRANT and grant::content,
// or HPT_OPEN and source::content.
inline bytes revocation(const place &place, const signer &author, std::uint8_t kind, view content) {
    return author.prove(place, HPT_REVOKE, place.digest(kind, content));
}
// The evidence for place::revoke_all.
inline bytes revocation_of_all(const place &place, const signer &author) {
    bytes content = detail::get(
        [&](hpt_bytes *out) { return hpt_revoke_all_content(place.raw(), view(author.authority()), out); });
    return author.prove(place, HPT_REVOKE_ALL, content);
}

// ---- Streams ----

inline std::uint64_t in_a_minute() {
    using namespace std::chrono;
    return std::uint64_t(duration_cast<seconds>(system_clock::now().time_since_epoch()).count()) + 60;
}

// A reader asks for a stream. Send frame() to the source. Each offer is a seal and a key agreement, the best one first. With
// none, there is no key. Nobody encrypts for a reader that does not say who it is.
class invitation {
    detail::handle<hpt_invitation, hpt_invitation_free> h_;
    bytes frame_;

public:
    explicit invitation(const place &place, const signer *me = nullptr, std::uint64_t until = in_a_minute(),
                        const std::vector<hpt_offer> &offers = {{HPT_AES_256_GCM, HPT_X_WING}}) {
        hpt_invitation *h = nullptr;
        bytes content = detail::get([&](hpt_bytes *out) {
            view name = me ? view(me->authority()) : view();
            return hpt_invitation_new(place.raw(), name, until, offers.data(), offers.size(), &h, out);
        });
        h_.reset(h);
        bytes proof = me ? me->prove(place, HPT_INVITE, content) : bytes();
        frame_ = detail::get([&](hpt_bytes *out) { return hpt_invitation_frame(h_.get(), view(proof), out); });
    }
    const bytes &frame() const { return frame_; }
    const hpt_invitation *raw() const { return h_.get(); }
};

// The source checked an invitation and agreed on a key. Look whether reader() is welcome before you go on.
class answer {
    friend class source;
    detail::handle<hpt_answer, hpt_answer_free> h_;
    bytes reader_;

public:
    answer(const place &place, view invitation) {
        hpt_answer *h = nullptr;
        reader_ = detail::get([&](hpt_bytes *out) { return hpt_accept(place.raw(), invitation, &h, out); });
        h_.reset(h);
    }
    const bytes &reader() const { return reader_; }
};

struct terms {
    std::uint8_t order = HPT_EVERY;  // HPT_EVERY: all messages arrive in order. HPT_ANY: some may be lost, and in any order
    std::uint32_t window = 1000;    // how many messages may wait for a checkpoint, 0: no checkpoints
    bytes audience;                 // the only authority that may read. An invitation decides this if there is one
    bytes label;                    // for the application
    bytes signer;                   // another authority that signs the checkpoints
    std::uint64_t since = 0, until = 0;  // seconds since 1970, both included
    bool introduce = false;         // send the author's authority along, for readers that know only its hash
};

// The sending side of a stream. Send frame() first. One thread at a time. The place has to live longer.
class source {
    const place *place_;
    detail::handle<hpt_source, hpt_source_free> h_;
    bytes content_, frame_;

public:
    source(const place &place, const signer &author, const terms &t, std::optional<answer> a = {}) : place_(&place) {
        hpt_terms raw{t.order, t.introduce, t.window, view(t.audience), view(t.label), view(t.signer), t.since,
                      t.until};
        hpt_draft *d = nullptr;
        content_ = detail::get([&](hpt_bytes *out) {
            return hpt_draft_new(place.raw(), view(author.authority()), &raw, a ? a->h_.release() : nullptr, &d, out);
        });
        detail::handle<hpt_draft, hpt_draft_free> draft(d);
        bytes proof = author.prove(place, HPT_OPEN, content_);
        hpt_source *h = nullptr;
        frame_ = detail::get([&](hpt_bytes *out) { return hpt_source_new(draft.release(), view(proof), &h, out); });
        h_.reset(h);
    }
    const bytes &frame() const { return frame_; }
    // What place::revoke needs to end the stream, together with HPT_OPEN.
    const bytes &content() const { return content_; }
    // What the stream is known by.
    bytes stream() const { return place_->digest(HPT_OPEN, content_); }
    // The bytes that a frame needs besides the message.
    std::size_t overhead() const { return hpt_source_overhead(h_.get()); }
    // How many messages fit before a checkpoint has to be sent.
    std::size_t room() const { return hpt_source_room(h_.get()); }
    // Write the frame for a message to out, and say how long it is. Not for streams for everybody in any order.
    std::size_t data(view message, std::uint8_t *out, std::size_t capacity) {
        std::size_t n = 0;
        detail::check(hpt_source_data(h_.get(), message, out, capacity, &n));
        return n;
    }
    bytes data(view message) {
        bytes out(message.size() + overhead());
        out.resize(data(message, out.data(), out.size()));
        return out;
    }
    // For streams for everybody in any order: the message can be sent after the next checkpoint.
    void add(view message) { detail::check(hpt_source_add(h_.get(), message)); }
    // One signature for everything since the last time. The first frame is the checkpoint, the others are the messages that
    // were added. last: nothing follows.
    std::vector<bytes> checkpoint(const signer &signer, bool last = false) {
        bytes content = cut(last);
        try {
            return confirm(signer.prove(*place_, HPT_CHECKPOINT, content));
        } catch (...) {
            put_back();
            throw;
        }
    }
    // The first half of checkpoint: the content of the statement HPT_CHECKPOINT that has to be signed. The stream can go on
    // in the meantime.
    bytes cut(bool last = false) {
        return detail::get([&](hpt_bytes *out) { return hpt_source_cut(h_.get(), last, out); });
    }
    // The second half of checkpoint: the frames to send.
    std::vector<bytes> confirm(view proof) {
        std::vector<bytes> frames{
            detail::get([&](hpt_bytes *out) { return hpt_source_checkpoint(h_.get(), proof, out); })};
        while (!frames.back().empty())
            frames.push_back(detail::get([&](hpt_bytes *out) { return hpt_source_next(h_.get(), out); }));
        frames.pop_back();
        return frames;
    }
    // Nobody signed what was cut. The messages wait again.
    void put_back() { detail::check(hpt_source_put_back(h_.get())); }
    // For streams with a key and without checkpoints: nothing follows.
    bytes end() {
        return detail::get([&](hpt_bytes *out) { return hpt_source_end(h_.get(), out); });
    }
};

struct expect {
    bytes author;                          // who the stream has to come from, ...
    bytes author_id;                       // ... or only the hash of it, if the stream introduces its author
    bytes me;                              // the authority of this reader
    const class invitation *invitation = nullptr;  // the invitation that the stream answers
    std::uint32_t window = 1 << 20;        // the most messages that may wait for a checkpoint
    std::uint32_t keep = 0;                // how many checkpoints to keep, so that messages can be proven to others
};

// What a frame brought. kind is HPT_EVENT_MESSAGE, HPT_EVENT_UNPROVEN, HPT_EVENT_CHECKPOINT or HPT_EVENT_END, and message lies
// inside the frame.
struct event {
    std::uint8_t kind;
    std::uint64_t position;
    view message;
};

// The receiving side of a stream. One thread at a time.
class reader {
    detail::handle<hpt_reader, hpt_reader_free> h_;

public:
    bytes author, stream, label;

    reader(const place &place, const expect &e, view frame) {
        hpt_expect raw{view(e.author), view(e.author_id), view(e.me), e.invitation ? e.invitation->raw() : nullptr,
                       e.window, e.keep};
        hpt_reader *h = nullptr;
        detail::check(hpt_reader_new(place.raw(), &raw, frame, &h));
        h_.reset(h);
        detail::result a, s, l;
        detail::check(hpt_reader_about(h, &a.b, &s.b, &l.b));
        author = a.copy(), stream = s.copy(), label = l.copy();
    }
    // Read a frame. It is overwritten: an encrypted message is decrypted in place.
    event take(std::uint8_t *frame, std::size_t length) {
        hpt_event e;
        detail::check(hpt_reader_take(h_.get(), frame, length, &e));
        return {e.kind, e.position, view(frame + e.offset, e.length)};
    }
    event take(bytes &frame) { return take(frame.data(), frame.size()); }
    // Check the checkpoints that arrived. In a stream in order, one signature covers all of them.
    void settle() { detail::check(hpt_reader_settle(h_.get())); }
    // In a stream in order, all messages below this position are proven by a signature.
    std::uint64_t proven() const { return hpt_reader_proven(h_.get()); }
    // Something that proves one message to others. frame is needed for streams for everybody in any order.
    bytes evidence(std::uint64_t position, view frame = {}) const {
        return detail::get([&](hpt_bytes *out) { return hpt_reader_evidence(h_.get(), position, frame, out); });
    }
};

}  // namespace hapteron
