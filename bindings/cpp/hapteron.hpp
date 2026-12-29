// hapteron for C++17 and later. This file is all there is to it: link the C library (bindings/lib) as well.
//
//     hapteron::place place("example");
//     auto key = hapteron::key::generate(HPT_ML_DSA_65);
//     auto proof = key.prove(place, HPT_MESSAGE, "hello");
//     place.verify(key.authority(), HPT_MESSAGE, "hello", proof);      // throws hapteron::refused if anything is wrong
//
// A signer is anything that has an authority and makes proofs: a key, several signers in a group, or a class of your
// own whose key is somewhere else. See authority_of and proof_of for that.
//
// All times are seconds since 1970. A time before that would be a number of 2^63 or more, and is refused with
// HPT_R_ARGUMENT.
//
// A place and a key can be used by many threads at once. Everything else belongs to one at a time. While an object is
// moved, nobody else may be using it, and what is done with it afterwards is refused with HPT_R_ARGUMENT.
#pragma once

#include "hapteron.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <iterator>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace hapteron {

using bytes = std::vector<std::uint8_t>;

// The answer is no. code() is the reason as a number: bindings/README.md says what to do about each of them.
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

// Several byte strings that have their length in three bytes in front of them.
inline std::vector<bytes> split(const bytes &joined) {
    std::vector<bytes> all;
    for (auto p = joined.data(), end = p + joined.size(); p != end;) {
        std::size_t length = std::size_t(p[0]) << 16 | std::size_t(p[1]) << 8 | p[2];
        all.push_back(view(p + 3, length).copy());
        p += 3 + length;
    }
    return all;
}

template <class T, void (*Free)(T *)> struct release {
    void operator()(T *p) const { Free(p); }
};
template <class T, void (*Free)(T *)> using handle = std::unique_ptr<T, release<T, Free>>;

// What a pointer points to. There is nothing if it was moved from.
template <class T> const T &at(const std::shared_ptr<const T> &p) {
    if (!p) throw refused(HPT_R_ARGUMENT);
    return *p;
}

}  // namespace detail

class place;

// Something that has an authority and makes proofs.
class signer {
public:
    virtual ~signer() = default;
    virtual const bytes &authority() const = 0;
    virtual bytes prove(const place &place, std::uint8_t kind, view content) const = 0;
};

// ---- Frames ----

// What a frame is: its length in bytes, and one of HPT_FRAME_... Only a message and a checkpoint have more than that:
// last, if nothing follows; stream, the first bytes of reader::stream(); and the position of the message, or of the
// first message that the checkpoint covers.
struct header {
    std::uint32_t length;
    std::uint16_t type;
    bool last;
    std::array<std::uint8_t, 8> stream;
    std::uint64_t position;

    // What the next frame is, or nothing if fewer than 8 bytes of it are there. data may end before the frame does, or
    // go on after it: length says how to take the frame out of what arrives over a connection. stream and position need
    // the first 24 bytes. This checks nothing.
    static std::optional<header> read(view data) {
        hpt_header raw;
        detail::check(hpt_frame(data, &raw));
        if (raw.length == 0) return {};
        header h{raw.length, raw.type, raw.last == 1, {}, raw.position};
        std::copy(std::begin(raw.stream), std::end(raw.stream), h.stream.begin());
        return h;
    }
};

// ---- Where statements count ----

// Who signed: the authorities of the keys, which are those of the grantee if there was a grant. until is the last
// second in which all grants in the proof count, or 2^64 - 1 if there are none.
struct signers {
    std::vector<bytes> keys;
    std::uint64_t until;
};

// What evidence proves: the message has this position in this stream.
struct shown {
    std::uint64_t position;
    bytes stream, label;
};

// Where statements count: a name, the algorithms, the time, and what was revoked. What is signed for one domain does
// not count in another. store is a file that remembers grants and revocations. Several programs can use the same file
// at the same time. What one of them writes, the others know a tenth of a second later. Without it, they are remembered
// in memory only.
class place {
    detail::handle<hpt_place, hpt_place_free> h_;

public:
    explicit place(view domain, std::int32_t hash = HPT_SHA_256, const std::optional<std::string> &store = {}) {
        if (hpt_version() != HPT_VERSION) throw std::runtime_error("hapteron.h is for another version of the library");
        hpt_place *h = nullptr;
        detail::check(hpt_place_new(domain, hash, store ? store->c_str() : nullptr, &h));
        h_.reset(h);
    }
    const hpt_place *raw() const { return h_.get(); }

    // The time that the place uses: that of the clock, unless another one was set.
    std::uint64_t time() const { return hpt_place_time(raw()); }
    // Use this time instead of the clock. 0 goes back to the clock.
    void set_time(std::uint64_t now) { detail::check(hpt_place_set_time(h_.get(), now)); }
    // This algorithm does not count here any more. Call this first.
    place &without(std::int32_t algorithm) {
        detail::check(hpt_place_without(h_.get(), algorithm));
        return *this;
    }
    // A signature algorithm that the library does not have. check says whether a signature of this digest is right, and
    // an exception counts as a no. Several threads may call it at the same time. The number is up to you: those below
    // -65536 are for private use. Call this first.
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
    // What the signature of a key covers. For a content that arrives in pieces, see digester.
    bytes digest(std::uint8_t kind, view content) const {
        return detail::get([&](hpt_bytes *out) { return hpt_digest(raw(), kind, content, out); });
    }
    // Throws refused unless this authority authorised this content.
    void verify(view authority, std::uint8_t kind, view content, view proof) const {
        detail::check(hpt_verify(raw(), authority, kind, content, proof));
    }
    // The same for a digest of a content, and who signed.
    signers verify_digest(view authority, view digest, view proof) const {
        detail::result keys;
        std::uint64_t until = 0;
        detail::check(hpt_verify_digest(raw(), authority, digest, proof, &keys.b, &until));
        return {detail::split(keys.copy()), until};
    }
    // Throws refused unless this was a message of a stream of this author.
    shown check_evidence(view author, view message, view evidence) const {
        std::uint64_t position = 0;
        detail::result stream, label;
        detail::check(hpt_check_evidence(raw(), author, message, evidence, &position, &stream.b, &label.b));
        return {position, stream.copy(), label.copy()};
    }
    // Throws refused unless this grant counts now.
    void check_grant(view grant) const { detail::check(hpt_check_grant(raw(), grant)); }
    // Check a grant, and remember it until it ends, so that proofs need not contain it. See granted. Anybody can make
    // grants, so look at the grantor first if this one comes from a stranger.
    void record(view grant) const { detail::check(hpt_record(raw(), grant)); }
    // Check a revocation, and remember it for good. It counts only where this was called, so every place needs it. It
    // does no harm if it arrives twice or late. See revocation and revocation_of_all. Anybody can revoke what they
    // signed themselves, so look at the revocation_author first if this one comes from a stranger.
    void revoke(view revocation) const { detail::check(hpt_revoke(raw(), revocation)); }
};

// place::digest for a content that arrives in pieces, for example from a large file: add each of them, then finish.
class digester {
    detail::handle<hpt_digester, hpt_digester_free> h_;

public:
    digester(const place &place, std::uint8_t kind) {
        hpt_digester *h = nullptr;
        detail::check(hpt_digester_new(place.raw(), kind, &h));
        h_.reset(h);
    }
    void add(view piece) { detail::check(hpt_digester_add(h_.get(), piece)); }
    // The digest. The digester is used up then.
    bytes finish() {
        return detail::get([&](hpt_bytes *out) { return hpt_digester_finish(h_.release(), out); });
    }
};

// ---- Signers ----

// A private key that the library holds. Many threads can use it at the same time.
class key final : public signer {
    detail::handle<hpt_key, hpt_key_free> h_;
    bytes authority_;

    template <class Call> static key make(Call call) {
        hpt_key *h = nullptr;
        detail::check(call(&h));
        return key(h);
    }
    explicit key(hpt_key *h) : h_(h) {
        authority_ = detail::get([&](hpt_bytes *out) { return hpt_key_authority(h, out); });
    }

public:
    key(std::int32_t algorithm, view private_key)
        : key(make([&](hpt_key **out) { return hpt_key_new(algorithm, private_key, out); })) {}
    // A new private key, to keep in a safe place.
    static bytes new_private(std::int32_t algorithm) {
        return detail::get([&](hpt_bytes *out) { return hpt_keygen(algorithm, out); });
    }
    // A new key that is gone when the program ends.
    static key generate(std::int32_t algorithm) { return key(algorithm, new_private(algorithm)); }
    // The key in a file that "hapteron keygen" made.
    static key open(const std::string &path) {
        return make([&](hpt_key **out) { return hpt_key_open(path.c_str(), out); });
    }
#ifndef _WIN32
    // A key that a hapterond keeps in another process. That hapterond works for one domain, and refuses to sign for
    // another one. With alone, every proof has a signature of its own. Without it, statements that wait at the same
    // time share one, and their proofs are lists. Some verifiers cannot check lists, for example contracts on a
    // blockchain.
    static key remote(const std::string &socket, const std::string &name, bool alone = false) {
        return make([&](hpt_key **out) { return hpt_key_remote(socket.c_str(), name.c_str(), alone, out); });
    }
#endif
    // For many threads: what they want to have signed for this place at the same time shares a signature. At most this
    // many statements wait.
    static key shared(const place &place, key inner, std::size_t most = 100000) {
        return make([&](hpt_key **out) { return hpt_key_shared(place.raw(), inner.h_.release(), most, out); });
    }
    const bytes &authority() const override { return authority_; }
    bytes prove(const place &place, std::uint8_t kind, view content) const override {
        return detail::get([&](hpt_bytes *out) { return hpt_key_prove(place.raw(), h_.get(), kind, content, out); });
    }
    // The same for the digest of a content. Not for keys that are remote or shared, because these need the content.
    bytes prove_digest(view digest) const {
        return detail::get([&](hpt_bytes *out) { return hpt_key_prove_digest(h_.get(), digest, out); });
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
inline bytes threshold(std::uint64_t need, const std::vector<view> &members) {
    if (need > UINT32_MAX) throw refused(HPT_R_ARGUMENT);
    std::vector<hpt_view> v(members.begin(), members.end());
    return detail::get([&](hpt_bytes *out) { return hpt_threshold(std::uint32_t(need), v.data(), v.size(), out); });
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
    group(std::uint64_t need, std::vector<member> members) : members_(std::move(members)) {
        std::vector<view> names;
        for (const auto &m : members_) names.push_back(m.present ? m.present->authority() : m.absent);
        authority_ = threshold(need, names);
    }
    const bytes &authority() const override { return authority_; }
    bytes prove(const place &place, std::uint8_t kind, view content) const override {
        if (members_.empty()) throw refused(HPT_R_ARGUMENT);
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
            [&](hpt_bytes *out) { return hpt_limited(place.raw(), kind, view(detail::at(signer_).authority()), out); });
    }
    const bytes &authority() const override { return authority_; }
    bytes prove(const place &place, std::uint8_t kind, view content) const override {
        bytes proof = detail::at(signer_).prove(place, kind, content);
        return detail::get([&](hpt_bytes *out) { return hpt_limited_proof(content, view(proof), out); });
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

// ---- Grants and revocations. Each of them is one byte string, to be stored and sent ----

namespace detail {

// A grant or a revocation with the proof of its author. call makes one without a proof, and the content that the author
// has to sign.
template <class Call> bytes signed_by(const place &place, const signer &author, std::uint8_t kind, Call call) {
    result frame, content;
    check(call(&frame.b, &content.b));
    bytes proof = author.prove(place, kind, content.copy());
    return get([&](hpt_bytes *out) { return hpt_signed(view(frame.copy()), view(proof), out); });
}

}  // namespace detail

// The signer `grantor` lets the authority `grantee` sign for it, from one second to another, both included. Let the
// grant begin some minutes ago, because clocks differ.
inline bytes make_grant(
    const place &place, const signer &grantor, view grantee, std::uint64_t since, std::uint64_t until) {
    return detail::signed_by(place, grantor, HPT_GRANT, [&](hpt_bytes *grant, hpt_bytes *content) {
        return hpt_grant(place.raw(), view(grantor.authority()), grantee, since, until, grant, content);
    });
}

// What a grant says: the grantor lets the grantee sign for it, from one second to another, both included. epoch is how
// often the grantor had ended everything before.
struct grant {
    bytes grantor, grantee;
    std::uint64_t since, until, epoch;

    // This does not check the grant. See place::check_grant.
    static grant read(view data) {
        detail::result grantor, grantee;
        grant g{};
        detail::check(hpt_grant_read(data, &grantor.b, &grantee.b, &g.since, &g.until, &g.epoch));
        g.grantor = grantor.copy(), g.grantee = grantee.copy();
        return g;
    }
};

// The proof of the grantee and the grant together are a proof of the grantor. With recorded, the result is short,
// because it does not contain the grant, but it convinces only places that have recorded the grant.
inline bytes granted_proof(const place &place, view grant, view proof, bool recorded = false) {
    return detail::get([&](hpt_bytes *out) { return hpt_granted_proof(place.raw(), grant, recorded, proof, out); });
}

// A signer that got a grant, and signs for the grantor. A grant for another key is refused with HPT_R_OTHER_KEY. For
// recorded, see granted_proof.
class granted final : public signer {
    bytes grant_, grantor_;
    std::shared_ptr<const signer> signer_;
    bool recorded_;

public:
    granted(bytes grant, std::shared_ptr<const signer> inner, bool recorded = false)
        : grant_(std::move(grant)), signer_(std::move(inner)), recorded_(recorded) {
        auto says = hapteron::grant::read(grant_);
        if (says.grantee != detail::at(signer_).authority()) throw refused(HPT_R_OTHER_KEY);
        grantor_ = std::move(says.grantor);
    }
    const bytes &authority() const override { return grantor_; }
    bytes prove(const place &place, std::uint8_t kind, view content) const override {
        return granted_proof(place, grant_, detail::at(signer_).prove(place, kind, content), recorded_);
    }
};

// The signer `author` ends a grant that it signed, or a stream. frame is the grant, or the first frame of the stream.
// The result is for place::revoke.
inline bytes revocation(const place &place, const signer &author, view frame) {
    return detail::signed_by(place, author, HPT_REVOKE, [&](hpt_bytes *revocation, hpt_bytes *request) {
        return hpt_revocation(place.raw(), view(author.authority()), frame, revocation, request);
    });
}

// The signer `author` ends every grant and every stream that it signed so far. The result is for place::revoke.
//
// Single messages that it signed go on to count: whoever does not want that has to stop trusting the author.
//
// Give the result to the place of the author as well, and let that one have a store. Otherwise the author goes on to
// make grants and streams that all others refuse with HPT_R_OLD_EPOCH.
inline bytes revocation_of_all(const place &place, const signer &author) {
    return detail::signed_by(place, author, HPT_REVOKE_ALL, [&](hpt_bytes *revocation, hpt_bytes *request) {
        return hpt_revocation_of_all(place.raw(), view(author.authority()), revocation, request);
    });
}
// Whose revocation this is. This does not check it.
inline bytes revocation_author(view revocation) {
    return detail::get([&](hpt_bytes *out) { return hpt_revocation_author(revocation, out); });
}

// ---- Streams ----

// A reader asks for a stream. Send frame() to the source. Each offer is a seal and a key agreement, the best one first.
// With an empty list, there is no key, and nothing is encrypted. Nobody encrypts for a reader that does not say who it
// is. The invitation counts until `until`, or for ten minutes if that is 0: the clock of the source may be ahead.
class invitation {
    detail::handle<hpt_invitation, hpt_invitation_free> h_;
    bytes frame_;

public:
    explicit invitation(const place &place, const signer *me = nullptr, std::uint64_t until = 0,
                        const std::vector<hpt_offer> &offers = {{HPT_AES_256_GCM, HPT_X_WING}}) {
        hpt_invitation *h = nullptr;
        bytes content = detail::get([&](hpt_bytes *out) {
            view name = me ? view(me->authority()) : view();
            std::uint64_t end = until ? until : place.time() + 600;
            return hpt_invitation_new(place.raw(), name, end, offers.data(), offers.size(), &h, out);
        });
        h_.reset(h);
        bytes proof = me ? me->prove(place, HPT_INVITE, content) : bytes();
        frame_ = detail::get([&](hpt_bytes *out) { return hpt_invitation_frame(h_.get(), view(proof), out); });
    }
    const bytes &frame() const { return frame_; }
    const hpt_invitation *raw() const { return h_.get(); }
};

// The source checked an invitation and agreed on a key. Look whether reader() is welcome before you go on. An answer is
// for one stream.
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
    std::uint8_t order = HPT_EVERY;  // HPT_EVERY: all arrive in order. HPT_ANY: some may be lost, and in any order
    std::uint32_t window = 1000;     // how many messages may wait for a checkpoint, 0: no checkpoints
    bytes audience;                  // the only authority that may read. An invitation decides this if there is one
    bytes label;                     // for the application
    bytes signer;                    // another authority that signs the checkpoints
    std::uint64_t since = 0;         // the first second in which the stream counts, ...
    std::uint64_t until = 0;         // ... and the last one
    bool introduce = false;          // send the author's authority along, for readers that know only its hash
};

// The sending side of a stream. Send frame() first. One thread at a time. The place has to live longer.
class source {
    const place *place_;
    detail::handle<hpt_source, hpt_source_free> h_;
    bytes frame_, stream_;
    std::uint64_t until_ = 0;
    bool encrypted_ = false;

public:
    source(const place &place, const signer &author, const terms &t, std::optional<answer> a = {}) : place_(&place) {
        if (a && !a->h_) throw refused(HPT_R_ARGUMENT);  // for the library, there would be no answer, and so no key
        hpt_terms raw{t.order, t.introduce, t.window, view(t.audience), view(t.label), view(t.signer), t.since,
                      t.until};
        hpt_draft *d = nullptr;
        bytes content = detail::get([&](hpt_bytes *out) {
            return hpt_draft_new(place.raw(), view(author.authority()), &raw, a ? a->h_.release() : nullptr, &d, out);
        });
        detail::handle<hpt_draft, hpt_draft_free> draft(d);
        bytes proof = author.prove(place, HPT_OPEN, content);
        hpt_source *h = nullptr;
        frame_ = detail::get([&](hpt_bytes *out) { return hpt_source_new(draft.release(), view(proof), &h, out); });
        h_.reset(h);
        detail::result stream;
        std::uint8_t encrypted = 0;
        detail::check(hpt_source_about(h, &stream.b, &until_, &encrypted));
        stream_ = stream.copy(), encrypted_ = encrypted == 1;
    }
    // The first frame. revocation needs it to end the stream.
    const bytes &frame() const { return frame_; }
    // What the stream is known by.
    const bytes &stream() const { return stream_; }
    // The last second in which the stream counts, which is not after the end of a grant that was used to open it.
    std::uint64_t until() const { return until_; }
    // Whether messages are encrypted.
    bool encrypted() const { return encrypted_; }
    // The bytes that a frame needs besides the message.
    std::size_t overhead() const { return hpt_source_overhead(h_.get()); }
    // How many messages fit before a checkpoint has to be sent.
    std::size_t room() const { return hpt_source_room(h_.get()); }
    // Write the frame for a message to out, and say how long it is. The message may be in the same buffer. Not for
    // streams for everybody in any order.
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
    // One signature for everything since the last time. The first frame is the checkpoint, the others are the messages
    // that were added. These may be lost or change places, but each of them needs the checkpoint: it is best sent
    // several times. last: nothing follows. If this throws, the messages wait again.
    std::vector<bytes> checkpoint(const signer &signer, bool last = false) {
        bytes content = cut(last);
        try {
            return confirm(signer.prove(*place_, HPT_CHECKPOINT, content));
        } catch (...) {
            put_back();
            throw;
        }
    }
    // The first half of checkpoint: the content of the statement HPT_CHECKPOINT that has to be signed. The stream can
    // go on in the meantime.
    bytes cut(bool last = false) {
        return detail::get([&](hpt_bytes *out) { return hpt_source_cut(h_.get(), last, out); });
    }
    // The second half of checkpoint: the frames to send. This refuses a proof that no reader would accept. Then call it
    // again with the right one, or put_back.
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
    bytes author;                                  // who the stream has to come from, ...
    bytes author_id;                               // ... or only the hash of it, if the stream introduces its author
    bytes me;                                      // the authority of this reader
    const class invitation *invitation = nullptr;  // the invitation that the stream answers
    std::uint32_t window = 1 << 20;                // the most messages that may wait for a checkpoint
    std::uint32_t keep = 0;                        // how many of the newest checkpoints to keep, for evidence
};

// What a frame brought. kind is HPT_EVENT_MESSAGE, HPT_EVENT_UNPROVEN, HPT_EVENT_CHECKPOINT or HPT_EVENT_END, and
// message lies inside the frame.
struct event {
    std::uint8_t kind;
    std::uint64_t position;
    view message;
};

// The receiving side of a stream. One thread at a time.
class reader {
    detail::handle<hpt_reader, hpt_reader_free> h_;
    bytes author_, stream_, label_;
    std::vector<bytes> signers_;
    std::uint64_t until_ = 0;
    bool encrypted_ = false;

public:
    reader(const place &place, const expect &e, view frame) {
        const hpt_invitation *asked = e.invitation ? e.invitation->raw() : nullptr;
        if (e.invitation && !asked) throw refused(HPT_R_ARGUMENT);  // for the library, there would be no invitation
        hpt_expect raw{view(e.author), view(e.author_id), view(e.me), asked, e.window, e.keep};
        hpt_reader *h = nullptr;
        detail::check(hpt_reader_new(place.raw(), &raw, frame, &h));
        h_.reset(h);
        detail::result author, stream, label, keys;
        std::uint8_t encrypted = 0;
        detail::check(hpt_reader_about(h, &author.b, &stream.b, &label.b, &keys.b, &until_, &encrypted));
        author_ = author.copy(), stream_ = stream.copy(), label_ = label.copy();
        signers_ = detail::split(keys.copy()), encrypted_ = encrypted == 1;
    }
    const bytes &author() const { return author_; }
    // What the stream is known by.
    const bytes &stream() const { return stream_; }
    const bytes &label() const { return label_; }
    // The keys that signed the opening, as in the struct signers.
    const std::vector<bytes> &signers() const { return signers_; }
    // The last second in which the stream counts, which is not after the end of a grant that was used to open it.
    std::uint64_t until() const { return until_; }
    // Whether messages are encrypted.
    bool encrypted() const { return encrypted_; }
    // Read a frame. An encrypted message is decrypted in place, and the frame may be overwritten even if it is refused.
    // The reader itself does not change then.
    event take(std::uint8_t *frame, std::size_t length) {
        if (length == 0) throw refused(HPT_R_MALFORMED);
        hpt_event e;
        detail::check(hpt_reader_take(h_.get(), frame, length, &e));
        return {e.kind, e.position, view(frame + e.offset, e.length)};
    }
    event take(bytes &frame) { return take(frame.data(), frame.size()); }
    // Check the checkpoints that arrived. In a stream in order, one signature covers all of them. If one of them is not
    // genuine, this throws, but the others count all the same.
    void settle() { detail::check(hpt_reader_settle(h_.get())); }
    // In a stream in order, all messages below this position are proven by a signature.
    std::uint64_t proven() const { return hpt_reader_proven(h_.get()); }
    // Whether the sender said that nothing follows. If it said so with a checkpoint, settle has checked it.
    bool ended() const { return hpt_reader_ended(h_.get()) == 1; }
    // Something that proves one message to others. The checkpoint that covers it has to be among those that are kept.
    // frame is needed for streams for everybody in any order.
    bytes evidence(std::uint64_t position, view frame = {}) const {
        return detail::get([&](hpt_bytes *out) { return hpt_reader_evidence(h_.get(), position, frame, out); });
    }
};

}  // namespace hapteron
