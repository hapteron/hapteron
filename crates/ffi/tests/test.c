/* Uses every function of hapteron.h. */
#include "hapteron.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); exit(1); } } while (0)
#define FINE(x) do { int32_t c_ = (x); if (c_) { fprintf(stderr, "line %d: %s\n", __LINE__, hpt_reason(c_)); exit(1); } } while (0)
#define REFUSED(x, why) do { int32_t c_ = (x); if (!c_ || strcmp(hpt_reason(c_), why)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, hpt_reason(c_)); exit(1); } } while (0)

static const hpt_view NOTHING = {NULL, 0};
static hpt_view view(hpt_bytes b) { hpt_view v = {b.data, b.length}; return v; }
static hpt_view str(const char *s) { hpt_view v = {(const uint8_t *)s, strlen(s)}; return v; }
static int same(hpt_bytes a, hpt_bytes b) { return a.length == b.length && !memcmp(a.data, b.data, a.length); }

static hpt_key *make(int32_t algorithm) {
    hpt_bytes private_key;
    hpt_key *k = NULL;
    FINE(hpt_keygen(algorithm, &private_key));
    FINE(hpt_key_new(algorithm, view(private_key), &k));
    hpt_release(private_key);
    return k;
}

static hpt_bytes authority(const hpt_key *k) { hpt_bytes a; FINE(hpt_key_authority(k, &a)); return a; }

static hpt_bytes prove(const hpt_place *p, const hpt_key *k, uint8_t kind, hpt_view content) {
    hpt_bytes proof;
    FINE(hpt_key_prove(p, k, kind, content, &proof));
    return proof;
}

static void keys(const hpt_place *p) {
    const int32_t all[] = {HPT_ML_DSA_44, HPT_ML_DSA_65, HPT_ML_DSA_87, HPT_ED25519, HPT_P256};
    for (size_t i = 0; i < sizeof all / sizeof *all; i++) {
        hpt_key *k = make(all[i]);
        hpt_bytes a = authority(k), proof = prove(p, k, HPT_MESSAGE, str("hello")), b;
        FINE(hpt_verify(p, view(a), HPT_MESSAGE, str("hello"), view(proof)));
        REFUSED(hpt_verify(p, view(a), HPT_MESSAGE, str("hallo"), view(proof)), "invalid signature");
        REFUSED(hpt_verify(p, view(a), HPT_OPEN, str("hello"), view(proof)), "invalid signature");
        CHECK(hpt_verify(p, view(a), 99, str("hello"), view(proof)) == 1002);

        /* the same out of a bare public key and a bare signature */
        hpt_view public_key = {a.data + 5, a.length - 5}, signature = {proof.data + 1, proof.length - 1};
        FINE(hpt_authority(all[i], public_key, &b));
        CHECK(same(a, b));
        hpt_release(b);
        FINE(hpt_proof(signature, &b));
        CHECK(same(proof, b));
        hpt_release(b); hpt_release(a); hpt_release(proof); hpt_key_free(k);
    }
    hpt_bytes d;
    FINE(hpt_digest(p, HPT_MESSAGE, str("hello"), &d));
    CHECK(d.length == 32);
    hpt_release(d);
    hpt_key *none = NULL;
    CHECK(hpt_key_new(12345, str("x"), &none) && hpt_key_new(HPT_ED25519, str("x"), &none) && !none);
    CHECK(hpt_key_remote("/nowhere", "x", &none) == 1001 && !none);
    CHECK(hpt_key_prove(p, NULL, HPT_MESSAGE, NOTHING, &d) == 1002);
}

static void many(const hpt_place *p) {
    const hpt_view contents[3] = {str("a"), str("b"), NOTHING};
    hpt_bytes proofs[3], root, proof;
    hpt_key *k = make(HPT_ML_DSA_65), *shared = NULL;
    hpt_bytes a = authority(k);
    for (int form = 0; form < 3; form++) {
        if (form == 0) {
            FINE(hpt_list(p, HPT_MESSAGE, contents, 3, &root));
            proof = prove(p, k, HPT_LIST, view(root));
            FINE(hpt_list_proofs(p, HPT_MESSAGE, contents, 3, view(proof), proofs));
            hpt_release(root); hpt_release(proof);
        } else {
            FINE(hpt_key_prove_all(p, k, HPT_MESSAGE, contents, 3, proofs));
        }
        for (int i = 0; i < 3; i++) {
            FINE(hpt_verify(p, view(a), HPT_MESSAGE, contents[i], view(proofs[i])));
            CHECK(hpt_verify(p, view(a), HPT_MESSAGE, contents[(i + 1) % 3], view(proofs[i])) != 0);
            hpt_release(proofs[i]);
        }
        if (form == 1) {
            FINE(hpt_key_shared(p, k, 100, &shared));
            k = shared;
        }
    }
    hpt_key_free(k); hpt_release(a);
}

static void combined(hpt_place *p) {
    hpt_key *k[2] = {make(HPT_ML_DSA_65), make(HPT_ED25519)};
    hpt_bytes a[2] = {authority(k[0]), authority(k[1])}, both, any, id, parts[2], proof, limited, content, evidence;
    hpt_view members[2] = {view(a[0]), view(a[1])}, shown[2];
    FINE(hpt_threshold(2, members, 2, &both));
    FINE(hpt_threshold(1, members, 2, &any));
    CHECK(hpt_threshold(3, members, 2, &id) != 0);
    for (int i = 0; i < 2; i++) { parts[i] = prove(p, k[i], HPT_MESSAGE, str("x")); shown[i] = view(parts[i]); }
    FINE(hpt_threshold_proof(shown, 2, &proof));
    FINE(hpt_verify(p, view(both), HPT_MESSAGE, str("x"), view(proof)));
    FINE(hpt_verify(p, view(any), HPT_MESSAGE, str("x"), view(proof)));
    hpt_release(proof);
    shown[0] = NOTHING;
    FINE(hpt_threshold_proof(shown, 2, &proof));
    FINE(hpt_verify(p, view(any), HPT_MESSAGE, str("x"), view(proof)));
    REFUSED(hpt_verify(p, view(both), HPT_MESSAGE, str("x"), view(proof)), "too few members took part");
    hpt_release(proof);

    FINE(hpt_limited(p, HPT_MESSAGE, view(a[1]), &limited));
    FINE(hpt_limited_proof(str("x"), view(parts[1]), &proof));
    FINE(hpt_verify(p, view(limited), HPT_MESSAGE, str("x"), view(proof)));
    REFUSED(hpt_verify(p, view(limited), HPT_CHECKPOINT, str("x"), view(proof)), "outside a restriction");

    /* the first key gives its word to the second one, but only for messages */
    hpt_bytes granted;
    FINE(hpt_grant(p, view(a[0]), view(limited), 50, 150, &content));
    evidence = prove(p, k[0], HPT_GRANT, view(content));
    FINE(hpt_granted_proof(p, view(limited), 50, 150, view(evidence), view(proof), &granted));
    FINE(hpt_verify(p, view(a[0]), HPT_MESSAGE, str("x"), view(granted)));
    REFUSED(hpt_verify(p, view(a[0]), HPT_CHECKPOINT, str("x"), view(granted)), "outside a restriction");
    hpt_place_set_time(p, 151);
    REFUSED(hpt_verify(p, view(a[0]), HPT_MESSAGE, str("x"), view(granted)), "too early or too late");
    hpt_place_set_time(p, 100);
    size_t length = granted.length;
    hpt_release(granted);
    FINE(hpt_granted_proof(p, view(limited), 50, 150, NOTHING, view(proof), &granted));
    CHECK(granted.length < length / 10);
    CHECK(hpt_verify(p, view(a[0]), HPT_MESSAGE, str("x"), view(granted)) != 0);
    CHECK(hpt_record(p, view(a[0]), view(limited), 50, 151, view(evidence)) != 0);
    FINE(hpt_record(p, view(a[0]), view(limited), 50, 150, view(evidence)));
    FINE(hpt_verify(p, view(a[0]), HPT_MESSAGE, str("x"), view(granted)));

    /* and takes it back */
    hpt_bytes digest, request;
    FINE(hpt_digest(p, HPT_GRANT, view(content), &digest));
    request = prove(p, k[1], HPT_REVOKE, view(digest));
    CHECK(hpt_revoke(p, view(a[0]), HPT_GRANT, view(content), view(request)) != 0);
    CHECK(hpt_revoke(p, view(a[1]), HPT_GRANT, view(content), view(request)) != 0);
    hpt_release(request);
    request = prove(p, k[0], HPT_REVOKE, view(digest));
    FINE(hpt_revoke(p, view(a[0]), HPT_GRANT, view(content), view(request)));
    REFUSED(hpt_verify(p, view(a[0]), HPT_MESSAGE, str("x"), view(granted)), "revoked");
    hpt_release(request); hpt_release(granted); hpt_release(evidence); hpt_release(content);

    /* everything at once */
    FINE(hpt_grant(p, view(a[1]), view(a[0]), 50, 150, &content));
    evidence = prove(p, k[1], HPT_GRANT, view(content));
    FINE(hpt_granted_proof(p, view(a[0]), 50, 150, view(evidence), view(parts[0]), &granted));
    FINE(hpt_verify(p, view(a[1]), HPT_MESSAGE, str("x"), view(granted)));
    hpt_release(content);
    FINE(hpt_revoke_all_content(p, view(a[1]), &content));
    request = prove(p, k[1], HPT_REVOKE_ALL, view(content));
    FINE(hpt_revoke_all(p, view(a[1]), view(request)));
    CHECK(hpt_revoke_all(p, view(a[1]), view(request)) != 0);
    CHECK(hpt_verify(p, view(a[1]), HPT_MESSAGE, str("x"), view(granted)) != 0);
    FINE(hpt_verify(p, view(a[1]), HPT_MESSAGE, str("x"), view(parts[1])));

    FINE(hpt_id(p, view(both), &id));
    CHECK(id.length == 32);
    hpt_release(id); hpt_release(both); hpt_release(any); hpt_release(proof); hpt_release(limited);
    hpt_release(content); hpt_release(evidence); hpt_release(granted); hpt_release(request); hpt_release(digest);
    for (int i = 0; i < 2; i++) { hpt_release(a[i]); hpt_release(parts[i]); hpt_key_free(k[i]); }
}

/* One stream with 100 messages. seal 0: for everybody. damage: a message is changed on the way. Without a key, a stream in
 * order notices that only at the checkpoint. */
static void stream(hpt_place *p, uint8_t order, int32_t seal, uint32_t window, int damage) {
    hpt_key *author = make(HPT_ML_DSA_65), *me = make(HPT_ED25519);
    hpt_bytes a = authority(author), m = authority(me), content, proof, asked, who, first, f, evidence, opening, id;
    hpt_invitation *invitation = NULL;
    hpt_answer *answer = NULL;
    hpt_draft *draft = NULL;
    hpt_source *source = NULL;
    hpt_reader *reader = NULL, *other = NULL;
    hpt_event e;

    hpt_offer offers[2] = {{seal, HPT_X_WING}, {HPT_AES_256_GCM, HPT_ML_KEM_768}};
    FINE(hpt_invitation_new(p, view(m), 200, offers, seal ? 2 : 0, &invitation, &content));
    proof = prove(p, me, HPT_INVITE, view(content));
    FINE(hpt_invitation_frame(invitation, view(proof), &asked));
    hpt_release(content); hpt_release(proof);
    FINE(hpt_accept(p, view(asked), &answer, &who));
    CHECK(same(who, m));
    hpt_terms terms = {0};
    terms.order = order; terms.window = window; terms.label = str("test"); terms.until = 200; terms.introduce = 1;
    FINE(hpt_draft_new(p, view(a), &terms, answer, &draft, &opening));
    proof = prove(p, author, HPT_OPEN, view(opening));
    FINE(hpt_source_new(draft, view(proof), &source, &first));
    hpt_release(proof);

    hpt_expect expect = {view(m), NOTHING, view(m), invitation, window, 3};
    REFUSED(hpt_reader_new(p, &expect, view(first), &other), "opened by somebody else");
    expect.author = NOTHING;
    CHECK(hpt_reader_new(p, &expect, view(first), &other) == 1002 && !other);
    FINE(hpt_id(p, view(a), &id));
    expect.author_id = view(id);
    FINE(hpt_reader_new(p, &expect, view(first), &reader));
    hpt_bytes about[3], digest;
    FINE(hpt_reader_about(reader, &about[0], &about[1], &about[2]));
    FINE(hpt_digest(p, HPT_OPEN, view(opening), &digest));
    CHECK(same(about[0], a) && same(about[1], digest) && about[2].length == 4 && !memcmp(about[2].data, "test", 4));
    FINE(hpt_reader_about(reader, NULL, NULL, NULL));
    for (int i = 0; i < 3; i++) hpt_release(about[i]);

    int apart = order == HPT_ANY && seal == 0;
    size_t n = 0;
    hpt_bytes frames[100];
    for (int i = 0; i < 100; i++) {
        char text[20];
        snprintf(text, sizeof text, "message %d", i);
        CHECK(hpt_source_room(source) == (window ? window - (size_t)i : SIZE_MAX));
        if (apart) {
            FINE(hpt_source_add(source, str(text)));
            continue;
        }
        uint8_t out[200];
        CHECK(hpt_source_overhead(source) + strlen(text) <= sizeof out);
        REFUSED(hpt_source_data(source, str(text), out, 9, &n), "the buffer is too small");
        FINE(hpt_source_data(source, str(text), out, sizeof out, &n));
        CHECK(n == strlen(text) + hpt_source_overhead(source));
        if (seal || (damage && i == 50)) {
            uint8_t copy[200];
            memcpy(copy, out, n);
            copy[n - 1] ^= 1;
            CHECK((hpt_reader_take(reader, copy, n, &e) != 0) == (seal != 0));
            if (damage) continue;
        }
        FINE(hpt_reader_take(reader, out, n, &e));
        CHECK(e.kind == (seal ? HPT_EVENT_MESSAGE : HPT_EVENT_UNPROVEN) && e.position == (uint64_t)i);
        CHECK(e.length == strlen(text) && (damage || !memcmp(out + e.offset, text, e.length)));
        CHECK(hpt_reader_take(reader, out, n, &e) != 0);
    }
    if (window) {
        REFUSED(hpt_source_checkpoint(source, NOTHING, &f), "nothing to sign");
        FINE(hpt_source_cut(source, !apart, &content));
        REFUSED(hpt_source_cut(source, 0, &f), "too much is waiting already");
        FINE(hpt_source_put_back(source));
        REFUSED(hpt_source_put_back(source), "nothing to sign");
        hpt_release(content);
        FINE(hpt_source_cut(source, !apart, &content));
        proof = prove(p, author, HPT_CHECKPOINT, view(content));
        FINE(hpt_source_checkpoint(source, view(proof), &f));
        hpt_release(content); hpt_release(proof);
        if (damage) {
            REFUSED(hpt_reader_take(reader, f.data, f.length, &e), "the checkpoint does not match what was read");
        } else {
            FINE(hpt_reader_take(reader, f.data, f.length, &e));
            CHECK(e.kind == HPT_EVENT_CHECKPOINT && hpt_reader_proven(reader) == 0);
        }
        FINE(hpt_reader_settle(reader));
        CHECK(hpt_reader_proven(reader) == (damage || apart ? 0u : 100u));
        hpt_release(f);
        for (int i = 0; i < 100 && apart; i++) FINE(hpt_source_next(source, &frames[i]));
        FINE(hpt_source_next(source, &f));
        CHECK(!f.data && !f.length);
        for (int i = 99; i >= 0 && apart; i -= 2) { /* backwards, and only every other one */
            FINE(hpt_reader_take(reader, frames[i].data, frames[i].length, &e));
            CHECK(e.kind == HPT_EVENT_MESSAGE && e.position == (uint64_t)i);
        }
        if (!damage) {
            uint64_t position = 0;
            hpt_bytes same_stream, label;
            hpt_view v = NOTHING;
            FINE(hpt_reader_evidence(reader, 17, apart ? view(frames[17]) : v, &evidence));
            FINE(hpt_check_evidence(p, view(a), str("message 17"), view(evidence), &position, &same_stream, &label));
            CHECK(position == 17 && same(same_stream, digest) && label.length == 4);
            hpt_release(same_stream); hpt_release(label);
            CHECK(hpt_check_evidence(p, view(a), str("message 18"), view(evidence), &position, NULL, NULL) != 0);
            proof = prove(p, author, HPT_REVOKE, view(digest));
            FINE(hpt_revoke(p, view(a), HPT_OPEN, view(opening), view(proof)));
            REFUSED(hpt_check_evidence(p, view(a), str("message 17"), view(evidence), &position, NULL, NULL),
                    "revoked");
            hpt_release(proof); hpt_release(evidence);
        }
        for (int i = 0; i < 100 && apart; i++) hpt_release(frames[i]);
    } else {
        FINE(hpt_source_end(source, &f));
        FINE(hpt_reader_take(reader, f.data, f.length, &e));
        CHECK(e.kind == HPT_EVENT_END);
        hpt_release(f);
        hpt_place_set_time(p, 201);
        REFUSED(hpt_accept(p, view(asked), &answer, NULL), "too early or too late");
        hpt_place_set_time(p, 100);
    }
    hpt_release(a); hpt_release(m); hpt_release(asked); hpt_release(who); hpt_release(first); hpt_release(opening);
    hpt_release(digest); hpt_release(id);
    hpt_invitation_free(invitation); hpt_source_free(source); hpt_reader_free(reader); hpt_key_free(author); hpt_key_free(me);
}

/* An algorithm that is not trusted any more */
static void retired(void) {
    hpt_place *old = NULL, *new = NULL;
    FINE(hpt_place_new(str("test"), HPT_SHA_384, NULL, &old));
    FINE(hpt_place_new(str("test"), HPT_SHA_384, NULL, &new));
    FINE(hpt_place_without(new, HPT_ED25519));
    CHECK(hpt_place_without(new, HPT_ED25519) != 0);
    hpt_key *k = make(HPT_ED25519);
    hpt_bytes a = authority(k), proof = prove(old, k, HPT_MESSAGE, str("x")), d;
    FINE(hpt_verify(old, view(a), HPT_MESSAGE, str("x"), view(proof)));
    REFUSED(hpt_verify(new, view(a), HPT_MESSAGE, str("x"), view(proof)), "unknown algorithm");
    FINE(hpt_digest(new, HPT_MESSAGE, str("x"), &d));
    CHECK(d.length == 48);
    hpt_release(a); hpt_release(proof); hpt_release(d); hpt_key_free(k); hpt_place_free(old); hpt_place_free(new);
}

/* An algorithm that the library does not have. This one is good for nothing but tests: anybody can sign. */
enum { TOY = -70999 };
static int32_t toy(void *context, const uint8_t *key, size_t key_length, const uint8_t *digest, size_t digest_length,
                   const uint8_t *signature, size_t signature_length) {
    ++*(int *)context;
    if (signature_length != digest_length) return 0;
    for (size_t i = 0; i < digest_length; i++)
        if (signature[i] != (uint8_t)(digest[i] ^ key[i % key_length])) return 0;
    return 1;
}
static void forget(void *context) { *(int *)context = -1; }

static void outside(void) {
    hpt_place *p = NULL, *plain = NULL;
    int asked = 0, unused = 0;
    FINE(hpt_place_new(str("test"), HPT_SHA_256, NULL, &p));
    FINE(hpt_place_new(str("test"), HPT_SHA_256, NULL, &plain));
    FINE(hpt_place_with_signature(p, TOY, toy, &asked, forget));
    CHECK(hpt_place_with_signature(p, 0, toy, &unused, forget) == HPT_R_ARGUMENT && unused == -1);
    unused = 0;
    CHECK(hpt_place_with_signature(p, TOY, NULL, &unused, forget) == HPT_R_ARGUMENT && unused == -1);
    hpt_bytes a, d, proof;
    FINE(hpt_authority(TOY, str("key"), &a));
    FINE(hpt_digest(p, HPT_MESSAGE, str("x"), &d));
    for (size_t i = 0; i < d.length; i++) d.data[i] ^= (uint8_t)"key"[i % 3];
    FINE(hpt_proof(view(d), &proof));
    FINE(hpt_verify(p, view(a), HPT_MESSAGE, str("x"), view(proof)));
    REFUSED(hpt_verify(p, view(a), HPT_MESSAGE, str("y"), view(proof)), "invalid signature");
    REFUSED(hpt_verify(plain, view(a), HPT_MESSAGE, str("x"), view(proof)), "unknown algorithm");
    CHECK(asked == 2);
    hpt_release(a); hpt_release(d); hpt_release(proof); hpt_place_free(plain);
    hpt_place_free(p);
    CHECK(asked == -1);
}

int main(void) {
    CHECK(hpt_version() == HPT_VERSION);
    hpt_place *p = NULL;
    FINE(hpt_place_new(str("test"), HPT_SHA_256, NULL, &p));
    hpt_place_set_time(p, 100);
    keys(p);
    many(p);
    combined(p);
    stream(p, HPT_EVERY, 0, 100, 0);
    stream(p, HPT_EVERY, 0, 100, 1);
    stream(p, HPT_ANY, 0, 100, 0);
    stream(p, HPT_EVERY, HPT_AES_256_GCM, 100, 0);
    stream(p, HPT_EVERY, HPT_HMAC_SHA_256, 0, 0);
    stream(p, HPT_ANY, HPT_AES_256_GMAC, 0, 0);
    stream(p, HPT_ANY, HPT_CHACHA20_POLY1305, 0, 0);
    retired();
    outside();
    hpt_place *none = NULL;
    CHECK(hpt_place_new(str("test"), HPT_SHA_256, "/nowhere/at/all", &none) == 1001);
    CHECK(hpt_place_new(str("test"), 0, NULL, &none) != 0 && !none);
    hpt_place_free(p);
    hpt_place_free(NULL); hpt_key_free(NULL); hpt_source_free(NULL); hpt_reader_free(NULL); hpt_draft_free(NULL);
    hpt_invitation_free(NULL); hpt_answer_free(NULL);
    puts("fine");
    return 0;
}
