/*
 * hapteron for C, and for every language that can call C.
 *
 * Every function that returns an int32_t can fail: 0 is fine, anything else is a reason (see hpt_reason). Nothing is
 * written to the results then.
 *
 * An hpt_bytes belongs to the caller and is released with hpt_release. Handles are released with the function whose
 * name ends in _free, unless a function says that it takes them over. An hpt_place and an hpt_key can be used by many
 * threads at once. Everything else belongs to one thread at a time.
 *
 * The library never insists on having a private key. Whenever something has to be signed, there are two steps: one
 * function says what has to be signed, and another one takes the proof. In between, hpt_key_prove makes the proof, or
 * any other program, device or service that has the key (see hpt_digest and hpt_proof).
 *
 * All times are seconds since 1970, and below 2^63.
 */
#ifndef HAPTERON_H
#define HAPTERON_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct { uint8_t *data; size_t length; } hpt_bytes;
/* Bytes that belong to the caller. {NULL, 0} is nothing. */
typedef struct { const uint8_t *data; size_t length; } hpt_view;

void hpt_release(hpt_bytes bytes);

/* Why something was refused. The numbers never change. hpt_reason explains each of them, and bindings/README.md says
 * what to do about it. */
enum {
    HPT_R_MALFORMED = 1, HPT_R_TOO_LONG = 2, HPT_R_TOO_DEEP = 3, HPT_R_UNKNOWN_MODULE = 4, HPT_R_WRONG_FORM = 5,
    HPT_R_BAD_KEY = 6,
    HPT_R_BAD_SIGNATURE = 10, HPT_R_NOT_ALLOWED = 12, HPT_R_TOO_FEW = 13, HPT_R_NOT_IN_LIST = 14,
    HPT_R_UNKNOWN_AUTHORITY = 15,
    HPT_R_NOT_DIRECT = 20, HPT_R_NOT_NOW = 21, HPT_R_REVOKED = 22, HPT_R_NOT_RECORDED = 23,
    HPT_R_OTHER_AUTHOR = 30, HPT_R_OTHER_READER = 31, HPT_R_OTHER_INVITATION = 32, HPT_R_OLD_EPOCH = 33,
    HPT_R_OTHER_STREAM = 34, HPT_R_NO_KEY = 35, HPT_R_ANONYMOUS = 36, HPT_R_WINDOW_TOO_LARGE = 37,
    HPT_R_NOT_THIS_KIND = 38, HPT_R_NEW_EPOCH = 39,
    HPT_R_BAD_TAG = 40, HPT_R_OUT_OF_ORDER = 41, HPT_R_REPEATED = 42, HPT_R_ENDED = 43, HPT_R_OTHER_HISTORY = 44,
    HPT_R_NO_CHECKPOINT = 45, HPT_R_CHECKPOINT_DUE = 46, HPT_R_NOTHING_NEW = 47, HPT_R_TOO_LATE = 48,
    HPT_R_NOT_SIGNED = 50, HPT_R_NO_SPACE = 51, HPT_R_BUSY = 52, HPT_R_GONE = 53, HPT_R_OTHER_PLACE = 54,
    HPT_R_OTHER_KEY = 55,
    HPT_R_UNEXPECTED = 1000, HPT_R_FILE = 1001, HPT_R_ARGUMENT = 1002
};
const char *hpt_reason(int32_t code);

/* The version of this interface. A program can compare it with HPT_VERSION. */
#define HPT_VERSION 2
uint32_t hpt_version(void);

/* Algorithms */
enum {
    /* hash functions */
    HPT_SHA_256 = -16, HPT_SHA_384 = -43, HPT_SHA_512 = -44,
    /* signatures */
    HPT_ML_DSA_44 = -48, HPT_ML_DSA_65 = -49, HPT_ML_DSA_87 = -50, HPT_SLH_DSA_SHA2_128S = -70101,
    HPT_ED25519 = -19, HPT_P256 = -9,
    /* tags, and encryption with tags */
    HPT_HMAC_SHA_256 = -70140, HPT_AES_256_GMAC = -70141, HPT_AES_256_GCM = 3, HPT_CHACHA20_POLY1305 = 24,
    /* key agreement */
    HPT_ML_KEM_768 = 0x0041, HPT_ML_KEM_1024 = 0x0042, HPT_X_WING = 0x647A
};

/* ---- Frames ---- */

enum {
    HPT_FRAME_INVITATION = 1, HPT_FRAME_OPENING = 2, HPT_FRAME_MESSAGE = 3, HPT_FRAME_CHECKPOINT = 4,
    HPT_FRAME_EVIDENCE = 5, HPT_FRAME_GRANT = 6, HPT_FRAME_REVOCATION = 7
};
typedef struct {
    uint32_t length;   /* of the whole frame, or 0 if fewer than 8 bytes of it are there */
    uint16_t type;     /* one of HPT_FRAME_... */
    /* only for messages and checkpoints: */
    uint8_t last;      /* 1: the sender says that nothing follows */
    uint8_t stream[8]; /* the first bytes of the stream that it belongs to */
    uint64_t position; /* of the message, or of the first message that the checkpoint covers */
} hpt_header;
/* What the next frame is. The bytes may end before the frame does, or go on after it: length says how to take the frame
 * out of what arrives over a connection. stream and position need the first 24 bytes. This checks nothing. */
int32_t hpt_frame(hpt_view bytes, hpt_header *header);

/* ---- Where statements count: a name, the algorithms, the time, and what was revoked ---- */

typedef struct hpt_place hpt_place;
/* domain: a name for the place. What is signed for one domain does not count in another.
 * hash: HPT_SHA_256 or another hash function.
 * store: a file that remembers grants and revocations, or NULL to remember them in memory only. Several programs can
 *        use the same file at the same time. What one of them writes, the others know a tenth of a second later. */
int32_t hpt_place_new(hpt_view domain, int32_t hash, const char *store, hpt_place **place);
void hpt_place_free(hpt_place *place);
/* The time that the place uses: that of the system, unless another one was set. 0 goes back to the system. */
uint64_t hpt_place_time(const hpt_place *place);
int32_t hpt_place_set_time(hpt_place *place, uint64_t now);
/* An algorithm that does not count here any more. Call this before the place is used for anything else. */
int32_t hpt_place_without(hpt_place *place, int32_t algorithm);

/* Is this signature of the digest right? 1 means yes, and everything else means no. */
typedef int32_t (*hpt_check)(void *context, const uint8_t *public_key, size_t public_key_length, const uint8_t *digest,
                             size_t digest_length, const uint8_t *signature, size_t signature_length);
/* A signature algorithm that the library does not have, or a better version of one that it has. The number is up to
 * you: IANA has a list for COSE, and numbers below -65536 are for private use. To sign, see hpt_authority and
 * hpt_proof.
 * Several threads may call check at the same time. This takes context over, even if it fails: release is called when
 * nothing needs it any more, and may be NULL. Call this before the place is used for anything else. */
int32_t hpt_place_with_signature(hpt_place *place, int32_t algorithm, hpt_check check, void *context,
                                 void (*release)(void *context));

/* ---- Statements ---- */

/* An application signs HPT_MESSAGE. The other kinds are for what the functions below hand out. */
enum {
    HPT_GRANT = 1, HPT_REVOKE = 2, HPT_REVOKE_ALL = 3, HPT_MESSAGE = 4, HPT_INVITE = 5, HPT_OPEN = 6,
    HPT_CHECKPOINT = 7, HPT_LIST = 8
};
/* Did this authority authorise this content? */
int32_t hpt_verify(const hpt_place *place, hpt_view authority, uint8_t kind, hpt_view content, hpt_view proof);
/* What the signature of a key covers: a hash of the kind, the content and the domain. */
int32_t hpt_digest(const hpt_place *place, uint8_t kind, hpt_view content, hpt_bytes *digest);
/* The same as hpt_verify for a digest, and who signed. Each result may be NULL.
 * signers: the authorities of the keys that signed, each with its length in three bytes in front. With a grant, these
 *          are the keys of the grantee.
 * until:   the last second in which all grants in the proof count, or 2^64 - 1 if there are none. */
int32_t hpt_verify_digest(const hpt_place *place, hpt_view authority, hpt_view digest, hpt_view proof,
                          hpt_bytes *signers, uint64_t *until);
/* The hpt_digest of a content that arrives in pieces, for example from a large file. */
typedef struct hpt_digester hpt_digester;
int32_t hpt_digester_new(const hpt_place *place, uint8_t kind, hpt_digester **digester);
int32_t hpt_digester_add(hpt_digester *digester, hpt_view piece);
/* This takes the digester over, even if it fails. */
int32_t hpt_digester_finish(hpt_digester *digester, hpt_bytes *digest);
void hpt_digester_free(hpt_digester *digester);

/* One signature for many statements of one kind, if the key is somewhere else (see hpt_key_prove_all for others). Sign
 * HPT_LIST with this content, ... */
int32_t hpt_list(const hpt_place *place, uint8_t kind, const hpt_view *contents, size_t count, hpt_bytes *content);
/* ... and this makes the proof of each statement out of that one. proofs has room for count results. */
int32_t hpt_list_proofs(const hpt_place *place, uint8_t kind, const hpt_view *contents, size_t count, hpt_view proof,
                        hpt_bytes *proofs);

/* ---- Keys ---- */

typedef struct hpt_key hpt_key;
int32_t hpt_keygen(int32_t algorithm, hpt_bytes *private_key);
int32_t hpt_key_new(int32_t algorithm, hpt_view private_key, hpt_key **key);
/* The key in a file that "hapteron keygen" made, ... */
int32_t hpt_key_open(const char *path, hpt_key **key);
/* ... or in the content of such a file. */
int32_t hpt_key_read(hpt_view content, hpt_key **key);
/* A key that a hapterond keeps in another process. Not on Windows. That hapterond works for one domain, and refuses to
 * sign for another one.
 * alone: 1 if every proof needs a signature of its own. With 0, statements that wait at the same time share one, and
 *        their proofs are lists. Some verifiers cannot check lists, for example contracts on a blockchain. */
int32_t hpt_key_remote(const char *socket, const char *name, uint8_t alone, hpt_key **key);
/* When many threads use this one at the same time, one signature covers what all of them want to have signed for this
 * place. At most "most" statements wait. This takes inner over, even if it fails. */
int32_t hpt_key_shared(const hpt_place *place, hpt_key *inner, size_t most, hpt_key **key);
void hpt_key_free(hpt_key *key);
int32_t hpt_key_authority(const hpt_key *key, hpt_bytes *authority);
int32_t hpt_key_prove(const hpt_place *place, const hpt_key *key, uint8_t kind, hpt_view content, hpt_bytes *proof);
/* The same for a digest from hpt_digester_finish. Not for keys from hpt_key_remote and hpt_key_shared, because these
 * need the content. */
int32_t hpt_key_prove_digest(const hpt_key *key, hpt_view digest, hpt_bytes *proof);
/* Many statements of one kind, with as few signatures as possible. proofs has room for count results. */
int32_t hpt_key_prove_all(const hpt_place *place, const hpt_key *key, uint8_t kind, const hpt_view *contents,
                          size_t count, hpt_bytes *proofs);

/* For a key that something else keeps: its authority, ... */
int32_t hpt_authority(int32_t algorithm, hpt_view public_key, hpt_bytes *authority);
/* ... and the proof that its signature of the hpt_digest of a statement makes. */
int32_t hpt_proof(hpt_view signature, hpt_bytes *proof);

/* ---- Authorities can be combined, and so can their proofs ---- */

/* The hash of an authority, which is always short. */
int32_t hpt_id(const hpt_place *place, hpt_view authority, hpt_bytes *id);
/* At least "need" of these. The proof consists of the proofs of all members in the same order, and nothing for each
 * that did not take part. */
int32_t hpt_threshold(uint32_t need, const hpt_view *members, size_t count, hpt_bytes *authority);
int32_t hpt_threshold_proof(const hpt_view *proofs, size_t count, hpt_bytes *proof);
/* The same authority, but only for one kind of statement in this domain. */
int32_t hpt_limited(const hpt_place *place, uint8_t kind, hpt_view authority, hpt_bytes *limited);
int32_t hpt_limited_proof(hpt_view content, hpt_view proof, hpt_bytes *limited_proof);

/* ---- Grants and revocations. Each of them is one byte string, to be stored and sent ---- */

/* The grantor lets the grantee sign for it, from one second to another, both included. Let the grant begin some minutes
 * ago, because clocks differ. The grantor signs HPT_GRANT with this content, and hpt_signed adds the proof. */
int32_t hpt_grant(const hpt_place *place, hpt_view grantor, hpt_view grantee, uint64_t since, uint64_t until,
                  hpt_bytes *grant, hpt_bytes *content);
/* Add the proof to a grant or to a revocation. */
int32_t hpt_signed(hpt_view frame, hpt_view proof, hpt_bytes *signed_frame);
/* What a grant says. Each result may be NULL. This does not check the grant, ... */
int32_t hpt_grant_read(hpt_view grant, hpt_bytes *grantor, hpt_bytes *grantee, uint64_t *since, uint64_t *until,
                       uint64_t *epoch);
/* ... but this does: does it count now? */
int32_t hpt_check_grant(const hpt_place *place, hpt_view grant);
/* The proof of the grantee and the grant together are a proof of the grantor.
 * recorded: 1 for a short proof without the grant, which convinces only places that have recorded the grant. */
int32_t hpt_granted_proof(const hpt_place *place, hpt_view grant, uint8_t recorded, hpt_view proof,
                          hpt_bytes *granted_proof);
/* Check a grant, and remember it until it ends, so that proofs need not contain it. Anybody can make grants, so look at
 * the grantor first if this one comes from a stranger. */
int32_t hpt_record(const hpt_place *place, hpt_view grant);

/* End one grant or one stream. frame: the grant, or the first frame of the stream. The author signs HPT_REVOKE with the
 * request, and hpt_signed adds the proof to the revocation. */
int32_t hpt_revocation(const hpt_place *place, hpt_view author, hpt_view frame, hpt_bytes *revocation,
                       hpt_bytes *request);
/* End every grant and every stream that the author signed so far. The author signs HPT_REVOKE_ALL with the request.
 * Single messages that it signed go on to count: whoever does not want that has to stop trusting the author.
 *
 * The author has to give this to its own place as well, with hpt_revoke, and its place needs a store. Otherwise it goes
 * on to make grants and streams that all others refuse with HPT_R_OLD_EPOCH. */
int32_t hpt_revocation_of_all(const hpt_place *place, hpt_view author, hpt_bytes *revocation, hpt_bytes *request);
/* Check a revocation, and remember it for good. It counts only where this was called, so every place needs it. It does
 * no harm if it arrives twice or late. Anybody can revoke what they signed themselves, so look at the author first if this
 * one comes from a stranger. */
int32_t hpt_revoke(const hpt_place *place, hpt_view revocation);
/* Whose revocation this is. This does not check it. */
int32_t hpt_revocation_author(hpt_view revocation, hpt_bytes *author);

/* ---- Streams: a reader may ask for one ---- */

typedef struct hpt_invitation hpt_invitation;
typedef struct hpt_answer hpt_answer;
typedef struct { int32_t seal, agreement; } hpt_offer;

/* offers: how the two could protect the messages, the best way first. Without any, there is no key, and nothing is
 *         encrypted: the stream is just a new one.
 * me:     who asks, or nothing, but nobody encrypts for a reader that does not say who it is.
 * until:  some minutes from now, because the clock of the source may be ahead.
 * Sign HPT_INVITE with the content. */
int32_t hpt_invitation_new(const hpt_place *place, hpt_view me, uint64_t until, const hpt_offer *offers, size_t count,
                           hpt_invitation **invitation, hpt_bytes *content);
/* The frame to send. proof: nothing if "me" was nothing */
int32_t hpt_invitation_frame(hpt_invitation *invitation, hpt_view proof, hpt_bytes *frame);
void hpt_invitation_free(hpt_invitation *invitation);

/* The other side checks the invitation and agrees on a key. reader is who asked, or nothing: look whether it is welcome
 * before you go on. */
int32_t hpt_accept(const hpt_place *place, hpt_view invitation, hpt_answer **answer, hpt_bytes *reader);
void hpt_answer_free(hpt_answer *answer);

/* ---- Streams: the sending side ---- */

enum { HPT_EVERY = 0, HPT_ANY = 1 };
typedef struct {
    uint8_t order;      /* HPT_EVERY: all messages arrive in order. HPT_ANY: some may be lost, and in any order */
    uint8_t introduce;  /* 1: send the author's authority along, for readers that know only its hash */
    uint32_t window;    /* how many messages may wait for a checkpoint, 0: no checkpoints */
    hpt_view audience;  /* the only authority that may read, or nothing. An invitation decides this if there is one */
    hpt_view label;     /* for the application */
    hpt_view signer;    /* another authority that signs the checkpoints, or nothing */
    uint64_t since, until; /* both included */
} hpt_terms;

typedef struct hpt_draft hpt_draft;
typedef struct hpt_source hpt_source;

/* The author has to sign HPT_OPEN with this content. answer may be NULL. This takes it over, even if it fails: an
 * answer is for one stream. */
int32_t hpt_draft_new(const hpt_place *place, hpt_view author, const hpt_terms *terms, hpt_answer *answer,
                      hpt_draft **draft, hpt_bytes *content);
void hpt_draft_free(hpt_draft *draft);
/* The stream, and the first frame to send. This takes the draft over, even if it fails, and refuses a proof that no
 * reader would accept. */
int32_t hpt_source_new(hpt_draft *draft, hpt_view proof, hpt_source **source, hpt_bytes *frame);
void hpt_source_free(hpt_source *source);
/* What the stream is known by, the last second in which it counts, which is not after the end of a grant that was used
 * to open it, and 1 if messages are encrypted. Each result may be NULL. */
int32_t hpt_source_about(const hpt_source *source, hpt_bytes *stream, uint64_t *until, uint8_t *encrypted);
/* The bytes that a frame needs besides the message */
size_t hpt_source_overhead(const hpt_source *source);
/* How many messages fit before a checkpoint has to be sent, or SIZE_MAX */
size_t hpt_source_room(const hpt_source *source);
/* Write the frame for a message to out, which has room for capacity bytes. The message may be in the same buffer. Not
 * for streams for everybody in any order. */
int32_t hpt_source_data(hpt_source *source, hpt_view message, uint8_t *out, size_t capacity, size_t *length);
/* For streams for everybody in any order: the message can be sent after the next checkpoint. */
int32_t hpt_source_add(hpt_source *source, hpt_view message);

/* Everything that was sent or added since the last checkpoint needs one signature: sign HPT_CHECKPOINT with this
 * content. The stream can go on in the meantime. last: nothing follows. */
int32_t hpt_source_cut(hpt_source *source, uint8_t last, hpt_bytes *content);
/* The checkpoint: a frame to send. This refuses a proof that no reader would accept, for example of another key. Then
 * call it again with the right one, or hpt_source_put_back. */
int32_t hpt_source_checkpoint(hpt_source *source, hpt_view proof, hpt_bytes *frame);
/* Nobody signed. The messages wait again, for the next hpt_source_cut. */
int32_t hpt_source_put_back(hpt_source *source);
/* After a checkpoint: a frame for each message that was added, one with each call, and {NULL, 0} after the last one.
 * These frames may be lost or change places, but each of them needs the checkpoint: it is best sent several times. */
int32_t hpt_source_next(hpt_source *source, hpt_bytes *frame);
/* For streams with a key and without checkpoints: nothing follows. */
int32_t hpt_source_end(hpt_source *source, hpt_bytes *frame);

/* ---- Streams: the receiving side ---- */

typedef struct hpt_reader hpt_reader;
typedef struct {
    hpt_view author;    /* who the stream has to come from, ... */
    hpt_view author_id; /* ... or only the hpt_id of it, if author is nothing and the stream introduces its author */
    hpt_view me;        /* the authority of this reader, or nothing */
    const hpt_invitation *invitation; /* the invitation that the stream answers, or NULL */
    uint32_t window;   /* the most messages that may wait for a checkpoint */
    uint32_t keep;     /* how many checkpoints to keep, the newest ones, so that messages can be proven to others */
} hpt_expect;

int32_t hpt_reader_new(const hpt_place *place, const hpt_expect *expect, hpt_view frame, hpt_reader **reader);
void hpt_reader_free(hpt_reader *reader);
/* Each result may be NULL.
 * stream:    what the stream is known by, the hpt_digest of the statement that opened it
 * signers:   the keys that signed the opening, as in hpt_verify_digest
 * until:     the last second in which the stream counts, which is not after the end of a grant that was used to open it
 * encrypted: 1 if messages are encrypted */
int32_t hpt_reader_about(const hpt_reader *reader, hpt_bytes *author, hpt_bytes *stream, hpt_bytes *label,
                         hpt_bytes *signers, uint64_t *until, uint8_t *encrypted);

enum {
    HPT_EVENT_MESSAGE = 1,    /* a genuine message */
    HPT_EVENT_UNPROVEN = 2,   /* a message that counts only once hpt_reader_proven is above its position */
    HPT_EVENT_CHECKPOINT = 3, /* checked with the next hpt_reader_settle */
    HPT_EVENT_END = 4         /* nothing follows */
};
typedef struct {
    uint8_t kind;
    uint64_t position;
    size_t offset, length;   /* where the message is inside the frame */
} hpt_event;

/* Read a frame. An encrypted message is decrypted in place, and the frame may be overwritten even if it is refused. The
 * reader itself does not change then. */
int32_t hpt_reader_take(hpt_reader *reader, uint8_t *frame, size_t length, hpt_event *event);
/* Check the checkpoints that arrived. In a stream in order, one signature covers all of them. If one of them is not
 * genuine, the result says so, but the others count all the same. */
int32_t hpt_reader_settle(hpt_reader *reader);
/* In a stream in order, all messages below this position are proven by a signature. */
uint64_t hpt_reader_proven(const hpt_reader *reader);
/* 1: the sender said that nothing follows. If it said so with a checkpoint, hpt_reader_settle has checked it. */
uint8_t hpt_reader_ended(const hpt_reader *reader);

/* Something that proves one message to others. The checkpoint that covers it has to be among those that are kept. frame
 * is needed only for streams for everybody in any order. */
int32_t hpt_reader_evidence(const hpt_reader *reader, uint64_t position, hpt_view frame, hpt_bytes *evidence);
/* What it proves: the message has this position in this stream. stream and label may be NULL. */
int32_t hpt_check_evidence(const hpt_place *place, hpt_view author, hpt_view message, hpt_view evidence,
                           uint64_t *position, hpt_bytes *stream, hpt_bytes *label);

#ifdef __cplusplus
}
#endif

#endif
