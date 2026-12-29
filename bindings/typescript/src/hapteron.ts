/**
 * hapteron for TypeScript and JavaScript.
 *
 *     await load();
 *     const place = new Place("example");
 *     const key = Key.generate(Algorithm.ML_DSA_65);
 *     const proof = key.prove(place, Kind.MESSAGE, "hello");
 *     place.verify(key.authority, Kind.MESSAGE, "hello", proof);      // throws Refused if anything is wrong
 *
 * The library is WebAssembly, so the same file works in browsers, Node, Deno and Bun. It has no access to files: grants and
 * revocations are remembered until the page or the program ends. Keep what `Place.record` and `Place.revoke` were given, and
 * give it to them again after every start.
 *
 * What the library keeps is released when JavaScript has no use for it any more. `free` does it earlier.
 */

/** Algorithms are known by their numbers. */
export const Algorithm = {
  SHA_256: -16, SHA_384: -43, SHA_512: -44,
  ML_DSA_44: -48, ML_DSA_65: -49, ML_DSA_87: -50, SLH_DSA_SHA2_128S: -70101, ED25519: -19, P256: -9,
  HMAC_SHA_256: -70140, AES_256_GMAC: -70141, AES_256_GCM: 3, CHACHA20_POLY1305: 24,
  ML_KEM_768: 0x0041, ML_KEM_1024: 0x0042, X_WING: 0x647a,
} as const;

/** What a statement is about. An application signs `MESSAGE`, the other kinds belong to this package. */
export const Kind = {
  GRANT: 1, REVOKE: 2, REVOKE_ALL: 3, MESSAGE: 4, INVITE: 5, OPEN: 6, CHECKPOINT: 7, LIST: 8,
} as const;

/** Why something was refused. The numbers never change. */
export const Reason = {
  MALFORMED: 1, TOO_LONG: 2, TOO_DEEP: 3, UNKNOWN_MODULE: 4, WRONG_FORM: 5, BAD_KEY: 6, BAD_SIGNATURE: 10, NOT_ALLOWED: 12,
  TOO_FEW: 13, NOT_IN_LIST: 14, UNKNOWN_AUTHORITY: 15, NOT_DIRECT: 20, NOT_NOW: 21, REVOKED: 22, NOT_RECORDED: 23,
  OTHER_AUTHOR: 30, OTHER_READER: 31, OTHER_INVITATION: 32, OLD_EPOCH: 33, OTHER_STREAM: 34, NO_KEY: 35,
  ANONYMOUS: 36, WINDOW_TOO_LARGE: 37, NOT_THIS_KIND: 38, NEW_EPOCH: 39, BAD_TAG: 40, OUT_OF_ORDER: 41, REPEATED: 42,
  ENDED: 43, OTHER_HISTORY: 44, NO_CHECKPOINT: 45, CHECKPOINT_DUE: 46, NOTHING_NEW: 47, TOO_LATE: 48, NOT_SIGNED: 50,
  NO_SPACE: 51, BUSY: 52, GONE: 53, OTHER_PLACE: 54, OTHER_KEY: 55, UNEXPECTED: 1000, FILE: 1001, ARGUMENT: 1002,
} as const;

/** What a frame is. See `readHeader`. */
export const FrameType = {
  INVITATION: 1, OPENING: 2, MESSAGE: 3, CHECKPOINT: 4, EVIDENCE: 5, GRANT: 6, REVOCATION: 7,
} as const;

/** What a frame brought. */
export const EventKind = {
  /** A genuine message. */
  MESSAGE: 1,
  /** A message that counts only once `Reader.proven` is above its position. */
  UNPROVEN: 2,
  /** A checkpoint. It is checked with the next `Reader.settle`. */
  CHECKPOINT: 3,
  /** Nothing follows. */
  END: 4,
} as const;

/** Bytes, or a text that becomes UTF-8. */
export type Data = Uint8Array | string;

/** What the functions of this package return is always a copy. */
export type Bytes = Uint8Array<ArrayBuffer>;

/** The answer is no. `code` is one of `Reason`. */
export class Refused extends Error {
  readonly code: number;
  constructor(code: number) {
    super(text(lib().hpt_reason(code) as number));
    this.name = "Refused";
    this.code = code;
  }
}

// ---- The library ----

/** What the library keeps for others. */
type What = "place" | "digester" | "key" | "invitation" | "answer" | "draft" | "source" | "reader";

/** The functions of hapteron.h. */
type Name =
  | `hpt_${What}_free`
  | `hpt_${What}_new`
  | `hpt_${"allocate" | "release" | "reason" | "version" | "frame" | "verify" | "digest" | "verify_digest"}`
  | `hpt_place_${"time" | "set_time" | "without" | "with_signature"}`
  | `hpt_digester_${"add" | "finish"}`
  | `hpt_${"list" | "list_proofs" | "keygen" | "key_read" | "key_authority" | "key_prove" | "key_prove_digest"}`
  | `hpt_${"authority" | "proof" | "id" | "threshold" | "threshold_proof" | "limited" | "limited_proof"}`
  | `hpt_${"grant" | "signed" | "grant_read" | "check_grant" | "granted_proof" | "record"}`
  | `hpt_${"revocation" | "revocation_of_all" | "revocation_author" | "revoke"}`
  | `hpt_${"invitation_frame" | "accept" | "check_evidence"}`
  | `hpt_source_${"about" | "overhead" | "room" | "data" | "add" | "cut" | "checkpoint" | "put_back" | "next" | "end"}`
  | `hpt_reader_${"about" | "take" | "settle" | "proven" | "ended" | "evidence"}`;
type Result = number | bigint | undefined;
type Library = Record<Name, (...args: (number | bigint)[]) => Result>;

let loaded: Library | undefined;
let memory: WebAssembly.Memory;
let table: WebAssembly.Table;
/** What a `SignatureCheck` threw. It cannot pass through the library, so it waits here. */
let thrown: [unknown] | undefined;
let bytes = new Uint8Array();
let numbers = new DataView(new ArrayBuffer(0));

function lib(): Library {
  if (!loaded) throw new Error("await load() first");
  // The memory of the library can move when it grows.
  if (bytes.buffer !== memory.buffer) {
    bytes = new Uint8Array(memory.buffer);
    numbers = new DataView(memory.buffer);
  }
  return loaded;
}

const VERSION = 2;
const NOT_SUPPORTED = 52;
/** Arguments and results are copied through this memory of the library, if they are not too large. */
const SCRATCH = 1 << 16;
let scratch = 0;
/** The part of it that is not used yet. */
let next = 0;
const encoder = new TextEncoder(), decoder = new TextDecoder();

function text(pointer: number): string {
  return decoder.decode(bytes.slice(pointer, bytes.indexOf(0, pointer)));
}

/** The few things that the library wants from its surroundings: random numbers, the time, and a way to complain. */
function surroundings(module: WebAssembly.Module): WebAssembly.Imports {
  const functions: Record<string, (...args: never[]) => number> = {
    random_get(pointer: number, length: number) {
      lib();
      for (let at = 0; at < length; at += 65536) {
        const part = new Uint8Array(Math.min(65536, length - at));
        crypto.getRandomValues(part);
        bytes.set(part, pointer + at);
      }
      return 0;
    },
    clock_time_get(_clock: number, _precision: bigint, out: number) {
      lib();
      numbers.setBigUint64(out, BigInt(Date.now()) * 1_000_000n, true);
      return 0;
    },
    environ_sizes_get(count: number, size: number) {
      lib();
      numbers.setUint32(count, 0, true);
      numbers.setUint32(size, 0, true);
      return 0;
    },
    environ_get: () => 0,
    fd_write(_file: number, parts: number, count: number, out: number) {
      lib();
      let said = "", length = 0;
      for (let i = 0; i < count; i++) {
        const at = numbers.getUint32(parts + 8 * i, true), n = numbers.getUint32(parts + 8 * i + 4, true);
        said += decoder.decode(bytes.slice(at, at + n));
        length += n;
      }
      console.error(said);
      numbers.setUint32(out, length, true);
      return 0;
    },
    proc_exit(code: number) {
      throw new Error(`the library ended with ${code}`);
    },
  };
  const imports: Record<string, Record<string, WebAssembly.ImportValue>> = {};
  for (const { module: from, name } of WebAssembly.Module.imports(module)) {
    (imports[from] ??= {})[name] = functions[name] ?? (() => NOT_SUPPORTED);
  }
  return imports;
}

/**
 * Load the library. This has to be done once before anything else.
 *
 * Without an argument, it loads `hapteron.wasm` from beside this file. Where that does not work, pass the bytes, a response
 * from `fetch`, or a compiled module.
 */
export async function load(source?: BufferSource | WebAssembly.Module | Response | PromiseLike<Response>): Promise<void> {
  if (loaded) return;
  let from = await source;
  if (from === undefined) {
    const url = new URL("./hapteron.wasm", import.meta.url);
    if (url.protocol === "file:") {
      const { readFile } = globalThis.process.getBuiltinModule("node:fs/promises");
      from = await readFile(url);
    } else {
      from = await fetch(url);
    }
  }
  if (typeof Response !== "undefined" && from instanceof Response) {
    if (!from.ok) throw new Error(`${from.url}: ${from.status}`);
    from = await from.arrayBuffer();
  }
  const module = from instanceof WebAssembly.Module ? from : await WebAssembly.compile(from as BufferSource);
  const { exports } = await WebAssembly.instantiate(module, surroundings(module));
  const library = exports as Library;
  if (library.hpt_version() !== VERSION) throw new Error("hapteron.wasm has another version of the interface");
  if (loaded) return; // somebody else was faster
  memory = exports["memory"] as WebAssembly.Memory;
  table = exports["__indirect_function_table"] as WebAssembly.Table;
  loaded = library;
  next = scratch = lib().hpt_allocate(SCRATCH) as number;
}

/**
 * Memory of the library for the arguments of one call. While they are collected, there may be other calls, for example if the
 * authority of a signer has to be computed.
 */
class Arguments {
  readonly #begin = next;
  #large: [number, number][] | undefined;

  /** Room for this many bytes. */
  #room(length: number): number {
    const at = next;
    if (at + length <= scratch + SCRATCH - 16) {
      next = (at + length + 7) & ~7;
      return at;
    }
    const pointer = lib().hpt_allocate(length) as number;
    if (!pointer) throw new RangeError(`${length} bytes do not fit into the memory of the library. See Digester`);
    (this.#large ??= []).push([pointer, length]);
    lib();
    return pointer;
  }

  /** Room for a structure. All of its fields are 0. */
  structure(length: number): number {
    const at = this.#room(length);
    bytes.fill(0, at, at + length);
    return at;
  }

  /** Room for a result that is only read as far as it was written. */
  buffer(length: number): number {
    return this.#room(length);
  }

  copy(data: Uint8Array): number {
    const at = this.#room(data.length);
    bytes.set(data, at);
    return at;
  }

  /** Write an hpt_view to `at`. */
  put(at: number, data: Data | undefined): void {
    const b = typeof data === "string" ? encoder.encode(data) : data;
    if (!b?.length) return;
    const pointer = this.copy(b);
    numbers.setUint32(at, pointer, true);
    numbers.setUint32(at + 4, b.length, true);
  }

  /** An hpt_view. */
  view(data: Data | undefined): number {
    const at = this.structure(8);
    this.put(at, data);
    return at;
  }

  /** An array of hpt_view. */
  views(all: readonly Data[]): number {
    const at = this.structure(8 * all.length);
    all.forEach((d, i) => this.put(at + 8 * i, d));
    return at;
  }

  free(): void {
    next = this.#begin;
    for (const [pointer, length] of this.#large ?? []) release(pointer, length);
  }
}

function release(pointer: number, length: number): void {
  const at = scratch + SCRATCH - 8; // no arguments are ever here
  numbers.setUint32(at, pointer, true);
  numbers.setUint32(at + 4, length, true);
  lib().hpt_release(at);
}

/** Copy the bytes out of an hpt_bytes, and release it. */
function take(at: number): Bytes {
  const pointer = numbers.getUint32(at, true), length = numbers.getUint32(at + 4, true);
  if (!length) return new Uint8Array();
  const result = bytes.slice(pointer, pointer + length);
  release(pointer, length);
  return result;
}

/** One call, and what comes out of it. */
function call<T>(run: (a: Arguments) => Result, then: () => T): T {
  lib();
  const a = new Arguments();
  try {
    const code = run(a) as number;
    lib();
    if (thrown) {
      const [error] = thrown;
      thrown = undefined;
      throw error;
    }
    if (code) throw new Refused(code);
    return then();
  } finally {
    a.free();
  }
}

function done(): void {}

/** One call that results in bytes. */
function result(run: (a: Arguments, out: number) => Result): Bytes {
  let out = 0;
  return call((a) => run(a, (out = a.structure(8))), () => take(out));
}

/** One call that results in a frame that nobody has signed yet, and what has to be signed for it. */
function unsigned(run: (a: Arguments, frame: number, content: number) => Result): [Bytes, Bytes] {
  let out = 0;
  return call((a) => run(a, (out = a.structure(16)), out + 8), () => [take(out), take(out + 8)]);
}

/** One call that makes something for the library to keep. */
function made(run: (a: Arguments, out: number) => Result): number {
  let out = 0;
  return call((a) => run(a, (out = a.structure(4))), () => numbers.getUint32(out, true));
}

const owned = new FinalizationRegistry<[What, number]>(([what, pointer]) => lib()[`hpt_${what}_free`](pointer));

/** Something that the library keeps. */
class Handle {
  readonly #what: What;
  #pointer: number;

  /** @internal */
  constructor(what: What, pointer: number) {
    this.#what = what;
    this.#pointer = pointer;
    owned.register(this, [what, pointer], this);
  }

  /** @internal */
  get pointer(): number {
    if (!this.#pointer) throw new Error("this was freed or used up");
    return this.#pointer;
  }

  /** The library takes it over. @internal */
  give(): number {
    const pointer = this.pointer;
    this.#pointer = 0;
    owned.unregister(this);
    return pointer;
  }

  /** Release it now. */
  free(): void {
    if (this.#pointer) lib()[`hpt_${this.#what}_free`](this.give());
  }

  [Symbol.dispose](): void {
    this.free();
  }
}

// ---- Numbers ----

/** WebAssembly would cut a number that does not fit, and make a large one out of -1. */
function whole(n: number, least: number, most: number): number {
  if (!Number.isInteger(n) || n < least || n > most) throw new RangeError(`${n} is not a whole number from ${least} to ${most}`);
  return n;
}

const u8 = (n: number) => whole(n, 0, 0xff);
const u32 = (n: number) => whole(n, 0, 0xffff_ffff);
const i32 = (n: number) => whole(n, -0x8000_0000, 0x7fff_ffff);

function seconds(time: Date, least = 0): bigint {
  const s = Math.floor(time.getTime() / 1000);
  if (!(s >= least)) throw new RangeError(`${time} is not a time since 1970`);
  return BigInt(s);
}

/** The last second that a `Date` can have. Other languages can say later ones. */
const LAST = 8_640_000_000_000n;

/** The time at this place in the memory. */
function date(at: number): Date {
  const s = numbers.getBigUint64(at, true);
  return new Date(Number(s < LAST ? s : LAST) * 1000);
}

/** Authorities one after another, each with its length in three bytes in front. */
function split(joined: Bytes): Bytes[] {
  const parts = [];
  for (let at = 0; at < joined.length; ) {
    const length = (joined[at]! << 16) | (joined[at + 1]! << 8) | joined[at + 2]!;
    parts.push(joined.slice(at + 3, (at += 3 + length)));
  }
  return parts;
}

// ---- Frames ----

/** What a frame is. */
export interface Header {
  /** Of the whole frame, in bytes. */
  length: number;
  /** One of `FrameType`. Only messages and checkpoints have the rest. */
  type: number;
  /** The sender says that nothing follows. */
  last: boolean;
  /** The first bytes of `Reader.stream`. */
  stream: Bytes;
  /** Of the message, or of the first message that the checkpoint covers. */
  position: bigint;
}

/**
 * What the next frame is, or `undefined` if fewer than 8 bytes of it are there. `data` may end before the frame does, or go on
 * after it: `length` says how to take the frame out of what arrives over a connection. `stream` and `position` need the first
 * 24 bytes. This checks nothing.
 */
export function readHeader(data: Uint8Array): Header | undefined {
  let h = 0;
  const begin = data.subarray(0, 24);
  return call(
    (a) => lib().hpt_frame(a.view(begin), (h = a.structure(24))),
    () => {
      const length = numbers.getUint32(h, true), type = numbers.getUint16(h + 4, true);
      if (!length) return undefined;
      const more = begin.length === 24 && (type === FrameType.MESSAGE || type === FrameType.CHECKPOINT);
      const stream = more ? bytes.slice(h + 7, h + 15) : new Uint8Array();
      return { length, type, last: numbers.getUint8(h + 6) === 1, stream, position: numbers.getBigUint64(h + 16, true) };
    },
  );
}

// ---- Where statements count ----

/** Who signed. */
export interface Signers {
  /** The authorities of the keys. With a grant, these are the keys of the grantee. */
  keys: Bytes[];
  /** The last second in which all grants in the proof count. Missing if there are none. */
  until: Date | undefined;
}

/** What evidence proves: the message has this position in this stream. */
export interface Shown {
  position: bigint;
  stream: Bytes;
  label: Bytes;
}

/** What the library says instead of a time if a proof contains no grants. */
const NO_GRANTS = (1n << 64n) - 1n;

/** Is this signature of the digest right? Only `true` counts as a yes, so this cannot be an async function. */
export type SignatureCheck = (publicKey: Bytes, digest: Bytes, signature: Bytes) => boolean;

/**
 * A module that exports the function `f` that it imports from `e`. This turns a function of JavaScript with 7 numbers into
 * one that the library can call.
 */
const BRIDGE = Uint8Array.of(
  0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0, // WebAssembly, version 1
  1, 12, 1, 0x60, 7, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, // the type: 7 times i32, and the result is one more
  2, 7, 1, 1, 0x65, 1, 0x66, 0, 0, // import e.f
  7, 5, 1, 1, 0x66, 0, 0, // export f
);

/**
 * Where statements count: a name, the algorithms, the time, and what was revoked. What is signed for one domain does not
 * count in another.
 */
export class Place extends Handle {
  constructor(domain: Data, hash: number = Algorithm.SHA_256) {
    super("place", made((a, out) => lib().hpt_place_new(a.view(domain), i32(hash), 0, out)));
  }

  /** The time that the place uses: that of the clock, unless another one was set. */
  get time(): Date {
    return new Date(Number(lib().hpt_place_time(this.pointer)) * 1000);
  }

  /** Use this time instead of the clock. Without an argument, go back to the clock. */
  setTime(now?: Date): void {
    const time = now ? seconds(now, 1) : 0n; // for the library, 0 is the clock
    call(() => lib().hpt_place_set_time(this.pointer, time), done);
  }

  /** This algorithm does not count here any more. Call this before the place is used for anything else. */
  without(algorithm: number): this {
    call(() => lib().hpt_place_without(this.pointer, i32(algorithm)), done);
    return this;
  }

  /**
   * A signature algorithm that the library does not have. The number is up to you: those below -65536 are for private use.
   * Call this before the place is used for anything else.
   */
  withSignature(algorithm: number, check: SignatureCheck): this {
    lib();
    const ask = (_: number, key: number, k: number, digest: number, d: number, signature: number, s: number): number => {
      lib();
      try {
        const [a, b, c] = [bytes.slice(key, key + k), bytes.slice(digest, digest + d), bytes.slice(signature, signature + s)];
        return check(a, b, c) === true ? 1 : 0;
      } catch (e) {
        thrown = [e];
        return 0;
      }
    };
    const { exports } = new WebAssembly.Instance(new WebAssembly.Module(BRIDGE), { e: { f: ask } });
    const slot = table.grow(1, exports["f"]);
    call(() => lib().hpt_place_with_signature(this.pointer, i32(algorithm), slot, 0, 0), done);
    return this;
  }

  /** The hash of an authority, which is always short. */
  id(authority: Uint8Array): Bytes {
    return result((a, out) => lib().hpt_id(this.pointer, a.view(authority), out));
  }

  /** What the signature of a key covers. For a content that arrives in pieces, see `Digester`. */
  digest(kind: number, content: Data): Bytes {
    return result((a, out) => lib().hpt_digest(this.pointer, u8(kind), a.view(content), out));
  }

  /** Throws `Refused` unless this authority authorised this content. */
  verify(authority: Uint8Array, kind: number, content: Data, proof: Uint8Array): void {
    call((a) => lib().hpt_verify(this.pointer, a.view(authority), u8(kind), a.view(content), a.view(proof)), done);
  }

  /** The same for a `digest` of a content, and who signed. */
  verifyDigest(authority: Uint8Array, digest: Uint8Array, proof: Uint8Array): Signers {
    let out = 0;
    return call(
      (a) => {
        const [who, what, shown] = [a.view(authority), a.view(digest), a.view(proof)];
        return lib().hpt_verify_digest(this.pointer, who, what, shown, (out = a.structure(16)), out + 8);
      },
      () => {
        const until = numbers.getBigUint64(out + 8, true) === NO_GRANTS ? undefined : date(out + 8);
        return { keys: split(take(out)), until };
      },
    );
  }

  /** Throws `Refused` unless this was a message of a stream of this author. */
  checkEvidence(author: Uint8Array, message: Data, evidence: Uint8Array): Shown {
    let out = 0;
    return call(
      (a) => {
        out = a.structure(24);
        const [who, what, shown] = [a.view(author), a.view(message), a.view(evidence)];
        return lib().hpt_check_evidence(this.pointer, who, what, shown, out, out + 8, out + 16);
      },
      () => ({ position: numbers.getBigUint64(out, true), stream: take(out + 8), label: take(out + 16) }),
    );
  }

  /** Throws `Refused` unless this grant counts now. */
  checkGrant(grant: Uint8Array): void {
    call((a) => lib().hpt_check_grant(this.pointer, a.view(grant)), done);
  }

  /**
   * Check a grant, and remember it until it ends, so that proofs need not contain it. Anybody can make grants, so look at the
   * grantor first if this one comes from a stranger.
   */
  record(grant: Uint8Array): void {
    call((a) => lib().hpt_record(this.pointer, a.view(grant)), done);
  }

  /**
   * Check a revocation, and remember it until the page or the program ends. It counts only where this was called, so every place
   * needs it, and needs it again after every start. It does no harm if it arrives twice or late. See `revocation` and
   * `revocationOfAll`.
   *
   * Anybody can revoke what they signed themselves, so look at the `revocationAuthor` first if this one comes from a stranger.
   */
  revoke(revocation: Uint8Array): void {
    call((a) => lib().hpt_revoke(this.pointer, a.view(revocation)), done);
  }
}

/** `Place.digest` for a content that arrives in pieces, for example from a large file: `add` each of them, then `finish`. */
export class Digester extends Handle {
  constructor(place: Place, kind: number) {
    super("digester", made((_, out) => lib().hpt_digester_new(place.pointer, u8(kind), out)));
  }

  add(piece: Data): void {
    call((a) => lib().hpt_digester_add(this.pointer, a.view(piece)), done);
  }

  /** The digest. */
  finish(): Bytes {
    return result((_, out) => lib().hpt_digester_finish(this.give(), out));
  }
}

// ---- Signers ----

/**
 * Something that speaks for an authority: a `Key`, several signers in a `Group`, or an object of your own whose key is
 * somewhere else. See `authorityOf` and `proofOf` for that. It may take its time.
 */
export interface Signer {
  readonly authority: Uint8Array;
  prove(place: Place, kind: number, content: Data): Uint8Array | Promise<Uint8Array>;
  /** Only for signers that have a better way than to sign one statement of `Kind.LIST`. */
  proveAll?(place: Place, kind: number, contents: readonly Data[]): Promise<Uint8Array[]>;
}

/** A private key that the library holds. */
export class Key extends Handle implements Signer {
  readonly authority: Bytes;

  /** With a private key from `Key.newPrivate`. */
  constructor(algorithm: number, privateKey: Uint8Array);
  /** @internal */
  constructor(algorithm: undefined, file: Data);
  constructor(algorithm: number | undefined, secret: Data) {
    super("key", made((a, out) => {
      if (algorithm === undefined) return lib().hpt_key_read(a.view(secret), out);
      return lib().hpt_key_new(i32(algorithm), a.view(secret), out);
    }));
    this.authority = result((_, out) => lib().hpt_key_authority(this.pointer, out));
  }

  /** A new private key, to keep in a safe place. */
  static newPrivate(algorithm: number): Bytes {
    return result((_, out) => lib().hpt_keygen(i32(algorithm), out));
  }

  /** The key in a file that `hapteron keygen` made. The library cannot open files, so this needs the content. */
  static read(content: Data): Key {
    return new Key(undefined, content);
  }

  /** A new key that is gone when the page or the program ends. */
  static generate(algorithm: number): Key {
    return new Key(algorithm, Key.newPrivate(algorithm));
  }

  prove(place: Place, kind: number, content: Data): Bytes {
    return result((a, out) => lib().hpt_key_prove(place.pointer, this.pointer, u8(kind), a.view(content), out));
  }

  /** The same for the `digest` of a content. */
  proveDigest(digest: Uint8Array): Bytes {
    return result((a, out) => lib().hpt_key_prove_digest(this.pointer, a.view(digest), out));
  }
}

/** The authority of a key that something else keeps. */
export function authorityOf(algorithm: number, publicKey: Uint8Array): Bytes {
  return result((a, out) => lib().hpt_authority(i32(algorithm), a.view(publicKey), out));
}

/** The proof that a signature of `Place.digest` makes. */
export function proofOf(signature: Uint8Array): Bytes {
  return result((a, out) => lib().hpt_proof(a.view(signature), out));
}

/** The authority of at least `need` of these authorities. */
export function threshold(need: number, members: readonly Uint8Array[]): Bytes {
  return result((a, out) => lib().hpt_threshold(u32(need), a.views(members), members.length, out));
}

/** At least `need` of these together. A member is a signer, or just the authority of one that does not take part. */
export class Group implements Signer {
  readonly authority: Bytes;
  readonly #members: readonly (Signer | Uint8Array)[];

  constructor(need: number, members: readonly (Signer | Uint8Array)[]) {
    this.#members = members;
    this.authority = threshold(need, members.map((m) => (m instanceof Uint8Array ? m : m.authority)));
  }

  async prove(place: Place, kind: number, content: Data): Promise<Bytes> {
    const prove = (m: Signer | Uint8Array) => (m instanceof Uint8Array ? new Uint8Array() : m.prove(place, kind, content));
    const parts = await Promise.all(this.#members.map(prove));
    return result((a, out) => lib().hpt_threshold_proof(a.views(parts), parts.length, out));
  }
}

/** A signer for only one kind of statement in one place. */
export class Limited implements Signer {
  readonly authority: Bytes;
  readonly #signer: Signer;

  constructor(place: Place, kind: number, signer: Signer) {
    this.#signer = signer;
    this.authority = result((a, out) => lib().hpt_limited(place.pointer, u8(kind), a.view(signer.authority), out));
  }

  async prove(place: Place, kind: number, content: Data): Promise<Bytes> {
    const proof = await this.#signer.prove(place, kind, content);
    return result((a, out) => lib().hpt_limited_proof(a.view(content), a.view(proof), out));
  }
}

/** Let the signer sign the content, and add the proof to the frame. */
async function signed(place: Place, signer: Signer, kind: number, [frame, content]: [Bytes, Bytes]): Promise<Bytes> {
  const proof = await signer.prove(place, kind, content);
  return result((a, out) => lib().hpt_signed(a.view(frame), a.view(proof), out));
}

/**
 * The signer `grantor` lets the authority `grantee` sign for it, from one second to another, both included. Let the grant begin
 * some minutes ago, because clocks differ. The result is a byte string, to be stored and sent.
 */
export async function grant(place: Place, grantor: Signer, grantee: Uint8Array, since: Date, until: Date): Promise<Bytes> {
  const [begin, end] = [seconds(since), seconds(until)];
  return signed(place, grantor, Kind.GRANT, unsigned((a, frame, content) => {
    const [from, to] = [a.view(grantor.authority), a.view(grantee)];
    return lib().hpt_grant(place.pointer, from, to, begin, end, frame, content);
  }));
}

/** What a grant says. */
export interface Grant {
  grantor: Bytes;
  grantee: Bytes;
  since: Date;
  until: Date;
  epoch: bigint;
}

/** This does not check the grant. See `Place.checkGrant`. */
export function readGrant(grant: Uint8Array): Grant {
  let out = 0;
  return call(
    (a) => lib().hpt_grant_read(a.view(grant), (out = a.structure(40)), out + 8, out + 16, out + 24, out + 32),
    () => {
      const [since, until, epoch] = [date(out + 16), date(out + 24), numbers.getBigUint64(out + 32, true)];
      return { grantor: take(out), grantee: take(out + 8), since, until, epoch };
    },
  );
}

/**
 * The proof of the grantee and the grant together are a proof of the grantor. With `recorded`, the result is short, because it
 * does not contain the grant, but it convinces only places that have recorded the grant.
 */
export function grantedProof(place: Place, grant: Uint8Array, proof: Uint8Array, recorded = false): Bytes {
  return result((a, out) => lib().hpt_granted_proof(place.pointer, a.view(grant), recorded ? 1 : 0, a.view(proof), out));
}

/** A signer that got a grant, and signs for the grantor. For `recorded`, see `grantedProof`. */
export class Granted implements Signer {
  readonly authority: Bytes;
  readonly #grant: Uint8Array;
  readonly #signer: Signer;
  readonly #recorded: boolean;

  constructor(grant: Uint8Array, signer: Signer, recorded = false) {
    const { grantor, grantee } = readGrant(grant), mine = signer.authority;
    if (grantee.length !== mine.length || grantee.some((b, i) => b !== mine[i])) throw new Refused(Reason.OTHER_KEY);
    this.authority = grantor;
    this.#grant = grant;
    this.#signer = signer;
    this.#recorded = recorded;
  }

  async prove(place: Place, kind: number, content: Data): Promise<Bytes> {
    return grantedProof(place, this.#grant, await this.#signer.prove(place, kind, content), this.#recorded);
  }
}

/**
 * The signer `author` ends a grant that it signed, or a stream. `frame` is the grant, or the first frame of the stream. The result
 * is for `Place.revoke`.
 */
export async function revocation(place: Place, author: Signer, frame: Uint8Array): Promise<Bytes> {
  return signed(place, author, Kind.REVOKE, unsigned((a, revocation, request) =>
    lib().hpt_revocation(place.pointer, a.view(author.authority), a.view(frame), revocation, request)));
}

/**
 * The signer `author` ends every grant and every stream that it signed so far. The result is for `Place.revoke`.
 *
 * Single messages that it signed go on to count: whoever does not want that has to stop trusting the author.
 *
 * Give the result to the place of the author as well, again after every start. Otherwise the author goes on to make grants and
 * streams that all others refuse with `Reason.OLD_EPOCH`.
 */
export async function revocationOfAll(place: Place, author: Signer): Promise<Bytes> {
  return signed(place, author, Kind.REVOKE_ALL, unsigned((a, revocation, request) =>
    lib().hpt_revocation_of_all(place.pointer, a.view(author.authority), revocation, request)));
}

/** Whose revocation this is. This does not check it. */
export function revocationAuthor(revocation: Uint8Array): Bytes {
  return result((a, out) => lib().hpt_revocation_author(a.view(revocation), out));
}

/** Proofs for many statements of one kind, with one signature if possible. */
export async function proveAll(
  place: Place, signer: Signer, kind: number, contents: readonly Data[],
): Promise<Uint8Array[]> {
  if (signer.proveAll) return signer.proveAll(place, kind, contents);
  if (contents.length < 2) return Promise.all(contents.map((c) => signer.prove(place, kind, c)));
  const n = contents.length;
  const list = result((a, out) => lib().hpt_list(place.pointer, u8(kind), a.views(contents), n, out));
  const proof = await signer.prove(place, Kind.LIST, list);
  let out = 0;
  return call(
    (a) => {
      out = a.structure(8 * n);
      return lib().hpt_list_proofs(place.pointer, kind, a.views(contents), n, a.view(proof), out);
    },
    () => contents.map((_, i) => take(out + 8 * i)),
  );
}

// ---- Streams ----

/** One way to protect the messages of a stream. */
export interface Offer {
  seal: number;
  agreement: number;
}

/** ChaCha20-Poly1305 comes first because WebAssembly has no instructions for AES. */
const OFFERS: readonly Offer[] = [
  { seal: Algorithm.CHACHA20_POLY1305, agreement: Algorithm.X_WING },
  { seal: Algorithm.AES_256_GCM, agreement: Algorithm.X_WING },
];

/** A reader asks for a stream. Send `frame` to the source. */
export class Invitation extends Handle {
  readonly frame: Bytes;

  private constructor(pointer: number, proof: Uint8Array | undefined) {
    super("invitation", pointer);
    this.frame = result((a, out) => lib().hpt_invitation_frame(this.pointer, a.view(proof), out));
  }

  /**
   * The invitation counts until `until`, or for ten minutes: the clock of the source may be ahead. The best offer comes first.
   * With an empty list of offers, there is no key, and nothing is encrypted. `me` may be missing, but nobody encrypts for a
   * reader that does not say who it is.
   */
  static async open(place: Place, me: Signer | undefined, until?: Date, offers = OFFERS): Promise<Invitation> {
    const end = until ? seconds(until) : seconds(place.time) + 600n;
    let content = new Uint8Array();
    const invitation = new Handle("invitation", made((a, out) => {
      const pairs = a.structure(8 * offers.length), name = a.view(me?.authority), text = a.structure(8);
      offers.forEach((o, i) => {
        numbers.setInt32(pairs + 8 * i, i32(o.seal), true);
        numbers.setInt32(pairs + 8 * i + 4, i32(o.agreement), true);
      });
      const code = lib().hpt_invitation_new(place.pointer, name, end, pairs, offers.length, out, text);
      lib();
      if (!code) content = take(text);
      return code;
    }));
    try {
      const proof = await me?.prove(place, Kind.INVITE, content);
      return new Invitation(invitation.give(), proof);
    } finally {
      invitation.free(); // if it was not given away
    }
  }
}

/** The source checked an invitation and agreed on a key. An answer is for one stream. */
export class Answer extends Handle {
  /** Who asked. Look whether it is welcome before you go on. */
  readonly reader: Bytes;

  constructor(place: Place, invitation: Uint8Array) {
    let reader = new Uint8Array();
    super("answer", made((a, out) => {
      const who = a.structure(8), code = lib().hpt_accept(place.pointer, a.view(invitation), out, who);
      lib();
      if (!code) reader = take(who);
      return code;
    }));
    this.reader = reader;
  }
}

/** How a stream works. */
export interface Terms {
  /** The last second in which the stream counts. */
  until: Date;
  /** The first one. */
  since?: Date | undefined;
  /** Messages may be lost or arrive in any order. Otherwise all of them arrive in order. */
  anyOrder?: boolean | undefined;
  /** How many messages may wait for a checkpoint: 1,000 if nothing else is said. 0: there are no checkpoints. */
  window?: number | undefined;
  /** The only authority that may read. An invitation decides this if there is one. */
  audience?: Uint8Array | undefined;
  /** For the application. */
  label?: Data | undefined;
  /** Another authority that signs the checkpoints. */
  signer?: Uint8Array | undefined;
  /** Send the authority of the author along, for readers that know only its hash. */
  introduce?: boolean | undefined;
  /** For the reader that asked for the stream. The stream uses it up, also if it cannot be opened. */
  answer?: Answer | undefined;
}

/** The sending side of a stream. Send `frame` first. */
export class Source extends Handle {
  readonly frame: Bytes;
  /** What the stream is known by. */
  readonly stream: Bytes;
  /** The last second in which the stream counts, which is not after the end of a grant that was used to open it. */
  readonly until: Date;
  /** Whether messages are encrypted. */
  readonly encrypted: boolean;
  readonly #place: Place;
  readonly #overhead: number;

  private constructor(place: Place, pointer: number, frame: Bytes) {
    super("source", pointer);
    this.#place = place;
    this.frame = frame;
    this.#overhead = lib().hpt_source_overhead(pointer) as number;
    let out = 0;
    [this.stream, this.until, this.encrypted] = call(
      (a) => lib().hpt_source_about(pointer, (out = a.structure(24)), out + 8, out + 16),
      () => [take(out), date(out + 8), numbers.getUint8(out + 16) === 1] as const,
    );
  }

  /** Open a stream. */
  static async open(place: Place, author: Signer, terms: Terms): Promise<Source> {
    const window = u32(terms.window ?? 1000), since = terms.since ? seconds(terms.since) : 0n, until = seconds(terms.until);
    const answer = terms.answer?.give() ?? 0;
    let content = new Uint8Array(), frame = new Uint8Array();
    const draft = new Handle("draft", made((a, out) => {
      const t = a.structure(48), text = a.structure(8);
      numbers.setUint8(t, terms.anyOrder ? 1 : 0);
      numbers.setUint8(t + 1, terms.introduce ? 1 : 0);
      numbers.setUint32(t + 4, window, true);
      a.put(t + 8, terms.audience);
      a.put(t + 16, terms.label);
      a.put(t + 24, terms.signer);
      numbers.setBigUint64(t + 32, since, true);
      numbers.setBigUint64(t + 40, until, true);
      const code = lib().hpt_draft_new(place.pointer, a.view(author.authority), t, answer, out, text);
      lib();
      if (!code) content = take(text);
      return code;
    }));
    try {
      const proof = await author.prove(place, Kind.OPEN, content);
      const pointer = made((a, out) => {
        const text = a.structure(8), code = lib().hpt_source_new(draft.give(), a.view(proof), out, text);
        lib();
        if (!code) frame = take(text);
        return code;
      });
      return new Source(place, pointer, frame);
    } finally {
      draft.free(); // if it was not given away
    }
  }

  /** How many messages fit before a checkpoint has to be sent. */
  get room(): number {
    return (lib().hpt_source_room(this.pointer) as number) >>> 0;
  }

  /** The frame for a message. Not for streams for everybody in any order. */
  data(message: Data): Bytes {
    const m = typeof message === "string" ? encoder.encode(message) : message;
    let out = 0, length = 0;
    return call(
      (a) => {
        const view = a.view(m), room = m.length + this.#overhead;
        length = a.structure(4);
        out = a.buffer(room);
        return lib().hpt_source_data(this.pointer, view, out, room, length);
      },
      () => bytes.slice(out, out + numbers.getUint32(length, true)),
    );
  }

  /** For streams for everybody in any order: the message can be sent after the next checkpoint. */
  add(message: Data): void {
    call((a) => lib().hpt_source_add(this.pointer, a.view(message)), done);
  }

  /**
   * One signature for everything since the last time. The first frame is the checkpoint, the others are the messages that were
   * added. These may be lost or change places, but each of them needs the checkpoint: it is best sent several times. `last`:
   * nothing follows. If this fails, the messages wait again. The stream can go on while the signer is busy.
   */
  async checkpoint(signer: Signer, last = false): Promise<Uint8Array[]> {
    const content = this.cut(last);
    try {
      return this.confirm(await signer.prove(this.#place, Kind.CHECKPOINT, content));
    } catch (e) {
      this.putBack();
      throw e;
    }
  }

  /** The first half of `checkpoint`: the content of the statement `Kind.CHECKPOINT` that has to be signed. */
  cut(last = false): Bytes {
    return result((_, out) => lib().hpt_source_cut(this.pointer, last ? 1 : 0, out));
  }

  /**
   * The second half of `checkpoint`: the frames to send. This refuses a proof that no reader would accept. Then call it again
   * with the right one, or `putBack`.
   */
  confirm(proof: Uint8Array): Bytes[] {
    const frames = [];
    let next = result((a, out) => lib().hpt_source_checkpoint(this.pointer, a.view(proof), out));
    while (next.length) {
      frames.push(next);
      next = result((_, out) => lib().hpt_source_next(this.pointer, out));
    }
    return frames;
  }

  /** Nobody signed what was cut. The messages wait again. */
  putBack(): void {
    call(() => lib().hpt_source_put_back(this.pointer), done);
  }

  /** For streams with a key and without checkpoints: nothing follows. */
  end(): Bytes {
    return result((_, out) => lib().hpt_source_end(this.pointer, out));
  }
}

/** What a reader wants from a stream. */
export interface Expect {
  /** Who the stream has to come from. */
  author?: Uint8Array | undefined;
  /** Only the hash of it, if `author` is missing and the stream introduces its author. */
  authorId?: Uint8Array | undefined;
  /** The authority of this reader. */
  me?: Uint8Array | undefined;
  /** The invitation that the stream answers. */
  invitation?: Invitation | undefined;
  /** The most messages that may wait for a checkpoint: 1,048,576 if nothing else is said. */
  window?: number | undefined;
  /** How many checkpoints to keep, the newest ones, so that messages can be proven to others. */
  keep?: number | undefined;
}

/** What a frame brought. `kind` is one of `EventKind`. */
export interface Event {
  kind: number;
  position: bigint;
  message: Bytes;
}

/** The receiving side of a stream. */
export class Reader extends Handle {
  /** The authority that the stream comes from. */
  readonly author: Bytes;
  /** What the stream is known by. */
  readonly stream: Bytes;
  /** What the author wrote on the stream for the application. */
  readonly label: Bytes;
  /** The keys that signed the opening. See `Signers`. */
  readonly signers: Bytes[];
  /** The last second in which the stream counts, which is not after the end of a grant that was used to open it. */
  readonly until: Date;
  /** Whether messages are encrypted. */
  readonly encrypted: boolean;

  /** Begin to read a stream with its first frame. */
  constructor(place: Place, expect: Expect, frame: Uint8Array) {
    const window = u32(expect.window ?? 1 << 20), keep = u32(expect.keep ?? 0);
    super("reader", made((a, out) => {
      const e = a.structure(40);
      a.put(e, expect.author);
      a.put(e + 8, expect.authorId);
      a.put(e + 16, expect.me);
      numbers.setUint32(e + 24, expect.invitation?.pointer ?? 0, true);
      numbers.setUint32(e + 28, window, true);
      numbers.setUint32(e + 32, keep, true);
      return lib().hpt_reader_new(place.pointer, e, a.view(frame), out);
    }));
    let b = 0;
    [this.author, this.stream, this.label, this.signers, this.until, this.encrypted] = call(
      (a) => lib().hpt_reader_about(this.pointer, (b = a.structure(48)), b + 8, b + 16, b + 24, b + 32, b + 40),
      () => {
        const until = date(b + 32), encrypted = numbers.getUint8(b + 40) === 1;
        return [take(b), take(b + 8), take(b + 16), split(take(b + 24)), until, encrypted] as const;
      },
    );
  }

  /** Read a frame. The frame does not change. */
  take(frame: Uint8Array): Event {
    let at = 0, out = 0;
    return call(
      (a) => {
        at = a.copy(frame);
        out = a.structure(24);
        return lib().hpt_reader_take(this.pointer, at, frame.length, out);
      },
      () => {
        const begin = at + numbers.getUint32(out + 16, true), length = numbers.getUint32(out + 20, true);
        const message = bytes.slice(begin, begin + length);
        return { kind: numbers.getUint8(out), position: numbers.getBigUint64(out + 8, true), message };
      },
    );
  }

  /**
   * Check the checkpoints that arrived. In a stream in order, one signature covers all of them. If one of them is not genuine,
   * this throws `Refused`, but the others count all the same.
   */
  settle(): void {
    call(() => lib().hpt_reader_settle(this.pointer), done);
  }

  /** In a stream in order, all messages below this position are proven by a signature. */
  get proven(): bigint {
    return BigInt.asUintN(64, lib().hpt_reader_proven(this.pointer) as bigint);
  }

  /** The sender said that nothing follows. If it said so with a checkpoint, `settle` has checked it. */
  get ended(): boolean {
    return lib().hpt_reader_ended(this.pointer) === 1;
  }

  /**
   * Something that proves one message to others. The checkpoint that covers it has to be among those that are kept. `frame` is
   * needed only for streams for everybody in any order.
   */
  evidence(position: bigint, frame?: Uint8Array): Bytes {
    if (position !== BigInt.asUintN(64, position)) throw new RangeError(`${position} is not a position`);
    return result((a, out) => lib().hpt_reader_evidence(this.pointer, position, a.view(frame), out));
  }
}
