/**
 * Keys that a hapterond keeps in another process. For Node, Deno and Bun.
 *
 *     const key = await Remote.open("/run/hapterond", "release");
 *     const proof = await key.prove(place, Kind.MESSAGE, "hello");
 *
 * The other process works for one domain, and refuses to sign for another one.
 */
import { connect, type Socket } from "node:net";
import { type Data, type Place, Reason, Refused, type Signer } from "./hapteron.ts";

const VERSION = 2, SIGN = 1, KEYS = 2, ALONE = 1;

interface Waiting {
  resolve(body: Buffer): void;
  reject(why: Error): void;
}

/** One connection. The answers come in the order of the questions. */
class Line {
  readonly #socket: Socket;
  readonly #waiting: Waiting[] = [];
  #rest: Buffer = Buffer.alloc(0);
  open = true;

  constructor(path: string) {
    this.#socket = connect(path);
    this.#socket.on("data", (part) => this.#read(part as Buffer));
    this.#socket.on("error", () => {}); // and then it closes
    this.#socket.on("close", () => {
      this.open = false;
      for (const w of this.#waiting.splice(0)) w.reject(new Refused(Reason.GONE));
    });
  }

  ask(operation: number, body = Buffer.alloc(0)): Promise<Buffer> {
    const head = Buffer.of(0, 0, 0, 0, VERSION, operation);
    head.writeUInt32BE(head.length + body.length);
    return new Promise((resolve, reject) => {
      if (!this.open) return reject(new Refused(Reason.GONE));
      this.#waiting.push({ resolve, reject });
      this.#socket.ref(); // the program does not end while it waits for an answer
      this.#socket.write(Buffer.concat([head, body]));
    });
  }

  /** The names and authorities of all keys. */
  async keys(): Promise<Map<string, Uint8Array>> {
    const body = await this.ask(KEYS), keys = new Map<string, Uint8Array>();
    for (let at = 0; at < body.length; ) {
      const name = body.subarray(at + 1, (at += 1 + body.readUInt8(at)));
      const authority = body.subarray(at + 3, (at += 3 + body.readUIntBE(at, 3)));
      keys.set(name.toString(), new Uint8Array(authority));
    }
    return keys;
  }

  #read(part: Buffer): void {
    this.#rest = this.#rest.length ? Buffer.concat([this.#rest, part]) : part;
    while (this.#rest.length >= 6) {
      const length = this.#rest.readUInt32BE();
      if (this.#rest[4] !== VERSION || length < 6) return this.end();
      if (this.#rest.length < length) return;
      const status = this.#rest[5], body = this.#rest.subarray(6, length);
      this.#rest = this.#rest.subarray(length);
      const w = this.#waiting.shift();
      if (!w) return this.end();
      if (status === 0) w.resolve(body);
      else w.reject(new Refused(body.length === 2 ? body.readUInt16BE() : Reason.MALFORMED));
      if (!this.#waiting.length) this.#socket.unref();
    }
  }

  end(): void {
    this.open = false;
    this.#socket.destroy();
  }
}

/** A key that a hapterond keeps. If the other process was started again, the next request connects again. */
export class Remote implements Signer {
  readonly authority: Uint8Array;
  readonly #path: string;
  readonly #name: string;
  readonly #flags: number;
  /** A connection, and whether the key there is still the same one. */
  #now: { line: Line; same: Promise<void> } | undefined;

  private constructor(path: string, name: string, alone: boolean, authority: Uint8Array) {
    this.#path = path;
    this.#name = name;
    this.#flags = alone ? ALONE : 0;
    this.authority = authority;
  }

  /**
   * Use the key with this name. With `alone`, every proof has a signature of its own. Without it, statements that wait at the
   * same time share one, and their proofs are lists. Some verifiers cannot check lists, for example contracts on a blockchain.
   */
  static async open(path: string, name: string, { alone = false } = {}): Promise<Remote> {
    const authority = (await Remote.keys(path)).get(name);
    if (!authority) throw new Error(`${path} has no key with the name ${name}`);
    return new Remote(path, name, alone, authority);
  }

  /** The names and authorities of all keys that the other process keeps. */
  static async keys(path: string): Promise<Map<string, Uint8Array>> {
    const line = new Line(path);
    try {
      return await line.keys();
    } finally {
      line.end();
    }
  }

  /** The other process may have been started again, with another key under the same name. */
  async #check(line: Line): Promise<void> {
    try {
      const authority = (await line.keys()).get(this.#name);
      if (!authority) throw new Refused(Reason.UNKNOWN_AUTHORITY);
      if (Buffer.compare(authority, this.authority) !== 0) throw new Refused(Reason.OTHER_KEY);
    } catch (e) {
      line.end(); // the next request asks again
      throw e;
    }
  }

  async prove(place: Place, kind: number, content: Data): Promise<Uint8Array> {
    const name = Buffer.from(this.#name), digest = place.digest(kind, content);
    const head = [Buffer.of(name.length), name, Buffer.of(this.#flags, kind, digest.length), digest];
    const request = Buffer.concat([...head, typeof content === "string" ? Buffer.from(content) : content]);
    if (!this.#now?.line.open) {
      const line = new Line(this.#path);
      this.#now = { line, same: this.#check(line) };
    }
    const { line, same } = this.#now;
    await same;
    return new Uint8Array(await line.ask(SIGN, request));
  }

  /** The other process signs what waits at the same time with one signature, unless the key was opened with `alone`. */
  proveAll(place: Place, kind: number, contents: readonly Data[]): Promise<Uint8Array[]> {
    return Promise.all(contents.map((c) => this.prove(place, kind, c)));
  }

  /** Close the connection. Whoever still waits for an answer hears that it is gone. */
  close(): void {
    this.#now?.line.end();
  }
}
