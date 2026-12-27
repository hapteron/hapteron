/**
 * Keys that a hapterond keeps in another process. For Node, Deno and Bun.
 *
 *     const key = await Remote.open("/run/hapterond", "release");
 *     const proof = await key.prove(place, Kind.MESSAGE, "hello");
 *
 * The other process signs for the domain that it was started with, whatever the place is called here.
 */
import { connect, type Socket } from "node:net";
import { type Data, type Place, Reason, Refused, type Signer } from "./hapteron.ts";

const VERSION = 1, SIGN = 1, KEYS = 2;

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

  ask(operation: number, ...body: Uint8Array[]): Promise<Buffer> {
    const head = Buffer.alloc(6);
    head.writeUInt32BE(body.reduce((n, b) => n + b.length, head.length));
    head[4] = VERSION;
    head[5] = operation;
    return new Promise((resolve, reject) => {
      this.#waiting.push({ resolve, reject });
      this.#socket.ref(); // the program does not end while it waits for an answer
      this.#socket.write(Buffer.concat([head, ...body]));
    });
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
  readonly #name: Buffer;
  #line: Line | undefined;

  private constructor(path: string, name: string, authority: Uint8Array) {
    this.#path = path;
    this.#name = Buffer.from(name);
    this.authority = authority;
  }

  /** Use the key with this name. */
  static async open(path: string, name: string): Promise<Remote> {
    const authority = (await Remote.keys(path)).get(name);
    if (!authority) throw new Error(`${path} has no key with the name ${name}`);
    return new Remote(path, name, authority);
  }

  /** The names and authorities of all keys that the other process keeps. */
  static async keys(path: string): Promise<Map<string, Uint8Array>> {
    const line = new Line(path), keys = new Map<string, Uint8Array>();
    try {
      const body = await line.ask(KEYS);
      for (let at = 0; at < body.length; ) {
        const name = body.subarray(at + 1, (at += 1 + body.readUInt8(at)));
        const authority = body.subarray(at + 3, (at += 3 + body.readUIntBE(at, 3)));
        keys.set(name.toString(), new Uint8Array(authority));
      }
    } finally {
      line.end();
    }
    return keys;
  }

  async prove(_place: Place, kind: number, content: Data): Promise<Uint8Array> {
    if (!this.#line?.open) this.#line = new Line(this.#path);
    const c = typeof content === "string" ? Buffer.from(content) : content;
    return new Uint8Array(await this.#line.ask(SIGN, Buffer.of(this.#name.length), this.#name, Buffer.of(kind), c));
  }

  /** The other process signs what waits at the same time with one signature. */
  proveAll(place: Place, kind: number, contents: readonly Data[]): Promise<Uint8Array[]> {
    return Promise.all(contents.map((c) => this.prove(place, kind, c)));
  }

  /** Close the connection. Whoever still waits for an answer hears that it is gone. */
  close(): void {
    this.#line?.end();
  }
}
