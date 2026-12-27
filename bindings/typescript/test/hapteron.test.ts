// The same tests as in the other languages. Run them with: npm test
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { once } from "node:events";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import {
  Algorithm, Answer, authorityOf, type Data, EventKind, grant, Granted, Group, Invitation, Key, Kind, Limited, load, type Offer,
  Place, proofOf, proveAll, Reader, Reason, Refused, revocation, revocationOfAll, type Signer, Source, threshold,
} from "../src/hapteron.ts";
import { Remote } from "../src/remote.ts";

const { ML_DSA_65, ED25519, AES_256_GCM, X_WING } = Algorithm;
const at = (seconds: number) => new Date(seconds * 1000);
const text = (b: Uint8Array) => new TextDecoder().decode(b);
const same = (a: Uint8Array, b: Uint8Array) => assert.deepEqual(new Uint8Array(a), new Uint8Array(b));

async function refuses(why: number, run: () => unknown): Promise<void> {
  try {
    await run();
  } catch (e) {
    assert(e instanceof Refused, String(e));
    if (why) assert.equal(e.code, why, e.message);
    return;
  }
  assert.fail("this was not refused");
}

function newPlace(): Place {
  const place = new Place("test");
  place.setTime(at(100));
  return place;
}

/** The key is in Node's own ML-DSA. The library never sees it, and has to wait for the signature. */
class Elsewhere implements Signer {
  readonly #keys = generateKeyPairSync("ml-dsa-65");
  readonly signed: number[] = [];
  broken = false;

  get authority(): Uint8Array {
    return authorityOf(ML_DSA_65, this.#keys.publicKey.export({ type: "spki", format: "der" }).subarray(-1952));
  }

  async prove(place: Place, kind: number, content: Data): Promise<Uint8Array> {
    await new Promise((resolve) => setTimeout(resolve, 1));
    if (this.broken) throw new Error("the security module does not answer");
    this.signed.push(kind);
    return proofOf(sign(null, place.digest(kind, content), this.#keys.privateKey));
  }
}

before(() => load());

test("keys", async () => {
  const place = newPlace();
  for (const algorithm of [Algorithm.ML_DSA_44, ML_DSA_65, Algorithm.ML_DSA_87, ED25519, Algorithm.P256]) {
    const secret = Key.newPrivate(algorithm), key = new Key(algorithm, secret);
    same(key.authority, new Key(algorithm, secret).authority);
    const proof = key.prove(place, Kind.MESSAGE, "x");
    place.verify(key.authority, Kind.MESSAGE, "x", proof);
    await refuses(Reason.BAD_SIGNATURE, () => place.verify(key.authority, Kind.MESSAGE, "y", proof));
    await refuses(Reason.BAD_SIGNATURE, () => place.verify(key.authority, Kind.OPEN, "x", proof));
    await refuses(Reason.BAD_SIGNATURE, () => new Place("elsewhere").verify(key.authority, Kind.MESSAGE, "x", proof));
    const careful = new Place("test").without(algorithm);
    await refuses(Reason.UNKNOWN_MODULE, () => careful.verify(key.authority, Kind.MESSAGE, "x", proof));
    key.free();
    key.free();
    assert.throws(() => key.prove(place, Kind.MESSAGE, "x"), /freed/);
  }
  await refuses(Reason.UNKNOWN_MODULE, () => new Key(1, new Uint8Array(32)));
  {
    using short = new Place("short");
    assert.equal(short.id(threshold(1, [new Uint8Array(0)].slice(1).concat(Key.generate(ED25519).authority))).length, 32);
  }
});

test("an algorithm from outside", async () => {
  const NUMBER = -70999, keys = generateKeyPairSync("ec", { namedCurve: "P-384" });
  const p384: Signer = {
    authority: authorityOf(NUMBER, keys.publicKey.export({ type: "spki", format: "der" })),
    prove: (place, kind, content) => proofOf(sign("sha384", place.digest(kind, content), keys.privateKey)),
  };
  const check = (publicKey: Uint8Array, digest: Uint8Array, signature: Uint8Array) =>
    verify("sha384", digest, createPublicKey({ key: Buffer.from(publicKey), type: "spki", format: "der" }), signature);
  const place = newPlace().withSignature(NUMBER, check), both = new Group(2, [p384, Key.generate(ML_DSA_65)]);
  const proof = await both.prove(place, Kind.MESSAGE, "x");
  place.verify(both.authority, Kind.MESSAGE, "x", proof);
  await refuses(Reason.BAD_SIGNATURE, () => place.verify(both.authority, Kind.MESSAGE, "y", proof));
  await refuses(Reason.UNKNOWN_MODULE, () => newPlace().verify(both.authority, Kind.MESSAGE, "x", proof));
  await refuses(Reason.ARGUMENT, () => newPlace().withSignature(0, check));
  const promises = newPlace().withSignature(NUMBER, (async () => true) as unknown as typeof check);
  await refuses(Reason.BAD_SIGNATURE, () => promises.verify(both.authority, Kind.MESSAGE, "x", proof));
  const broken = newPlace().withSignature(NUMBER, () => { throw new Error("out of order"); });
  assert.throws(() => broken.verify(both.authority, Kind.MESSAGE, "x", proof), /out of order/);
  place.verify(both.authority, Kind.MESSAGE, "x", proof);
  // the check may use the library as well
  const nested = newPlace().withSignature(NUMBER, (k, d, s) => (newPlace().verify(both.authority.slice(), 4, "x", proof), check(k, d, s)));
  await refuses(Reason.UNKNOWN_MODULE, () => nested.verify(both.authority, Kind.MESSAGE, "x", proof));
});

test("large and small contents", () => {
  const place = newPlace(), key = Key.generate(ED25519);
  for (const size of [0, 1, 65_000, 65_536, 70_000, 5_000_000]) {
    const content = new Uint8Array(size).fill(7), proof = key.prove(place, Kind.MESSAGE, content);
    place.verify(key.authority, Kind.MESSAGE, content, proof);
  }
});

test("one signature for many", async () => {
  const place = newPlace(), outside = new Elsewhere();
  const contents = Array.from({ length: 1000 }, (_, i) => `content ${i}`);
  for (const signer of [outside, Key.generate(ML_DSA_65)]) {
    const proofs = await proveAll(place, signer, Kind.MESSAGE, contents);
    proofs.forEach((p, i) => place.verify(signer.authority, Kind.MESSAGE, contents[i]!, p));
  }
  assert.deepEqual(outside.signed, [Kind.LIST]);
  assert.deepEqual(await proveAll(place, outside, Kind.MESSAGE, []), []);
});

test("combined", async () => {
  const place = newPlace(), main = Key.generate(ML_DSA_65), other = Key.generate(ED25519);
  const both = new Group(2, [main, other]), one = new Group(1, [main.authority, other]);
  same(both.authority, threshold(2, [main.authority, other.authority]));
  place.verify(both.authority, Kind.MESSAGE, "x", await both.prove(place, Kind.MESSAGE, "x"));
  place.verify(one.authority, Kind.MESSAGE, "x", await one.prove(place, Kind.MESSAGE, "x"));
  const half = await one.prove(place, Kind.MESSAGE, "x");
  await refuses(Reason.TOO_FEW, () => place.verify(both.authority, Kind.MESSAGE, "x", half));

  const worker = new Limited(place, Kind.MESSAGE, other);
  const g = await grant(place, main, worker.authority, at(50), at(150));
  const shown = new Granted(g, worker), short = new Granted(g, worker, true);
  const verify = async (s: Signer, kind: number = Kind.MESSAGE) =>
    place.verify(main.authority, kind, "x", await s.prove(place, kind, "x"));
  await verify(shown);
  await refuses(Reason.NOT_ALLOWED, () => verify(shown, Kind.OPEN));
  await refuses(0, () => verify(short));
  place.record(g);
  await verify(short);
  assert((await short.prove(place, Kind.MESSAGE, "x")).length < 200);
  place.setTime(at(151));
  await refuses(Reason.NOT_NOW, () => verify(shown));
  place.setTime(at(100));
  const wrong = await revocation(place, other, Kind.GRANT, g.content);
  await refuses(0, () => place.revoke(main.authority, Kind.GRANT, g.content, wrong));
  place.revoke(main.authority, Kind.GRANT, g.content, await revocation(place, main, Kind.GRANT, g.content));
  await refuses(Reason.REVOKED, () => verify(shown));
  await refuses(Reason.REVOKED, () => verify(short));
});

test("the end of everything", async () => {
  const place = newPlace(), main = Key.generate(ML_DSA_65), other = Key.generate(ED25519);
  const verify = async (s: Signer) =>
    place.verify(main.authority, Kind.MESSAGE, "x", await s.prove(place, Kind.MESSAGE, "x"));
  const old = new Granted(await grant(place, main, other.authority, at(0), at(200)), other);
  await verify(old);
  place.revokeAll(main.authority, await revocationOfAll(place, main));
  await refuses(0, () => verify(old));
  await verify(new Granted(await grant(place, main, other.authority, at(0), at(200)), other));
});

for (const [name, anyOrder, seal, window] of [
  ["for everybody, in order", false, 0, 50],
  ["for everybody, any order", true, 0, 50],
  ["encrypted, with checkpoints", false, AES_256_GCM, 50],
  ["tags, in order", false, Algorithm.HMAC_SHA_256, 0],
  ["tags, any order", true, Algorithm.AES_256_GMAC, 0],
  ["encrypted, any order", true, Algorithm.CHACHA20_POLY1305, 0],
] as const) {
  test(`stream ${name}`, async () => {
    const place = newPlace(), author = new Elsewhere(), me = Key.generate(ED25519);
    const offers: Offer[] = seal
      ? [{ seal, agreement: X_WING }, { seal: AES_256_GCM, agreement: Algorithm.ML_KEM_768 }]
      : [];
    const invitation = await Invitation.open(place, me, at(200), offers), answer = new Answer(place, invitation.frame);
    same(answer.reader, me.authority);
    const source = await Source.open(place, author, {
      until: at(200), anyOrder, window, label: "test", introduce: true, answer,
    });
    assert.throws(() => answer.free() ?? answer.pointer, /used up/);
    const expect = { me: me.authority, invitation, window, keep: 10 };
    await refuses(Reason.OTHER_AUTHOR, () => new Reader(place, { ...expect, author: me.authority }, source.frame));
    const reader = new Reader(place, { ...expect, authorId: place.id(author.authority) }, source.frame);
    same(reader.author, author.authority);
    same(reader.stream, source.stream);
    assert.equal(text(reader.label), "test");

    const apart = anyOrder && !seal, frames: Uint8Array[] = [];
    const deliver = async (last: boolean) => {
      author.broken = true;
      await assert.rejects(source.checkpoint(author, last), /does not answer/);
      author.broken = false;
      const [checkpoint, ...rest] = await source.checkpoint(author, last);
      assert.equal(reader.take(checkpoint!).kind, EventKind.CHECKPOINT);
      reader.settle();
      frames.push(...rest);
    };
    for (let i = 0; i < 120; i++) {
      if (source.room === 0) {
        await deliver(false);
        if (!apart) assert.equal(reader.proven, BigInt(i));
      }
      if (apart) {
        source.add(`message ${i}`);
        continue;
      }
      const frame = source.data(`message ${i}`), damaged = frame.slice();
      damaged[damaged.length - 1]! ^= 1;
      if (seal) await refuses(Reason.BAD_TAG, () => reader.take(damaged));
      const e = reader.take(frame);
      assert.equal(e.kind, seal ? EventKind.MESSAGE : EventKind.UNPROVEN);
      assert.equal(e.position, BigInt(i));
      assert.equal(text(e.message), `message ${i}`);
      await refuses(Reason.REPEATED, () => reader.take(frame));
    }
    if (!window) {
      assert.equal(reader.take(source.end()).kind, EventKind.END);
      return;
    }
    await deliver(!apart);
    let kept: Uint8Array | undefined;
    if (!apart) assert.equal(reader.proven, 120n);
    for (const f of frames.reverse()) {
      const e = reader.take(f);
      assert.equal(e.kind, EventKind.MESSAGE);
      assert.equal(text(e.message), `message ${e.position}`);
      if (e.position === 77n) kept = f;
    }
    const evidence = reader.evidence(77n, kept), shown = place.checkEvidence(author.authority, "message 77", evidence);
    assert.equal(shown.position, 77n);
    assert.equal(text(shown.label), "test");
    same(shown.stream, source.stream);
    await refuses(0, () => place.checkEvidence(author.authority, "message 78", evidence));
    const end = await revocation(place, author, Kind.OPEN, source.content);
    place.revoke(author.authority, Kind.OPEN, source.content, end);
    await refuses(Reason.REVOKED, () => place.checkEvidence(author.authority, "message 77", evidence));
  });
}

test("a stream goes on while the signer is busy", async () => {
  const place = newPlace(), author = new Elsewhere();
  const source = await Source.open(place, author, { until: at(200), window: 100 });
  const reader = new Reader(place, { author: author.authority }, source.frame);
  for (let i = 0; i < 10; i++) reader.take(source.data("before"));
  const first = source.checkpoint(author);
  await refuses(Reason.BUSY, () => source.checkpoint(author));
  for (let i = 0; i < 10; i++) reader.take(source.data("meanwhile"));
  for (const f of await first) reader.take(f);
  reader.settle();
  assert.equal(reader.proven, 10n);
  for (const f of await source.checkpoint(author, true)) reader.take(f);
  reader.settle();
  assert.equal(reader.proven, 20n);
});

test("nothing is lost or kept forever", async () => {
  const place = newPlace(), key = Key.generate(ED25519), before = place.digest(Kind.MESSAGE, "x");
  for (let i = 0; i < 20_000; i++) place.id(key.authority);
  for (let i = 0; i < 200; i++) (await Source.open(place, key, { until: at(200) })).free();
  same(place.digest(Kind.MESSAGE, "x"), before);
});

const { HAPTERON: tool, HAPTEROND: daemon } = process.env;
test("a key in another process", { skip: !(tool && daemon) && "HAPTERON and HAPTEROND do not name the programs" }, async () => {
  const folder = await mkdtemp(join(tmpdir(), "hapteron")), socket = join(folder, "socket"), file = join(folder, "key");
  const authority = execFileSync(tool!, ["keygen", "ml-dsa-65", file], { encoding: "utf8" }).trim();
  const start = async () => {
    const child = spawn(daemon!, ["test", socket, `main=${file}`], { stdio: "ignore" });
    after(() => child.kill());
    for (let i = 0; ; i++) {
      try {
        await Remote.keys(socket);
        return child;
      } catch (e) {
        if (i === 100) throw e;
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
    }
  };
  let child = await start();
  const place = newPlace(), key = await Remote.open(socket, "main");
  same(key.authority, Buffer.from(authority, "hex"));
  const check = (i: number) =>
    key.prove(place, Kind.MESSAGE, `content ${i}`).then((p) => place.verify(key.authority, Kind.MESSAGE, `content ${i}`, p));
  await Promise.all(Array.from({ length: 500 }, (_, i) => check(i)));
  await refuses(Reason.NOT_ALLOWED, () => key.prove(place, Kind.LIST, "a list of who knows what"));
  const proofs = await proveAll(place, key, Kind.MESSAGE, ["a", "b", "c"]);
  ["a", "b", "c"].forEach((c, i) => place.verify(key.authority, Kind.MESSAGE, c, proofs[i]!));
  child.kill();
  await once(child, "exit");
  await new Promise((resolve) => setTimeout(resolve, 20));
  await refuses(Reason.GONE, () => check(0));
  child = await start();
  await check(1);
  key.close();
  await assert.rejects(Remote.open(socket, "nobody"), /no key/);
});
