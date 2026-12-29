// The same tests as in the other languages. Run them with: npm test
import assert from "node:assert/strict";
import { type ChildProcess, execFileSync, spawn } from "node:child_process";
import { createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readFile, rename, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import {
  Algorithm, Answer, authorityOf, type Data, Digester, EventKind, FrameType, grant, Granted, grantedProof, Group, Invitation, Key,
  Kind, Limited, load, type Offer, Place, proofOf, proveAll, Reader, readGrant, readHeader, Reason, Refused, revocation,
  revocationAuthor, revocationOfAll, type Signer, Source, threshold,
} from "../src/hapteron.ts";
import { Remote } from "../src/remote.ts";

const { ML_DSA_65, ED25519, AES_256_GCM, X_WING } = Algorithm;
const at = (seconds: number) => new Date(seconds * 1000);
const text = (b: Uint8Array) => new TextDecoder().decode(b);
const same = (a: Uint8Array, b: Uint8Array) => assert.deepEqual(new Uint8Array(a), new Uint8Array(b));
const changed = (b: Uint8Array) => b.with(-1, b.at(-1)! ^ 1);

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
  await refuses(Reason.BAD_KEY, () => new Key(ML_DSA_65, new Uint8Array(31)));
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
  // more than the library can have, and it goes on to work afterwards
  assert.throws(() => place.digest(Kind.MESSAGE, new Uint8Array(3_000_000_000)), /do not fit into the memory.*Digester/);
  same(place.digest(Kind.MESSAGE, "x"), newPlace().digest(Kind.MESSAGE, "x"));
});

test("a content in pieces", async () => {
  const place = newPlace(), key = Key.generate(ML_DSA_65), digester = new Digester(place, Kind.MESSAGE);
  const content = Uint8Array.from({ length: 200_000 }, (_, i) => i % 251);
  for (let i = 0; i < content.length; i += 70_001) digester.add(content.subarray(i, i + 70_001));
  const digest = digester.finish();
  same(digest, place.digest(Kind.MESSAGE, content));
  place.verify(key.authority, Kind.MESSAGE, content, key.proveDigest(digest));
  assert.throws(() => digester.finish(), /used up/);
  assert.throws(() => digester.add("more"), /used up/);
});

test("what does not fit", async () => {
  const place = newPlace(), key = Key.generate(ED25519), { authority } = key, until = at(200);
  for (const wrong of [
    () => place.setTime(at(-1)),
    () => place.setTime(at(0)),
    () => place.setTime(new Date(NaN)),
    () => place.digest(Kind.MESSAGE + 256, "x"),
    () => new Key(2 ** 31, new Uint8Array(32)),
    () => threshold(-1, [authority]),
    () => threshold(1.5, [authority]),
    () => grant(place, key, authority, at(-1), until),
    () => grant(place, key, authority, at(0), at(-1)),
    () => Invitation.open(place, key, at(-1)),
    () => Source.open(place, key, { until: at(-1) }),
    () => Source.open(place, key, { until, since: at(-1) }),
    () => Source.open(place, key, { until, window: -1 }),
    () => Source.open(place, key, { until, window: 2 ** 32 }),
    () => new Reader(place, { author: authority, keep: -1 }, new Uint8Array()),
  ]) await assert.rejects(async () => wrong(), RangeError, String(wrong));
  await refuses(Reason.WRONG_FORM, () => threshold(257, [authority]));
  for (const late of [
    () => grant(place, key, authority, at(0), at(99)), () => Source.open(place, key, { until: at(99) }),
    () => Invitation.open(place, key, at(99)),
  ]) await refuses(Reason.NOT_NOW, late);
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

test("groups", async () => {
  const place = newPlace(), main = Key.generate(ML_DSA_65), other = Key.generate(ED25519);
  const both = new Group(2, [main, other]), one = new Group(1, [main.authority, other]);
  same(both.authority, threshold(2, [main.authority, other.authority]));
  place.verify(both.authority, Kind.MESSAGE, "x", await both.prove(place, Kind.MESSAGE, "x"));
  place.verify(one.authority, Kind.MESSAGE, "x", await one.prove(place, Kind.MESSAGE, "x"));
  const half = await one.prove(place, Kind.MESSAGE, "x");
  await refuses(Reason.TOO_FEW, () => place.verify(both.authority, Kind.MESSAGE, "x", half));
});

test("grants", async () => {
  const place = newPlace(), main = Key.generate(ML_DSA_65), other = Key.generate(ED25519);
  const worker = new Limited(place, Kind.MESSAGE, other), g = await grant(place, main, worker.authority, at(50), at(150));
  const { grantor, grantee, ...rest } = readGrant(g);
  same(grantor, main.authority);
  same(grantee, worker.authority);
  assert.deepEqual(rest, { since: at(50), until: at(150), epoch: 0n });
  const none = new Uint8Array();
  assert.deepEqual(readHeader(g), { length: g.length, type: FrameType.GRANT, last: false, stream: none, position: 0n });

  const shown = new Granted(g, worker), short = new Granted(g, worker, true);
  const verify = async (s: Signer, kind: number = Kind.MESSAGE) =>
    place.verify(main.authority, kind, "x", await s.prove(place, kind, "x"));
  await verify(shown);
  await refuses(Reason.NOT_ALLOWED, () => verify(shown, Kind.OPEN));
  await refuses(Reason.OTHER_KEY, () => new Granted(g, other));
  await refuses(Reason.NOT_RECORDED, () => verify(short));
  place.record(g);
  await verify(short);
  const proof = await short.prove(place, Kind.MESSAGE, "x");
  assert(proof.length < 200);
  // a proof that was made without knowing about the grant
  const finished = await worker.prove(place, Kind.MESSAGE, "x");
  place.verify(main.authority, Kind.MESSAGE, "x", grantedProof(place, g, finished));
  for (const [now, fine] of [[49, false], [50, true], [150, true], [151, false]] as const) {
    place.setTime(at(now));
    for (const ask of [() => place.checkGrant(g), () => place.verify(main.authority, Kind.MESSAGE, "x", proof)]) {
      if (fine) ask();
      else await refuses(Reason.NOT_NOW, ask);
    }
  }
  place.setTime(at(100));
  await refuses(Reason.OTHER_AUTHOR, () => revocation(place, other, g));
  const end = await revocation(place, main, g);
  assert.deepEqual(revocationAuthor(end), main.authority);
  await refuses(Reason.MALFORMED, () => revocationAuthor(g));
  await refuses(Reason.BAD_SIGNATURE, () => place.revoke(changed(end)));
  place.revoke(end);
  place.revoke(end);
  for (const ask of [() => place.checkGrant(g), () => place.record(g), () => verify(shown), () => verify(short)]) {
    await refuses(Reason.REVOKED, ask);
  }
});

test("the end of everything", async () => {
  const place = newPlace(), elsewhere = newPlace(), main = Key.generate(ML_DSA_65), other = Key.generate(ED25519);
  const verify = async (s: Signer, where = place) =>
    where.verify(main.authority, Kind.MESSAGE, "x", await s.prove(place, Kind.MESSAGE, "x"));
  const old = new Granted(await grant(place, main, other.authority, at(0), at(200)), other);
  await verify(old);
  const end = await revocationOfAll(place, main);
  place.revoke(end);
  await refuses(Reason.OLD_EPOCH, () => verify(old));
  const g = await grant(place, main, other.authority, at(0), at(200)), later = new Granted(g, other);
  assert.equal(readGrant(g).epoch, 1n);
  await verify(later);
  await refuses(Reason.NEW_EPOCH, () => verify(later, elsewhere));
  elsewhere.revoke(end);
  await verify(later, elsewhere);
  await verify(main); // a single message goes on to count
});

test("who signed", async () => {
  const place = newPlace(), [main, other, third] = [ML_DSA_65, ED25519, Algorithm.P256].map(Key.generate) as [Key, Key, Key];
  const group = new Group(2, [other, main.authority, third]);
  const signer = new Granted(await grant(place, main, group.authority, at(0), at(150)), group);
  const digest = place.digest(Kind.MESSAGE, "x");
  const ask = async (s: Signer) => place.verifyDigest(s.authority, digest, await s.prove(place, Kind.MESSAGE, "x"));
  assert.deepEqual(await ask(main), { keys: [main.authority], until: undefined });
  assert.deepEqual(await ask(signer), { keys: [other.authority, third.authority], until: at(150) });
  const another = main.prove(place, Kind.MESSAGE, "y");
  await refuses(Reason.BAD_SIGNATURE, () => place.verifyDigest(main.authority, digest, another));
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
    const terms = { until: at(200), anyOrder, window, label: "test", introduce: true, answer };
    const source = await Source.open(place, author, terms);
    await assert.rejects(Source.open(place, author, terms), /used up/);
    const expect = { me: me.authority, invitation, window, keep: 10 };
    await refuses(Reason.OTHER_AUTHOR, () => new Reader(place, { ...expect, author: me.authority }, source.frame));
    const reader = new Reader(place, { ...expect, authorId: place.id(author.authority) }, source.frame);
    same(reader.author, author.authority);
    same(reader.stream, source.stream);
    assert.equal(text(reader.label), "test");
    assert.deepEqual([reader.signers, reader.until, source.until], [[author.authority], at(200), at(200)]);
    const encrypted = seal === AES_256_GCM || seal === Algorithm.CHACHA20_POLY1305;
    assert.deepEqual([reader.encrypted, source.encrypted], [encrypted, encrypted]);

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
      const frame = source.data(`message ${i}`), header = readHeader(frame)!;
      assert.deepEqual([header.length, header.type, header.position], [frame.length, FrameType.MESSAGE, BigInt(i)]);
      same(header.stream, reader.stream.subarray(0, 8));
      if (seal) await refuses(Reason.BAD_TAG, () => reader.take(changed(frame)));
      const e = reader.take(frame);
      assert.equal(e.kind, seal ? EventKind.MESSAGE : EventKind.UNPROVEN);
      assert.equal(e.position, BigInt(i));
      assert.equal(text(e.message), `message ${i}`);
      await refuses(Reason.REPEATED, () => reader.take(frame));
    }
    if (!window) {
      assert.equal(reader.take(source.end()).kind, EventKind.END);
      assert(reader.ended);
      await refuses(Reason.NOT_THIS_KIND, () => source.checkpoint(author));
      return;
    }
    assert(!reader.ended);
    await deliver(!apart);
    assert.equal(reader.ended, !apart);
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
    assert.throws(() => reader.evidence(77n + (1n << 64n), kept), RangeError);
    place.revoke(await revocation(place, author, source.frame));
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

test("a checkpoint of somebody else", async () => {
  const place = newPlace(), author = Key.generate(ML_DSA_65), other = Key.generate(ED25519);
  const source = await Source.open(place, author, { until: at(200) });
  const reader = new Reader(place, { author: author.authority }, source.frame);
  reader.take(source.data("a"));
  await refuses(Reason.BAD_SIGNATURE, () => source.checkpoint(other));
  const content = source.cut();
  await refuses(Reason.BAD_SIGNATURE, () => source.confirm(author.prove(place, Kind.MESSAGE, content)));
  source.putBack();
  for (const f of await source.checkpoint(author)) reader.take(f);
  reader.settle();
  assert.equal(reader.proven, 1n);
});

test("a stream with a grant", async () => {
  const place = newPlace(), main = Key.generate(ML_DSA_65), other = Key.generate(ED25519);
  const signer = new Granted(await grant(place, main, other.authority, at(0), at(150)), other);
  const source = await Source.open(place, signer, { until: at(1000) });
  const reader = new Reader(place, { author: main.authority }, source.frame);
  assert.deepEqual([source.until, reader.until, reader.signers], [at(150), at(150), [other.authority]]);
  reader.take(source.data("a"));
  place.setTime(at(151));
  await refuses(Reason.NOT_NOW, () => reader.take(source.data("b")));
});

test("frames one after another", async () => {
  const place = newPlace(), key = Key.generate(ED25519), source = await Source.open(place, key, { until: at(200) });
  source.data("x");
  const [checkpoint] = await source.checkpoint(key) as [Uint8Array];
  assert.equal(readHeader(checkpoint.subarray(0, 7)), undefined);
  const short = { length: checkpoint.length, type: FrameType.CHECKPOINT, last: false, stream: new Uint8Array(), position: 0n };
  assert.deepEqual(readHeader(checkpoint.subarray(0, 8)), short);
  const more = new Uint8Array([...checkpoint, 1, 2, 3]);
  assert.deepEqual(readHeader(more), { ...short, stream: source.stream.slice(0, 8) });
  await refuses(Reason.MALFORMED, () => readHeader(new Uint8Array(9)));
});

test("an invitation counts for ten minutes", async () => {
  const place = newPlace(), { frame } = await Invitation.open(place, undefined, undefined, []);
  place.setTime(at(700));
  assert.equal(new Answer(place, frame).reader.length, 0);
  place.setTime(at(701));
  await refuses(Reason.NOT_NOW, () => new Answer(place, frame));
  const nobody = await Invitation.open(place, undefined);
  await refuses(Reason.ANONYMOUS, () => new Answer(place, nobody.frame));
  assert.equal(place.time.getTime(), 701_000);
  place.setTime();
  assert(Math.abs(place.time.getTime() - Date.now()) < 2000);
});

test("nothing is lost or kept forever", async () => {
  const place = newPlace(), key = Key.generate(ED25519), before = place.digest(Kind.MESSAGE, "x");
  for (let i = 0; i < 20_000; i++) place.id(key.authority);
  for (let i = 0; i < 200; i++) (await Source.open(place, key, { until: at(200) })).free();
  same(place.digest(Kind.MESSAGE, "x"), before);
});

const { HAPTERON: tool, HAPTEROND: daemon } = process.env;
test("a key in another process", { skip: !(tool && daemon) && "HAPTERON and HAPTEROND do not name the programs" }, async () => {
  const folder = await mkdtemp(join(tmpdir(), "hapteron")), [socket, file, second] = ["socket", "key", "second"].map((n) => join(folder, n));
  after(() => rm(folder, { recursive: true }));
  const make = (path: string) => execFileSync(tool!, ["keygen", "ml-dsa-65", path], { encoding: "utf8" }).trim();
  const authority = make(file!);
  let child: ChildProcess | undefined;
  after(() => child?.kill());
  const start = async (...keys: string[]) => {
    child = spawn(daemon!, ["test", socket!, ...keys], { stdio: "ignore" });
    for (let i = 0; ; i++) {
      try {
        return await Remote.keys(socket!);
      } catch (e) {
        if (i === 100) throw e;
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
    }
  };
  const stop = async () => {
    child!.kill();
    await once(child!, "exit");
    await new Promise((resolve) => setTimeout(resolve, 20));
  };
  await start(`main=${file}`);
  const place = newPlace(), key = await Remote.open(socket!, "main");
  same(key.authority, Buffer.from(authority, "hex"));
  same(Key.read(await readFile(file!)).authority, key.authority);
  await refuses(Reason.MALFORMED, () => Key.read("nothing of this kind"));
  const check = (i: number) =>
    key.prove(place, Kind.MESSAGE, `content ${i}`).then((p) => place.verify(key.authority, Kind.MESSAGE, `content ${i}`, p));
  await Promise.all(Array.from({ length: 500 }, (_, i) => check(i)));
  await refuses(Reason.NOT_ALLOWED, () => key.prove(place, Kind.LIST, "a list of who knows what"));
  await refuses(Reason.OTHER_PLACE, () => key.prove(new Place("elsewhere"), Kind.MESSAGE, "x"));
  const alone = await Remote.open(socket!, "main", { alone: true }), contents = ["a", "b", "c"];
  const proofs = await proveAll(place, key, Kind.MESSAGE, contents), own = await proveAll(place, alone, Kind.MESSAGE, contents);
  contents.forEach((c, i) => [proofs, own].forEach((p) => place.verify(key.authority, Kind.MESSAGE, c, p[i]!)));
  assert.deepEqual(own.map((p) => p.length), [3310, 3310, 3310]); // one byte more than the signature

  await stop();
  await refuses(Reason.GONE, () => check(0));
  await start(`main=${file}`);
  await check(1);
  // another key under the same name, then none, then the old one again
  await stop();
  make(second!);
  await start(`main=${second}`);
  for (let i = 0; i < 2; i++) await refuses(Reason.OTHER_KEY, () => check(2));
  await stop();
  await start(`other=${second}`);
  await refuses(Reason.UNKNOWN_AUTHORITY, () => check(3));
  await stop();
  await start(`main=${file}`);
  await check(4);
  key.close();
  await check(5);
  key.close();
  alone.close();
  await assert.rejects(Remote.open(socket!, "nobody"), /no key/);
});
