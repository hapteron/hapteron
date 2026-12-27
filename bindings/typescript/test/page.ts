// What browser.test.ts runs inside of a page.
import {
  Algorithm, Answer, authorityOf, Group, Invitation, Key, Kind, load, Place, proofOf, Reader, type Signer, Source,
} from "../src/hapteron.ts";

/** A key of the browser. Not even this page can read it. */
async function browserKey(name: string, algorithm: number): Promise<Signer> {
  const keys = (await crypto.subtle.generateKey(name, false, ["sign", "verify"])) as CryptoKeyPair;
  const format = name === "Ed25519" ? "raw" : ("raw-public" as "raw");
  const authority = authorityOf(algorithm, new Uint8Array(await crypto.subtle.exportKey(format, keys.publicKey)));
  return {
    authority,
    prove: async (place, kind, content) =>
      proofOf(new Uint8Array(await crypto.subtle.sign(name, keys.privateKey, place.digest(kind, content)))),
  };
}

async function run(): Promise<string> {
  const begin = performance.now();
  await load();
  const loaded = performance.now() - begin, place = new Place("page"), until = new Date(Date.now() + 60_000);
  const me = Key.generate(Algorithm.ED25519), classical = await browserKey("Ed25519", Algorithm.ED25519);
  let own = "ML-DSA of the library";
  const quantum = await browserKey("ML-DSA-65", Algorithm.ML_DSA_65).then(
    (key) => ((own = "ML-DSA of the browser"), key),
    () => Key.generate(Algorithm.ML_DSA_65),
  );
  const author = new Group(2, [classical, quantum]);

  const invitation = await Invitation.open(place, me, until), answer = new Answer(place, invitation.frame);
  const source = await Source.open(place, author, { until, window: 1000, label: "from a page", answer });
  const reader = new Reader(place, { author: author.authority, me: me.authority, invitation, keep: 3 }, source.frame);
  const start = performance.now();
  for (let i = 0; i < 5000; i++) {
    if (!source.room) (await source.checkpoint(author)).forEach((f) => reader.take(f));
    const e = reader.take(source.data(`message ${i}`));
    if (new TextDecoder().decode(e.message) !== `message ${i}`) throw new Error("another message");
  }
  (await source.checkpoint(author, true)).forEach((f) => reader.take(f));
  reader.settle();
  const each = (performance.now() - start) / 5000;
  if (reader.proven !== 5000n) throw new Error(`only ${reader.proven} proven`);
  const shown = place.checkEvidence(author.authority, "message 4321", reader.evidence(4321n));
  if (shown.position !== 4321n) throw new Error("another position");
  const proof = await author.prove(place, Kind.MESSAGE, "hello");
  place.verify(author.authority, Kind.MESSAGE, "hello", proof);
  const times = `loaded in ${loaded.toFixed(0)} ms, ${(each * 1000).toFixed(1)} µs for each message with its share of the signatures`;
  return `fine: Ed25519 of the browser and ${own}, ${times}`;
}

const report = (text: string) => fetch("/", { method: "POST", body: text });
run().then(report, (e) => report(String(e?.stack ?? e)));
