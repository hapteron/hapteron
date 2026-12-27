// One side of a stream, for bindings/interop.py. The programs of all languages do the same.
import { createInterface } from "node:readline";
import {
  Algorithm, Answer, EventKind, Invitation, Key, load, Place, Reader, Source,
} from "../src/hapteron.ts";

const COUNT = 100;
const lines = createInterface({ input: process.stdin })[Symbol.asyncIterator]();
const say = (b: Uint8Array) => console.log(Buffer.from(b).toString("hex"));
const hear = async () => Buffer.from(((await lines.next()).value ?? "").trim(), "hex");
const later = (seconds: number) => new Date(Date.now() + 1000 * seconds);

await load();
const place = new Place("peer");
const [action, order, sealText, windowText] = process.argv.slice(2);
const anyOrder = order === "1", seal = Number(sealText), window = Number(windowText);

if (action === "write") {
  const answer = new Answer(place, await hear()), author = Key.generate(Algorithm.ML_DSA_65);
  const source = await Source.open(place, author, { until: later(600), anyOrder, window, label: "peer", answer });
  say(author.authority);
  say(source.frame);
  for (let i = 0; i < COUNT; i++) {
    if (source.room === 0) (await source.checkpoint(author)).forEach(say);
    if (anyOrder && !seal) source.add(`message ${i}`);
    else say(source.data(`message ${i}`));
  }
  if (window) (await source.checkpoint(author, true)).forEach(say);
  else say(source.end());
} else if (action === "read") {
  const me = Key.generate(Algorithm.ED25519);
  const invitation = await Invitation.open(place, me, later(60), seal ? [{ seal, agreement: Algorithm.X_WING }] : []);
  say(invitation.frame);
  const expect = { author: await hear(), me: me.authority, invitation, window, keep: 10 };
  const reader = new Reader(place, expect, await hear());
  let count = 0, kept: Uint8Array | undefined;
  for (let frame = await hear(); frame.length; frame = await hear()) {
    const e = reader.take(frame);
    if (e.kind === EventKind.CHECKPOINT) reader.settle();
    if (!e.message.length) continue;
    if (new TextDecoder().decode(e.message) !== `message ${e.position}`) throw new Error("another message");
    count++;
    if (e.position === 17n && anyOrder) kept = frame;
  }
  console.log(`${count} messages, ${reader.proven} proven, label ${new TextDecoder().decode(reader.label)}`);
  say(window ? reader.evidence(17n, kept) : new Uint8Array());
} else {
  const author = await hear(), evidence = await hear();
  console.log(`position ${place.checkEvidence(author, "message 17", evidence).position}`);
}
process.exit();
