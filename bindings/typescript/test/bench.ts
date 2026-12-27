// What things cost: node test/bench.ts
import { Algorithm, Answer, Invitation, Key, Kind, load, Place, Reader, Source } from "../src/hapteron.ts";

const file = process.argv[2];
const begin = performance.now();
await load(file ? await (await import("node:fs/promises")).readFile(file) : undefined);
console.log(`load: ${(performance.now() - begin).toFixed(1)} ms`);

function time(what: string, times: number, run: () => unknown): void {
  let best = Infinity;
  for (let round = 0; round < 7; round++) {
    const start = performance.now();
    for (let i = 0; i < times; i++) run();
    best = Math.min(best, (performance.now() - start) / times);
  }
  console.log(`${what}: ${(best * 1000).toFixed(2)} µs`);
}

const place = new Place("bench"), message = new Uint8Array(100), until = new Date(Date.now() + 3_600_000);
for (const [name, algorithm] of [
  ["ML-DSA-44", Algorithm.ML_DSA_44], ["ML-DSA-65", Algorithm.ML_DSA_65], ["Ed25519", Algorithm.ED25519],
] as const) {
  const key = Key.generate(algorithm), proof = key.prove(place, Kind.MESSAGE, message);
  time(`${name} sign`, 100, () => key.prove(place, Kind.MESSAGE, message));
  time(`${name} verify`, 100, () => place.verify(key.authority, Kind.MESSAGE, message, proof));
}
const author = Key.generate(Algorithm.ML_DSA_65), me = Key.generate(Algorithm.ED25519);
for (const [name, seal] of [
  ["AES-256-GCM", Algorithm.AES_256_GCM], ["ChaCha20-Poly1305", Algorithm.CHACHA20_POLY1305],
  ["HMAC-SHA-256", Algorithm.HMAC_SHA_256],
] as const) {
  const invitation = await Invitation.open(place, me, until, [{ seal, agreement: Algorithm.X_WING }]);
  const source = await Source.open(place, author, { until, window: 0, answer: new Answer(place, invitation.frame) });
  const reader = new Reader(place, { author: author.authority, me: me.authority, invitation }, source.frame);
  time(`${name}: write and read one message of 100 bytes`, 20_000, () => reader.take(source.data(message)));
}
const source = await Source.open(place, author, { until, window: 1_000_000 });
const reader = new Reader(place, { author: author.authority }, source.frame);
time("for everybody: write and read one message of 100 bytes", 20_000, () => reader.take(source.data(message)));
