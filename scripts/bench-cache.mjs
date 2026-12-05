import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { cpus } from "node:os";
import { kemInternal } from "../src/kem.mjs";
import { instantiateShake256 } from "../src/shake256.mjs";

const KiB = 1024;
const MiB = 1024 * KiB;
const wasm = await readFile(new URL("../dist/shake256.wasm", import.meta.url));
const result = new Uint8Array(64);
const message = Uint8Array.from({ length: MiB }, (_, index) => index * 37 + (index >> 12));
const median = samples => samples.toSorted((a, b) => a - b)[samples.length >> 1];

function benchmark(operations, iterations) {
  const timings = operations.map(() => []);
  for (const [, operation] of operations) {
    for (let warmup = 0; warmup < 6; warmup++) operation();
  }
  for (let batch = 0; batch < 11; batch++) {
    for (let index = 0; index < operations.length; index++) {
      const slot = (index + batch) % operations.length;
      const [, operation] = operations[slot];
      const start = performance.now();
      for (let repeat = 0; repeat < iterations; repeat++) operation();
      timings[slot].push((performance.now() - start) / iterations);
    }
  }
  for (const [index, [name]] of operations.entries()) {
    console.log(`  ${name.padEnd(12)} ${median(timings[index]).toFixed(3)}`);
  }
}

// This touches an unrelated region to introduce cache pressure. It does not
// flush caches or measure which cache served an individual load.
const pressure = new Uint8Array(64 * MiB);
for (let index = 0; index < pressure.length; index += 64) pressure[index] = index >> 8;
let observed = 0;
function touch(bytes, length) {
  let sum = 0;
  for (let index = 0; index < length; index += 64) sum += bytes[index];
  observed = (observed + sum) | 0;
}

const raw = (await WebAssembly.instantiate(wasm)).instance.exports;
const input = raw.io_base.value;
const output = input + message.length;
raw.memory.grow(Math.ceil((output + result.length - raw.memory.buffer.byteLength) / (64 * KiB)));
const scratch = new Uint8Array(raw.memory.buffer, 0, input);
const staged = new Uint8Array(raw.memory.buffer, input, message.length);
const digest = new Uint8Array(raw.memory.buffer, output, result.length);
staged.set(message);

const modes = [
  ["resident", 0, false],
  ["256 KiB pressure", 256 * KiB, false],
  ["4 MiB pressure", 4 * MiB, false],
  ["64 MiB pressure", pressure.length, false],
  ["64 MiB pressure + preload", pressure.length, true],
];
const samples = 25;
console.log(process.version, cpus()[0].model.trim());
console.log("Median microseconds, JIT warm. Pressure and preload are applied before individual calls.");
for (const size of [32, 16 * KiB, MiB]) {
  const hash = () => raw.shake256(input, 8 * size, output, 8 * result.length);
  hash();
  assert.deepEqual(digest, new Uint8Array(createHash("shake256", { outputLength: result.length })
    .update(message.subarray(0, size)).digest()));
  for (let i = 0; i < 30; i++) hash();
  const measurements = modes.map(([mode]) => ({ mode, hash: [], total: [] }));
  for (let sample = 0; sample < samples; sample++) {
    for (let index = 0; index < modes.length; index++) {
      const mode = (sample + index) % modes.length;
      const [, pressureBytes, preload] = modes[mode];
      hash();
      touch(pressure, pressureBytes);
      const start = performance.now();
      let ready = start;
      if (preload) {
        touch(scratch, scratch.length);
        touch(staged, size);
        ready = performance.now();
      }
      hash();
      const end = performance.now();
      measurements[mode].hash.push(1000 * (end - ready));
      measurements[mode].total.push(1000 * (end - start));
    }
  }
  console.log(`SHAKE256, ${size} bytes`);
  for (const { mode, hash: times, total } of measurements) {
    console.log(`  ${mode.padEnd(26)} ${median(times).toFixed(2)} hash, ${median(total).toFixed(2)} total`);
  }
}

const api = await instantiateShake256(wasm, { maxInputBytes: message.length, maxOutputBytes: result.length });
const expected = api.shake256(message, result.length);
const tiles = [4 * KiB, 16_320, 16 * KiB, 65_416, 64 * KiB, 256 * KiB, MiB];
const hashOnce = () => api.shake256Into(message, result);
const operations = [["one-shot", hashOnce], ...tiles.map(chunkBytes => [`${chunkBytes}`, () => {
  const stream = api.createShake256Stream({ chunkBytes });
  stream.update(message);
  stream.readInto(result);
  stream.destroy();
}])];
for (const [, operation] of operations) {
  operation();
  assert.deepEqual(result, expected);
}
console.log("1 MiB SHAKE256 with JS staging and cleanup, median milliseconds per call");
benchmark(operations, 5);
console.log("Cache-touch checksum:", observed);

// Pass a previously built binary to compare the complete operations.
const reference = process.argv[2];
if (reference) {
  const baseline = await instantiateShake256(await readFile(reference), {
    maxInputBytes: message.length, maxOutputBytes: result.length,
  });
  const variants = [["baseline", baseline], ["current", api]];
  for (const [name, method] of [["SHAKE256", "shake256Into"], ["SHA3-512", "sha3_512Into"]]) {
    baseline[method](message, result);
    const answer = result.slice();
    api[method](message, result);
    assert.deepEqual(result, answer);
    console.log(`${name} 1 MiB, median milliseconds per call`);
    benchmark(variants.map(([label, hash]) => [label, () => hash[method](message, result)]), 8);
  }

  const kems = variants.map(([label, hash]) => [label, kemInternal(hash, "FrodoKEM-1344-SHAKE")]);
  const [baselineKem, currentKem] = kems.map(([, kem]) => kem);
  const seed = Uint8Array.from({ length: baselineKem.keyGenBytes }, (_, index) => index * 37);
  const entropy = Uint8Array.from({ length: baselineKem.encapsulateBytes }, (_, index) => index * 59);
  const keys = baselineKem.keyGen(seed);
  assert.deepEqual(currentKem.keyGen(seed), keys);
  const { ciphertext, sharedSecret } = baselineKem.encapsulate(keys.publicKey, entropy);
  assert.deepEqual(currentKem.encapsulate(keys.publicKey, entropy), { ciphertext, sharedSecret });
  assert.deepEqual(currentKem.decapsulate(ciphertext, keys.secretKey), sharedSecret);
  for (const [name, operation] of [
    ["key generation", kem => kem.keyGen(seed)],
    ["encapsulation", kem => kem.encapsulate(keys.publicKey, entropy)],
    ["decapsulation", kem => kem.decapsulate(ciphertext, keys.secretKey)],
  ]) {
    console.log(`FrodoKEM ${name}, median milliseconds per call`);
    benchmark(kems.map(([label, kem]) => [label, () => operation(kem)]), 7);
  }
}
