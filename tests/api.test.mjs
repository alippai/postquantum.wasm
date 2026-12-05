import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { instantiateShake256 } from "../src/shake256.mjs";

const wasm = await readFile(new URL("../dist/shake256.wasm", import.meta.url));

function digest(input, outputLength) {
  return Uint8Array.from(createHash("shake256", { outputLength }).update(input).digest());
}

test("writes byte output into the supplied view and stages overlapping input", async () => {
  const api = await instantiateShake256(wasm);
  const buffer = new Uint8Array(34).fill(0xa5);
  const input = buffer.subarray(1, 4);
  const output = buffer.subarray(1, 33);
  const expected = digest(input, output.length);
  const saved = api.shake256(input, output.length);

  assert.equal(api.shake256Into(input, output), output);
  assert.deepEqual(output, expected);
  assert.equal(buffer[0], 0xa5);
  assert.equal(buffer[33], 0xa5);

  const nextInput = Uint8Array.of(1, 2, 3).buffer;
  assert.equal(api.shake256Into(nextInput, output), output);
  assert.deepEqual(output, digest(new Uint8Array(nextInput), output.length));
  assert.deepEqual(saved, expected);
});

test("writes only the requested bit output into the destination", async () => {
  const api = await instantiateShake256(wasm);
  const output = new Uint8Array(3).fill(0xa5);
  // First 13 bits of the NIST short-message vector for 5-bit input 0x0f.
  assert.equal(api.shake256BitsInto(Uint8Array.of(0xef, 0xff), 5, output, 13), output);
  assert.deepEqual(output, Uint8Array.of(0xae, 0x1b, 0xa5));

  assert.throws(() => api.shake256BitsInto(new Uint8Array(), 0, output, 25), RangeError);
  assert.deepEqual(output, Uint8Array.of(0xae, 0x1b, 0xa5));
  assert.throws(() => api.shake256Into(new Uint8Array(), new ArrayBuffer(32)), TypeError);
});

test("reserves fixed input and output capacity at initialization", async (t) => {
  const grow = t.mock.method(WebAssembly.Memory.prototype, "grow");
  const maxInputBytes = 65_537;
  const maxOutputBytes = 66_001;
  const api = await instantiateShake256(wasm, { maxInputBytes, maxOutputBytes });
  assert.equal(grow.mock.callCount(), 1);

  const input = new Uint8Array(maxInputBytes).fill(0x3a);
  const output = new Uint8Array(maxOutputBytes);
  assert.equal(api.shake256Into(input, output), output);
  assert.deepEqual(output, digest(input, maxOutputBytes));
  assert.deepEqual(api.shake256(input.subarray(0, 2), 16), digest(input.subarray(0, 2), 16));
  assert.throws(() => api.shake256(new Uint8Array(maxInputBytes + 1), 16), RangeError);
  assert.throws(() => api.shake256(input, maxOutputBytes + 1), RangeError);
  assert.equal(grow.mock.callCount(), 1);
});

test("grows on demand and keeps earlier results readable", async (t) => {
  const grow = t.mock.method(WebAssembly.Memory.prototype, "grow");
  const api = await instantiateShake256(wasm);
  const input = Uint8Array.of(1, 2, 3);
  const saved = api.shake256(input, 32);
  assert.equal(grow.mock.callCount(), 0);

  const output = new Uint8Array(70_000);
  api.shake256Into(input, output);
  assert.equal(grow.mock.callCount(), 1);
  assert.deepEqual(output, digest(input, output.byteLength));
  assert.deepEqual(saved, output.subarray(0, saved.byteLength));
});

test("requires both capacity limits and counts only the bytes consumed or written", async () => {
  await assert.rejects(instantiateShake256(wasm, { maxInputBytes: 1 }), /maxOutputBytes/);
  await assert.rejects(instantiateShake256(wasm, { maxInputBytes: 1, maxOutputBytes: -1 }), RangeError);
  const api = await instantiateShake256(wasm, { maxInputBytes: 1, maxOutputBytes: 2 });
  const input = Uint8Array.of(0x0f, 0xff);
  const output = Uint8Array.of(0, 0, 0xa5);
  api.shake256BitsInto(input, 5, output, 13);
  assert.deepEqual(output, Uint8Array.of(0xae, 0x1b, 0xa5));
  assert.throws(() => api.shake256BitsInto(input, 9, output, 13), RangeError);
  assert.throws(() => api.shake256BitsInto(input, 5, output, 17), RangeError);
  assert.deepEqual(output, Uint8Array.of(0xae, 0x1b, 0xa5));
});

test("zero output avoids memory growth and preserves the destination", async (t) => {
  const grow = t.mock.method(WebAssembly.Memory.prototype, "grow");
  const api = await instantiateShake256(wasm);
  const input = new Uint8Array(70_000);
  const empty = new Uint8Array(0);
  const output = Uint8Array.of(0xa5);
  assert.deepEqual(api.shake256(input, 0), empty);
  assert.equal(api.shake256Into(input, empty), empty);
  assert.equal(api.shake256BitsInto(input, input.byteLength * 8, output, 0), output);
  assert.deepEqual(output, Uint8Array.of(0xa5));
  assert.throws(() => api.shake256Bits(input, input.byteLength * 8 + 1, 0), RangeError);
  assert.equal(grow.mock.callCount(), 0);
});

test("SHA3-512 returns exactly 64 bytes and supports overlapping views", async () => {
  const api = await instantiateShake256(wasm, { maxInputBytes: 512, maxOutputBytes: 64 });
  const source = Uint8Array.from({ length: 512 }, (_, index) => index);
  for (const size of [0, 1, 71, 72, 73, 143, 144, 145, 512]) {
    const input = source.slice(0, size);
    const expected = new Uint8Array(createHash("sha3-512").update(input).digest());
    assert.deepEqual(api.sha3_512(input.buffer), expected);
    const buffer = new Uint8Array(Math.max(66, size + 1)).fill(0xa5);
    buffer.set(input, 1);
    const output = buffer.subarray(1, 65);
    assert.equal(api.sha3_512Into(buffer.subarray(1, size + 1), output), output);
    assert.deepEqual(output, expected);
    assert.equal(buffer[0], 0xa5);
  }
  for (const size of [0, 63, 65]) {
    assert.throws(() => api.sha3_512Into(source, new Uint8Array(size)), RangeError);
  }
});

test("streaming SHAKE supports independent sessions and splits across rate boundaries", async (t) => {
  const api = await instantiateShake256(wasm);
  const grow = t.mock.method(WebAssembly.Memory.prototype, "grow");
  const shake128 = api.createShake128Stream({ chunkBytes: 70_000 });
  const shake256 = api.createShake256Stream({ chunkBytes: 17 });
  const source = Uint8Array.from({ length: 70_001 }, (_, index) => index * 37);
  assert.equal(grow.mock.callCount(), 1);
  for (const chunk of [source.subarray(0, 135), source.subarray(135, 136),
    source.subarray(136, 168), source.subarray(168), new Uint8Array()]) {
    shake128.update(chunk);
    shake256.update(chunk);
  }
  for (const [stream, hash, rate] of [[shake128, "shake128", 168], [shake256, "shake256", 136]]) {
    const expected = new Uint8Array(createHash(hash, { outputLength: 401 }).update(source).digest());
    assert.throws(() => stream.readInto(new ArrayBuffer(1)), TypeError);
    stream.update(new Uint8Array());
    assert.deepEqual(stream.read(0), new Uint8Array());
    const output = new Uint8Array(401);
    const first = output.subarray(0, rate);
    assert.equal(stream.readInto(first), first);
    output.set(stream.read(1), rate);
    stream.readInto(output.subarray(rate + 1));
    assert.deepEqual(output, expected);
    assert.throws(() => stream.update(source), /squeeze/);
    assert.throws(() => stream.finalize(), /squeeze/);
    stream.destroy();
    assert.throws(() => stream.read(1), /destroyed/);
  }
  assert.equal(grow.mock.callCount(), 1);
});

test("streams absorb consecutive full blocks after completing a partial block", async () => {
  const api = await instantiateShake256(wasm);
  const cases = [
    ["sha3-512", 72, options => api.createSha3_512Stream(options)],
    ["shake256", 136, options => api.createShake256Stream(options)],
    ["shake128", 168, options => api.createShake128Stream(options)],
  ];
  for (const [algorithm, rate, createStream] of cases) {
    const isXof = algorithm !== "sha3-512";
    const outputLength = isXof ? 2 * rate + 9 : 64;
    for (const length of [3 * rate - 1, 3 * rate, 3 * rate + 1]) {
      const message = Uint8Array.from({ length }, (_, index) => index * 37 + (index >> 8));
      const stream = createStream({ chunkBytes: 4 * rate });
      stream.update(message.subarray(0, rate - 3));
      stream.update(message.subarray(rate - 3));
      const options = isXof ? { outputLength } : undefined;
      const expected = new Uint8Array(createHash(algorithm, options).update(message).digest());
      if (isXof) {
        try {
          assert.deepEqual(stream.read(outputLength), expected);
        } finally {
          stream.destroy();
        }
      } else {
        assert.deepEqual(stream.digest(), expected);
      }
    }
  }
});

test("streaming SHA3-512 digests once even with a one-byte staging buffer", async () => {
  const api = await instantiateShake256(wasm);
  for (const length of [0, 71, 72, 73, 144, 150]) {
    const stream = api.createSha3_512Stream({ chunkBytes: 1 });
    const message = new Uint8Array(length).fill(0xff);
    stream.update(message.subarray(0, 73));
    stream.update(message.slice(73).buffer);
    assert.throws(() => stream.digestInto(new Uint8Array(63)), RangeError);
    const expected = new Uint8Array(createHash("sha3-512").update(message).digest());
    const output = new Uint8Array(64);
    assert.equal(stream.digestInto(output), output);
    assert.deepEqual(output, expected);
    assert.throws(() => stream.digest(), /destroyed/);
  }
  assert.deepEqual(api.createSha3_512Stream().digest(), api.sha3_512(new Uint8Array()));
});

test("hash copies use typed-array intrinsics and clear one-shot staging", async (t) => {
  let memory;
  const instantiate = WebAssembly.instantiate;
  t.mock.method(WebAssembly, "instantiate", async bytes => {
    const result = await instantiate(bytes);
    memory = new Uint8Array(result.instance.exports.memory.buffer);
    return result;
  });
  const api = await instantiateShake256(wasm);
  const secret = Uint8Array.of(0x19, 0x32, 0x64);
  class Destination extends Uint8Array {
    set() { assert.fail("A caller method received the staged output"); }
    get byteLength() { assert.fail("A caller getter was invoked"); }
  }
  const output = new Destination(64);
  assert.equal(api.shake256Into(secret, output), output);
  assert.deepEqual(new Uint8Array(output), digest(secret, 64));
  assert.equal(api.sha3_512Into(secret, output), output);
  assert.deepEqual(new Uint8Array(output), new Uint8Array(createHash("sha3-512").update(secret).digest()));
  assert.ok(memory.subarray(0, 552).every(value => value === 0));
  assert.ok(memory.subarray(1024, 1104).every(value => value === 0));

  const stream = api.createShake256Stream({ chunkBytes: 17 });
  try {
    stream.update(secret);
    assert.equal(stream.readInto(output), output);
    assert.deepEqual(new Uint8Array(output), digest(secret, 64));
  } finally {
    stream.destroy();
  }
});
