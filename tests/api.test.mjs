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
