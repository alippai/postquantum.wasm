import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { gunzipSync } from "node:zlib";
import { createMlDsa87, instantiateMlDsa87, mlDsa87Internal } from "../src/ml-dsa-87.mjs";
import { instantiateShake256 } from "../src/shake256.mjs";

const wasm = await readFile(new URL("../dist/shake256.wasm", import.meta.url));
const shake = await instantiateShake256(wasm);
const hex = value => Uint8Array.from(Buffer.from(value, "hex"));

async function fixtures(kind) {
  return JSON.parse(gunzipSync(await readFile(new URL(`./nist/ml-dsa-87/${kind}.json.gz`, import.meta.url))));
}

function vectorInput(group, vector) {
  if (group.externalMu) return [hex(vector.mu), { externalMu: true }];
  const message = hex(vector.message);
  if (group.signatureInterface === "internal") return [message, {}];
  const context = hex(vector.context);
  const hash = vector.hashAlg;
  if (hash === undefined) return [message, { context }];
  const name = hash.toLowerCase().replace(/^sha2-/, "sha").replace(/^shake-/, "shake").replace("/", "-");
  const options = hash.startsWith("SHAKE") ? { outputLength: hash === "SHAKE-128" ? 32 : 64 } : undefined;
  return [new Uint8Array(createHash(name, options).update(message).digest()), { context, hash }];
}

test("FIPS 204 ML-DSA-87 key generation matches all 25 ACVP vectors", async () => {
  const api = mlDsa87Internal(shake);
  for (const { tests } of await fixtures("keyGen")) {
    for (const { tcId, seed, pk, sk } of tests) {
      const { publicKey, secretKey } = api.keyGen(hex(seed));
      assert.deepEqual(publicKey, hex(pk), `public key at tcId ${tcId}`);
      assert.deepEqual(secretKey, hex(sk), `secret key at tcId ${tcId}`);
    }
  }
});

test("FIPS 204 ML-DSA-87 signing matches all 120 ACVP vectors", async () => {
  const api = mlDsa87Internal(shake);
  for (const group of await fixtures("sigGen")) {
    for (const vector of group.tests) {
      const [message, options] = vectorInput(group, vector);
      const signature = api.sign(message, hex(vector.sk), vector.rnd ? hex(vector.rnd) : undefined, options);
      assert.deepEqual(signature, hex(vector.signature), `signature at tcId ${vector.tcId}`);
    }
  }
});

test("FIPS 204 ML-DSA-87 verification matches all 60 ACVP vectors", async () => {
  const api = mlDsa87Internal(shake);
  for (const group of await fixtures("sigVer")) {
    for (const vector of group.tests) {
      const [message, options] = vectorInput(group, vector);
      assert.equal(api.verify(message, hex(vector.signature), hex(vector.pk), options), vector.testPassed,
        `verification at tcId ${vector.tcId}`);
    }
  }
});

test("ML-DSA-87 public API binds contexts and prehash domains with reserved memory", async (t) => {
  const grow = t.mock.method(WebAssembly.Memory.prototype, "grow");
  const api = createMlDsa87(shake, { maxMessageBytes: 65_537 });
  const verifier = await instantiateMlDsa87(wasm);
  const growthAtSetup = grow.mock.callCount();
  const keys = api.keyGen();
  assert.equal(keys.publicKey.length, api.publicKeyBytes);
  assert.equal(keys.secretKey.length, api.secretKeyBytes);

  const context = new Uint8Array(255).fill(0xff);
  const message = new Uint8Array(65_537);
  const options = { deterministic: true, context };
  const signature = api.sign(message, keys.secretKey, options);
  assert.equal(signature.length, api.signatureBytes);
  assert.deepEqual(api.sign(message, keys.secretKey, options), signature);
  assert.equal(api.verify(message, signature, keys.publicKey, { context }), true);
  assert.equal(api.verify(message, signature, keys.publicKey), false);
  assert.equal(api.verify(message, signature.subarray(1), keys.publicKey, { context }), false);
  assert.throws(() => api.sign(new Uint8Array(65_538), keys.secretKey), /maxMessageBytes/);
  assert.throws(() => api.sign(message, keys.secretKey, { context: new Uint8Array(256) }), RangeError);
  assert.equal(grow.mock.callCount(), growthAtSetup);

  const digest = shake.sha3_512(message);
  const prehashed = api.signPrehashed(digest, "SHA3-512", keys.secretKey, { context });
  assert.equal(verifier.verifyPrehashed(digest, "SHA3-512", prehashed, keys.publicKey, { context }), true);
  assert.equal(verifier.verifyPrehashed(digest, "SHA2-512", prehashed, keys.publicKey, { context }), false);
  assert.equal(verifier.verify(digest, prehashed, keys.publicKey, { context }), false);
});

test("ML-DSA consumes exactly one external representative and clears signing scratch", async () => {
  const groups = await fixtures("sigGen");
  const vector = groups.find(group => group.externalMu && group.deterministic).tests[0];
  const message = hex(vector.mu);
  const key = hex(vector.sk);
  const signature = hex(vector.signature);
  const api = mlDsa87Internal(shake);
  for (const options of [{ context: new Uint8Array() }, { hash: "SHA3-512" }]) {
    const external = { ...options, externalMu: true };
    assert.throws(() => api.sign(message, key, undefined, external), RangeError);
    assert.throws(() => api.verify(message, signature, new Uint8Array(2592), external), RangeError);
  }

  const { instance: { exports: raw } } = await WebAssembly.instantiate(wasm);
  raw.memory.grow(2);
  const memory = new Uint8Array(raw.memory.buffer);
  const msg = raw.ml_dsa_io_base.value;
  const sk = msg + 64;
  const sig = sk + key.length;
  memory.set(message, msg);
  memory.set(key, sk);
  assert.equal(raw.ml_dsa_sign(msg, 63, sk, 0, sig, 1), 0);
  assert.equal(raw.ml_dsa_verify(msg, 65, sk, sig, 1), 0);
  assert.equal(raw.ml_dsa_sign(msg, 64, sk, 0, sig, 1), 1);
  assert.deepEqual(memory.slice(sig, sig + signature.length), signature);
  assert.ok(memory.subarray(0, 552).every(value => value === 0));
  assert.ok(memory.subarray(16384, msg).every(value => value === 0));
});
