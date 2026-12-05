import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile, readdir } from "node:fs/promises";
import { test } from "node:test";
import { gunzipSync } from "node:zlib";
import { instantiateShake256 } from "../src/shake256.mjs";
import { createSlhDsaShake, slhDsaShakeInternal } from "../src/slh-dsa-shake.mjs";
import { createXmssShake256, xmssShake256Internal } from "../src/xmss-shake256.mjs";

const wasm = await readFile(new URL("../dist/shake256.wasm", import.meta.url));
const shake = await instantiateShake256(wasm);
const xmssFixtures = await instantiateShake256(await readFile(new URL("../dist/shake256-test.wasm", import.meta.url)));
const slhRoot = new URL("./nist/slh-dsa-shake/", import.meta.url);
const xmssRoot = new URL("./xmss/", import.meta.url);
const xmssDirs = (await readdir(xmssRoot)).filter(name => name.includes("-SHAKE256-"));
const fullSlh = process.argv.includes("--full-slh");
const fastSlh = process.argv.includes("--fast-slh");
const bytes = (value = "") => Buffer.from(value, "hex");

async function vectorPair(directory, compressed = false) {
  const ending = compressed ? ".json.gz" : ".json";
  const read = async name => {
    const data = await readFile(new URL(name + ending, directory));
    return JSON.parse(compressed ? gunzipSync(data) : data).testGroups;
  };
  const [prompt, expected] = await Promise.all([read("prompt"), read("expectedResults")]);
  return prompt.map(group => {
    const answers = expected.find(answer => answer.tgId === group.tgId).tests;
    return { group, cases: group.tests.map(input => ({ input, expected: answers.find(x => x.tcId === input.tcId) })) };
  });
}

function slhVectors(mode) {
  return vectorPair(new URL(`SLH-DSA-${mode}-FIPS205/`, slhRoot), true);
}

function match(actual, expected, label) {
  assert.ok(Buffer.from(actual).equals(bytes(expected)), label);
}

function prehash(message, name) {
  const algorithm = name.toLowerCase().replace(/^sha2-/, "sha").replace("/", "-").replace(/^shake-/, "shake");
  const options = name === "SHAKE-128" ? { outputLength: 32 }
    : name === "SHAKE-256" ? { outputLength: 64 } : undefined;
  return createHash(algorithm, options).update(message).digest();
}

test("standalone signature Wasm uses fixed scratch and can wipe staged bytes", async () => {
  const module = await WebAssembly.compile(wasm);
  assert.deepEqual(WebAssembly.Module.imports(module), []);
  assert.ok(WebAssembly.Module.exports(module).every(({ name }) => !name.startsWith("xmss_test_")));
  const raw = new WebAssembly.Instance(module).exports;
  const { cases } = (await slhVectors("keyGen")).find(item => item.group.parameterSet === "SLH-DSA-SHAKE-128f");
  const { input, expected } = cases[0];
  const n = 16;
  const base = raw.signature_io_base.value;
  const key = base + 3 * n;
  const end = key + 4 * n;
  const memory = new Uint8Array(raw.memory.buffer);
  memory.fill(0xa5, 0, 552);
  memory.fill(0xa5, 1024, 8193);
  memory.set(bytes(input.skSeed), base);
  memory.set(bytes(input.skPrf), base + n);
  memory.set(bytes(input.pkSeed), base + 2 * n);
  raw.slh_keygen(1, base, key);
  match(memory.subarray(key, end), expected.sk, "raw Wasm key generation");
  assert.ok(memory.subarray(0, 552).every(value => value === 0));
  assert.ok(memory.subarray(1024, 8192).every(value => value === 0));
  raw.signature_wipe_io(base, end - base);
  assert.ok(memory.subarray(base, end).every(value => value === 0));
  assert.equal(memory[8192], 0xa5);
});

test("SLH-DSA SHAKE ACVP key generation", async t => {
  let count = 0;
  for (const { group, cases } of await slhVectors("keyGen")) {
    const core = slhDsaShakeInternal(shake, group.parameterSet);
    for (const { input, expected } of (fullSlh || (fastSlh && group.parameterSet.endsWith("f")) ? cases : cases.slice(0, 1))) {
      const key = core.keyGen(bytes(input.skSeed), bytes(input.skPrf), bytes(input.pkSeed));
      match(key.secretKey, expected.sk, `${group.parameterSet} keyGen secret ${input.tcId}`);
      match(key.publicKey, expected.pk, `${group.parameterSet} keyGen public ${input.tcId}`);
      count++;
    }
  }
  t.diagnostic(`${count} key pairs checked`);
});

test("SLH-DSA SHAKE ACVP signatures", async t => {
  let count = 0;
  for (const { group, cases } of await slhVectors("sigGen")) {
    const fast = group.parameterSet.endsWith("f");
    const exhaustive = fullSlh || (fastSlh && fast);
    if (!exhaustive && group.parameterSet !== "SLH-DSA-SHAKE-128f" && !(group.preHash === "pure" && group.deterministic)) continue;
    const core = slhDsaShakeInternal(shake, group.parameterSet);
    const api = createSlhDsaShake(shake, group.parameterSet);
    for (const { input, expected } of (exhaustive ? cases : cases.slice(0, 1))) {
      const message = bytes(input.message);
      const secretKey = bytes(input.sk);
      const randomness = input.additionalRandomness === undefined ? undefined : bytes(input.additionalRandomness);
      let signature;
      if (group.signatureInterface === "internal") {
        signature = core.sign(message, secretKey, randomness);
      } else {
        const options = { context: bytes(input.context), deterministic: group.deterministic };
        const mock = randomness && t.mock.method(globalThis.crypto, "getRandomValues", out => {
          assert.equal(out.length, randomness.length);
          out.set(randomness);
          return out;
        });
        try {
          signature = group.preHash === "preHash"
            ? api.signPrehashed(prehash(message, input.hashAlg), input.hashAlg, secretKey, options)
            : api.sign(message, secretKey, options);
        } finally {
          mock?.mock.restore();
        }
      }
      match(signature, expected.signature, `${group.parameterSet} sigGen ${input.tcId}`);
      count++;
    }
  }
  t.diagnostic(`${count} signatures checked`);
});

test("SLH-DSA SHAKE ACVP verification", async t => {
  let count = 0;
  for (const { group, cases } of await slhVectors("sigVer")) {
    const core = slhDsaShakeInternal(shake, group.parameterSet);
    const api = createSlhDsaShake(shake, group.parameterSet);
    for (const { input, expected } of cases) {
      const message = bytes(input.message);
      const signature = bytes(input.signature);
      const publicKey = bytes(input.pk);
      const options = { context: bytes(input.context) };
      let valid;
      if (group.signatureInterface === "internal") valid = core.verify(message, signature, publicKey);
      else if (group.preHash === "preHash") {
        valid = api.verifyPrehashed(prehash(message, input.hashAlg), input.hashAlg, signature, publicKey, options);
      } else valid = api.verify(message, signature, publicKey, options);
      assert.equal(valid, expected.testPassed, `${group.parameterSet} sigVer ${input.tcId}`);
      count++;
    }
  }
  assert.equal(count, 252);
});

test("SLH-DSA public key generation and randomized signing bind the context", () => {
  const api = createSlhDsaShake(shake, "SLH-DSA-SHAKE-128f");
  const { publicKey, secretKey } = api.keyGen();
  const message = Uint8Array.of(0x61, 0x62, 0x63);
  const context = Uint8Array.of(0x01);
  const signature = api.sign(message, secretKey, { context });
  assert.equal(signature.length, api.signatureBytes);
  assert.equal(api.verify(message, signature, publicKey, { context }), true);
  assert.equal(api.verify(message, signature, publicKey), false);
  assert.equal(api.verify(message, signature.subarray(1), publicKey, { context }), false);
});

test("XMSS SHAKE256 key generation for both digest sizes", async () => {
  for (const name of xmssDirs.filter(dir => dir.startsWith("XMSS-keyGen-") && dir.endsWith("-H10"))) {
    const [{ group, cases }] = await vectorPair(new URL(`${name}/`, xmssRoot));
    const { input, expected } = cases[0];
    const core = xmssShake256Internal(xmssFixtures, group.param ?? "XMSS-SHAKE256_10_192");
    const { n } = core;
    const raw = input.seed !== undefined;
    const seed = bytes(input.seed);
    const key = raw ? core.keyGen(seed.subarray(0, n), seed.subarray(n, 2 * n), seed.subarray(2 * n))
      : core.keyGen(bytes(input.S_XMSS), bytes(input.SK_PRF), bytes(input.I));
    const prefix = raw ? 4 : 0;
    match(key.publicKey.subarray(prefix), expected.publicKey, `${name} public key`);
    match(key.initialSecretKey().subarray(prefix), expected.secretKey, `${name} secret key`);
  }
});

test("XMSS SHAKE256 known-answer signatures", async t => {
  let count = 0;
  for (const name of xmssDirs.filter(dir => dir.startsWith("XMSS-sigGen-"))) {
    const [{ group, cases }] = await vectorPair(new URL(`${name}/`, xmssRoot));
    const core = xmssShake256Internal(xmssFixtures, group.param);
    const key = core.keyGen(bytes(group.S_XMSS), bytes(group.SK_PRF), bytes(group.I));
    match(key.publicKey.subarray(4, 4 + core.n), group.PK_root, `${name} root`);
    for (const { input, expected } of cases) {
      const message = bytes(input.message);
      const signature = key.signAt(input.q, message);
      match(Buffer.concat([signature, message]), expected.signature, `${name} ${input.tcId}`);
      assert.equal(core.verify(message, signature, key.publicKey), true);
      count++;
    }
  }
  assert.equal(count, 20);
  t.diagnostic(`${count} signatures checked`);
});

test("XMSS SHAKE256 known-answer verification", async () => {
  let count = 0;
  for (const name of xmssDirs.filter(dir => dir.startsWith("XMSS-sigVer-"))) {
    const [{ group, cases }] = await vectorPair(new URL(`${name}/`, xmssRoot));
    const api = createXmssShake256(shake, group.param);
    const publicKey = bytes(group.publicKey);
    for (const { input, expected } of cases) {
      const message = bytes(input.message);
      const attached = bytes(input.signature);
      const signature = attached.subarray(0, api.signatureBytes);
      const hasMessage = attached.subarray(api.signatureBytes).equals(message);
      const valid = hasMessage && api.verify(message, signature, publicKey);
      assert.equal(valid, expected.testPassed, `${name} ${input.tcId}`);
      count++;
    }
  }
  assert.equal(count, 28);
});

test("XMSS signer advances each leaf index and rejects signing after exhaustion", () => {
  const api = createXmssShake256(shake, "XMSS-SHAKE256_10_192");
  const signer = api.keyGen();
  const publicKey = signer.publicKey;
  signer.publicKey.fill(0);
  assert.deepEqual(signer.publicKey, publicKey);
  assert.equal(signer.remainingSignatures, 1024);
  const first = Uint8Array.of(1);
  const second = Uint8Array.of(2);
  const firstSignature = signer.sign(first);
  const secondSignature = signer.sign(second);
  assert.deepEqual(firstSignature.subarray(0, 4), Uint8Array.of(0, 0, 0, 0));
  assert.deepEqual(secondSignature.subarray(0, 4), Uint8Array.of(0, 0, 0, 1));
  assert.equal(signer.remainingSignatures, 1022);
  assert.equal(api.verify(first, firstSignature, publicKey), true);
  assert.equal(api.verify(second, secondSignature, publicKey), true);
  assert.equal(api.verify(second, firstSignature, publicKey), false);
  firstSignature[0] = 1;
  assert.equal(api.verify(first, firstSignature, publicKey), false);
  let lastSignature;
  while (signer.remainingSignatures > 0) lastSignature = signer.sign(second);
  assert.deepEqual(lastSignature.subarray(0, 4), Uint8Array.of(0, 0, 3, 255));
  assert.equal(api.verify(second, lastSignature, publicKey), true);
  assert.throws(() => signer.sign(second), /exhausted/);
  signer.destroy();
  assert.equal(signer.remainingSignatures, 0);
});

test("raw XMSS burns a leaf on a trap and erases state on destruction or exhaustion", async () => {
  const { instance: { exports: raw } } = await WebAssembly.instantiate(wasm);
  const n = 24;
  const base = raw.signature_io_base.value + (2 * 1024 - 1) * n;
  raw.memory.grow(1);
  const memory = new Uint8Array(raw.memory.buffer);
  memory.fill(0x31, base, base + 3 * n);
  raw.xmss_keygen(3, base, base + 3 * n);
  assert.equal(raw.xmss_remaining(), 1024);
  raw.xmss_destroy();
  assert.equal(raw.xmss_remaining(), 0);
  assert.ok(memory.subarray(8192, 8352).every(value => value === 0));
  assert.equal(raw.xmss_sign(base, 0, base, base), 1);

  raw.xmss_keygen(3, base, base + 3 * n);
  const signature = base + 6 * n;
  const work = signature + 2048;
  assert.throws(() => raw.xmss_sign(base, 1, memory.length - 1, work), WebAssembly.RuntimeError);
  assert.equal(raw.xmss_remaining(), 1023);

  // Fast-forward the test instance to the last leaf. Use the release signer
  // so the test exercises its actual exhaustion and cleanup path.
  new DataView(memory.buffer).setUint32(8192, 1023, true);
  assert.equal(raw.xmss_remaining(), 1);
  assert.equal(raw.xmss_sign(base, 1, signature, work), 0);
  assert.deepEqual(memory.slice(signature, signature + 4), Uint8Array.of(0, 0, 3, 255));
  assert.equal(raw.xmss_remaining(), 0);
  assert.ok(memory.subarray(8192, 8352).every(value => value === 0));
  assert.equal(raw.xmss_sign(base, 1, signature, work), 1);
});
