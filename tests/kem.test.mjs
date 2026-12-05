import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { gunzipSync } from "node:zlib";
import { createKem, instantiateKem, kemInternal } from "../src/kem.mjs";
import { instantiateShake256 } from "../src/shake256.mjs";

const wasm = await readFile(new URL("../dist/shake256.wasm", import.meta.url));
const shake = await instantiateShake256(wasm);
const acvp = JSON.parse(gunzipSync(await readFile(new URL("./kem/ml-kem-1024.json.gz", import.meta.url))));
const team = JSON.parse(await readFile(new URL("./kem/team-kats.json", import.meta.url), "utf8"));

const bytes = hex => Uint8Array.from(Buffer.from(hex, "hex"));
const hex = input => Buffer.from(input).toString("hex");

function hash(name, parts, outputLength) {
  const digest = createHash(name, outputLength === undefined ? undefined : { outputLength });
  for (const part of parts) digest.update(part);
  return digest.digest();
}

function rejection(algorithm, pk, sk, ct) {
  switch (algorithm) {
    case "ML-KEM-1024":
      return hash("shake256", [sk.subarray(-32), ct], 32);
    case "FrodoKEM-1344-SHAKE":
      return hash("shake256", [ct, sk.subarray(0, 32)], 32);
    case "HQC-5": {
      const h = hash("sha3-256", [pk, Uint8Array.of(1)]);
      const sigma = hash("shake256", [sk, Uint8Array.of(32)], 64).subarray(32);
      return hash("sha3-256", [h, sigma, ct, Uint8Array.of(3)]);
    }
    case "Classic-McEliece-8192128":
      return hash("shake256", [Uint8Array.of(0), sk.subarray(-1024), ct], 32);
  }
  throw new Error("Unknown parameter set");
}

for (const group of acvp) {
  test(`NIST ACVP ML-KEM-1024 ${group.operation} (${group.tests.length} cases)`, () => {
    const core = kemInternal(shake, "ML-KEM-1024");
    for (const vector of group.tests) {
      const label = `tgId ${group.tgId}, tcId ${vector.tcId}`;
      switch (group.operation) {
        case "keyGen": {
          const { publicKey, secretKey } = core.keyGen(bytes(vector.d + vector.z));
          assert.equal(hex(publicKey), vector.ek.toLowerCase(), label);
          assert.equal(hex(secretKey), vector.dk.toLowerCase(), label);
          break;
        }
        case "encapsulation": {
          const { ciphertext, sharedSecret } = core.encapsulate(bytes(vector.ek), bytes(vector.m));
          assert.equal(hex(ciphertext), vector.c.toLowerCase(), label);
          assert.equal(hex(sharedSecret), vector.k.toLowerCase(), label);
          break;
        }
        case "decapsulation":
          assert.equal(hex(core.decapsulate(bytes(vector.c), bytes(vector.dk))), vector.k.toLowerCase(), label);
          break;
        case "encapsulationKeyCheck": {
          const run = () => core.encapsulate(bytes(vector.ek), new Uint8Array(core.encapsulateBytes));
          if (vector.testPassed) assert.doesNotThrow(run, label);
          else assert.throws(run, RangeError, label);
          break;
        }
        case "decapsulationKeyCheck": {
          const run = () => core.decapsulate(new Uint8Array(core.ciphertextBytes), bytes(vector.dk));
          const load = () => core.prepareDecapsulator(bytes(vector.dk));
          if (vector.testPassed) {
            assert.doesNotThrow(run, label);
            load().destroy();
          } else {
            assert.throws(run, RangeError, label);
            assert.throws(load, RangeError, label);
          }
          break;
        }
        default:
          assert.fail("Unexpected ACVP operation " + group.operation);
      }
    }
  });
}

for (const [algorithm, vectors] of Object.entries(team)) {
  test(`Upstream ${algorithm} known answers (${vectors.length} cases)`, () => {
    const core = kemInternal(shake, algorithm);
    for (const vector of vectors) {
      const label = `upstream count ${vector.count}`;
      const { publicKey, secretKey } = core.keyGen(bytes(vector.keyGen));
      assert.equal(hex(hash("sha256", [publicKey])), vector.pkSha256, label);
      assert.equal(hex(hash("sha256", [secretKey])), vector.skSha256, label);
      for (const rejected of vector.retries) {
        assert.equal(core.encapsulate(publicKey, bytes(rejected)), undefined, label);
      }
      const { ciphertext, sharedSecret } = core.encapsulate(publicKey, bytes(vector.encapsulate));
      assert.equal(hex(hash("sha256", [ciphertext])), vector.ctSha256, label);
      assert.equal(hex(sharedSecret), vector.ss, label);
      assert.deepEqual(core.decapsulate(ciphertext, secretKey), sharedSecret, label);

      const corrupt = ciphertext.slice();
      corrupt[0] ^= 128;
      assert.equal(hex(core.decapsulate(corrupt, secretKey)), hex(rejection(algorithm, publicKey, secretKey, corrupt)), label);
    }
  });
}

test("KEM factories expose fixed-size byte arrays and isolate results between calls", async () => {
  const mlKem = await instantiateKem(wasm, "ML-KEM-1024");
  const { publicKey, secretKey } = mlKem.keyGen();
  const { ciphertext, sharedSecret } = mlKem.encapsulate(publicKey);
  assert.equal(publicKey.length, mlKem.publicKeyBytes);
  assert.equal(secretKey.length, mlKem.secretKeyBytes);
  assert.equal(ciphertext.length, mlKem.ciphertextBytes);
  assert.equal(sharedSecret.length, mlKem.sharedSecretBytes);
  assert.deepEqual(mlKem.decapsulate(ciphertext, secretKey), sharedSecret);
  const corrupt = ciphertext.slice();
  corrupt[0] ^= 128;
  assert.equal(hex(mlKem.decapsulate(corrupt, secretKey)),
    hex(rejection("ML-KEM-1024", publicKey, secretKey, corrupt)));
  assert.throws(() => mlKem.encapsulate(publicKey.subarray(1)), RangeError);
  assert.throws(() => mlKem.decapsulate(ciphertext, secretKey.buffer), TypeError);
  assert.throws(() => createKem(shake, "ML-KEM-768"), RangeError);

  const hqc = createKem(shake, "HQC-256");
  const hqcKeys = hqc.keyGen();
  const encapsulated = hqc.encapsulate(hqcKeys.publicKey);
  assert.deepEqual(hqc.decapsulate(encapsulated.ciphertext, hqcKeys.secretKey), encapsulated.sharedSecret);
  const noncanonicalKey = hqcKeys.publicKey.slice();
  noncanonicalKey[7236] |= 128;
  assert.throws(() => hqc.encapsulate(noncanonicalKey), /Invalid KEM public key encoding/);
  const noncanonicalCiphertext = encapsulated.ciphertext.slice();
  noncanonicalCiphertext[7204] |= 128;
  assert.equal(hex(hqc.decapsulate(noncanonicalCiphertext, hqcKeys.secretKey)),
    hex(rejection("HQC-5", hqcKeys.publicKey, hqcKeys.secretKey, noncanonicalCiphertext)));
  assert.deepEqual(mlKem.decapsulate(ciphertext, secretKey), sharedSecret);
});

test("Prepared ML-KEM and HQC decapsulators own their keys and preserve implicit rejection", () => {
  for (const algorithm of ["ML-KEM-1024", "HQC-5"]) {
    const api = createKem(shake, algorithm);
    const { publicKey, secretKey } = api.keyGen();
    const inputKey = secretKey.slice();
    const prepared = api.prepareDecapsulator(inputKey);
    inputKey.fill(0);
    try {
      for (let i = 0; i < 2; i++) {
        const { ciphertext, sharedSecret } = api.encapsulate(publicKey);
        assert.deepEqual(prepared.decapsulate(ciphertext), sharedSecret);
        const corrupt = ciphertext.slice();
        corrupt[0] ^= 128;
        assert.equal(hex(prepared.decapsulate(corrupt)), hex(rejection(algorithm, publicKey, secretKey, corrupt)));
      }
      assert.throws(() => prepared.decapsulate(new Uint8Array(0)), RangeError);
    } finally {
      prepared.destroy();
    }
    prepared.destroy();
    assert.throws(() => prepared.decapsulate(new Uint8Array(api.ciphertextBytes)), /destroyed/);
  }
});

test("raw FrodoKEM wipes paired Keccak scratch on every completed operation", async () => {
  const { instance: { exports: raw } } = await WebAssembly.instantiate(wasm);
  const seed = raw.frodo_io_base.value;
  const pk = seed + 112;
  const sk = pk + 21520;
  const ct = sk + 43088;
  const shared = ct + 21696;
  raw.memory.grow(3);
  const memory = new Uint8Array(raw.memory.buffer);
  const pairedScratch = memory.subarray(7680, 8080);
  const run = operation => {
    pairedScratch.fill(0xa5);
    assert.equal(operation(), 1);
    assert.ok(pairedScratch.every(value => value === 0));
  };
  memory.fill(0x2b, seed, pk);
  run(() => raw.frodo_keygen(seed, pk, sk));
  run(() => raw.frodo_encapsulate(seed, pk, ct, shared));
  const expected = memory.slice(shared, shared + 32);
  assert.ok(expected.some(value => value !== 0));
  memory.fill(0, shared, shared + 32);
  run(() => raw.frodo_decapsulate(ct, sk, shared));
  assert.deepEqual(memory.slice(shared, shared + 32), expected);
});

test("raw HQC clears working memory and preserves its prepared key and outputs", async () => {
  const { instance: { exports: raw } } = await WebAssembly.instantiate(wasm);
  const base = raw.hqc_io_base.value;
  const seed = base;
  const pk = seed + 48;
  const sk = pk + 7237;
  const ct = sk + 32;
  const shared = ct + 14421;
  const prepared = shared + 32;
  raw.memory.grow(3);
  const memory = new Uint8Array(raw.memory.buffer);
  const cleared = () => {
    assert.ok(memory.subarray(0, 552).every(value => value === 0));
    assert.ok(memory.subarray(16384, base).every(value => value === 0));
  };
  memory.fill(0x5a, seed, pk);
  assert.equal(raw.hqc_keygen(seed, pk, sk), 1);
  cleared();
  assert.equal(raw.hqc_prepare_decapsulation(sk, prepared), 1);
  cleared();
  const savedKey = memory.slice(prepared, prepared + raw.hqc_prepared_key_bytes.value);
  assert.equal(raw.hqc_encapsulate(seed, pk, ct, shared), 1);
  cleared();
  const expected = memory.slice(shared, shared + 32);
  assert.equal(raw.hqc_decapsulate_prepared(ct, prepared, shared), 1);
  cleared();
  assert.deepEqual(memory.slice(shared, shared + 32), expected);
  assert.deepEqual(memory.slice(prepared, prepared + savedKey.length), savedKey);
});
