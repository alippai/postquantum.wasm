import assert from "node:assert/strict";
import { createPublicKey, decapsulate, encapsulate, generateKeyPairSync, sign, verify } from "node:crypto";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { createKem } from "../../src/kem.mjs";
import { createMlDsa87 } from "../../src/ml-dsa-87.mjs";
import { instantiateShake256 } from "../../src/shake256.mjs";

const wasm = await instantiateShake256(await readFile(new URL("../../dist/shake256.wasm", import.meta.url)));

function nativePublicKey(alg, bytes) {
  return createPublicKey({ format: "jwk", key: { kty: "AKP", alg, pub: Buffer.from(bytes).toString("base64url") } });
}

function rawPublicKey(key) {
  return Buffer.from(key.export({ format: "jwk" }).pub, "base64url");
}

test("ML-DSA-87 verifies fresh signatures from either implementation", () => {
  const dsa = createMlDsa87(wasm);
  const native = generateKeyPairSync("ml-dsa-87");
  const local = dsa.keyGen();
  const message = Uint8Array.of(1, 2, 3);
  const signature = sign(null, message, native.privateKey);
  assert.ok(dsa.verify(message, signature, rawPublicKey(native.publicKey)));
  assert.ok(verify(null, message, nativePublicKey("ML-DSA-87", local.publicKey), dsa.sign(message, local.secretKey)));
});

for (const algorithm of ["ML-KEM-768", "ML-KEM-1024"]) {
  test(`${algorithm} shares the same secret with OpenSSL in either direction`, () => {
    const kem = createKem(wasm, algorithm);
    const native = generateKeyPairSync(algorithm.toLowerCase());
    const local = kem.keyGen();
    const toNative = kem.encapsulate(rawPublicKey(native.publicKey));
    assert.deepEqual(decapsulate(native.privateKey, toNative.ciphertext), Buffer.from(toNative.sharedSecret));
    const toLocal = encapsulate(nativePublicKey(algorithm, local.publicKey));
    assert.deepEqual(Buffer.from(kem.decapsulate(toLocal.ciphertext, local.secretKey)), toLocal.sharedKey);
  });
}
