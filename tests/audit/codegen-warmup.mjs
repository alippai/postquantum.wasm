import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { kemInternal } from "../../src/kem.mjs";
import { mlDsa87Internal } from "../../src/ml-dsa-87.mjs";
import { instantiateShake256 } from "../../src/shake256.mjs";

const wasm = await instantiateShake256(await readFile(process.argv[2]));
const kem = kemInternal(wasm, "ML-KEM-1024");
const dsa = mlDsa87Internal(wasm);
const entropy = new Uint8Array(64);
const randomness = entropy.subarray(0, 32);
const message = new Uint8Array(1024);
const kemKey = kem.keyGen(entropy);
const dsaKey = dsa.keyGen(randomness);

for (let i = 0; i < 24; i++) {
  message[0] = i;
  randomness[0] = i;
  const { ciphertext, sharedSecret } = kem.encapsulate(kemKey.publicKey, randomness);
  assert.deepEqual(kem.decapsulate(ciphertext, kemKey.secretKey), sharedSecret);
  const signature = dsa.sign(message, dsaKey.secretKey, randomness);
  assert.ok(dsa.verify(message, signature, dsaKey.publicKey));
}
