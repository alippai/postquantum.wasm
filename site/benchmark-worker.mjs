import { createKem } from "../src/kem.mjs";
import { createMlDsa87 } from "../src/ml-dsa-87.mjs";
import { instantiateShake256 } from "../src/shake256.mjs";
import { createSlhDsaShake } from "../src/slh-dsa-shake.mjs";
import { createXmssShake256 } from "../src/xmss-shake256.mjs";

const input = Uint8Array.from({ length: 2 ** 20 }, (_, index) => index & 255);
const message = input.subarray(0, 32);
const alteredMessage = message.slice();
alteredMessage[0] ^= 1;

// OpenSSL reference digests for the 32 B and 1 MiB inputs above, with 64 B of output.
const hashAnswers = {
  "SHA3-512": [
    "cbd3f6eeba676b21e0f2c47522292482fd830f330c1d84a794bb94728b2d93febe4c18eae5a7e017e35fa090de24262e70951ad1d7dfb3a8c96d1134fb1879f2",
    "ae620b7c96e065699b5560b5bf5a872d0f37d69622681d4b997496a743456869cc189f9a55a48f8e8974279ac41aef2ee220bc008e6a8dc043b01f37ee2ab405",
  ],
  "SHAKE256": [
    "69f07c8840ce80024db30939882c3d5bbc9c98b3e31e4513ebd2ca9b4503cdd3c9c90742452c7173d4a75ac49163e14ee0cc24ef7035b272d19a7af1099b333f",
    "108dcdf1649a13b07eb34513ae3fdea3d8cd9d21f7f09b9753a921590925d0f70c657320391d780bd9383b23a7e41b5864836bdff54a749519062e54f63869d2",
  ],
  "SHAKE128 (streaming)": [
    "066a361dc675f856cecdc02b25218a10cec0cecf79859ec0fec3d409e5847a92ba9d4e33d16a3a44cc39b1bdd205b41ba54309172b81078a46b4100571f22208",
    "996d725cee68f50f407f051fb0335dfb83c43b3e8ea56544c6cd2394c767b1b41a99a1503f19accb83da9024b38c864f29f2f5d6bb7dfd6f7080971fe6607764",
  ],
};

function requireCheck(condition, message) {
  if (!condition) throw new Error(message);
}

function timeBatch(run, count) {
  const start = performance.now();
  for (let index = 0; index < count; index++) run();
  return performance.now() - start;
}

function medianLatency(run, maxBatch = 65_536) {
  // Adapt batch size to the device so fast calls can exceed the browser's timer granularity.
  let count = 1;
  while (timeBatch(run, count) < 20 && count < maxBatch) count *= 2;
  const samples = Array.from({ length: 5 }, () => timeBatch(run, count) / count);
  samples.sort((left, right) => left - right);
  return samples[2];
}

function measure(operations) {
  return operations.map(([label, run, maxBatch]) => [label, medianLatency(run, maxBatch)]);
}

function hashBench(name, digest) {
  const cases = [["32 B input", message], ["1 MiB input", input]];
  for (const [index, [label, bytes]] of cases.entries()) {
    const actual = Array.from(digest(bytes), byte => byte.toString(16).padStart(2, "0")).join("");
    requireCheck(actual === hashAnswers[name][index], `${label} digest differs from the reference`);
  }
  return {
    detail: "Both digests match the reference",
    timings: measure(cases.map(([label, bytes]) => [label, () => digest(bytes)])),
  };
}

function checkSignature(api, publicKey, signature) {
  requireCheck(api.verify(message, signature, publicKey), "Valid signature rejected");
  requireCheck(!api.verify(alteredMessage, signature, publicKey), "Altered message accepted");
}

function shake256Bench(hash) {
  const result = hashBench("SHAKE256", bytes => hash.shake256(bytes, 64));
  const stream = hash.createShake256Stream();
  try {
    stream.update(input.subarray(0, 135));
    stream.update(input.subarray(135, 136));
    stream.update(input.subarray(136));
    const reference = hash.shake256(input, 273);
    for (const [start, length] of [[0, 136], [136, 0], [136, 137]]) {
      requireCheck(stream.read(length).every((b, i) => b === reference[start + i]),
        "Split SHAKE256 reads differ from the one-shot output");
    }
  } finally {
    stream.destroy();
  }
  return { ...result, detail: "Reference digests and split streaming output match" };
}

function signatureBench(api) {
  const { publicKey, secretKey } = api.keyGen();
  const sign = () => api.sign(message, secretKey);
  const signature = sign();
  checkSignature(api, publicKey, signature);
  return {
    detail: "Signature verified · changed message rejected",
    timings: measure([
      ["Key generation", api.keyGen],
      ["Sign", sign],
      ["Verify", () => api.verify(message, signature, publicKey)],
    ]),
  };
}

function xmssBench(hash) {
  const api = createXmssShake256(hash, "XMSS-SHAKE256_10_256");
  const key = api.keyGen();
  try {
    const { publicKey, remainingSignatures } = key;
    const sign = () => key.sign(message);
    const signature = sign();
    checkSignature(api, publicKey, signature);
    requireCheck(key.remainingSignatures === remainingSignatures - 1, "Signing state did not advance");
    return {
      detail: "Signature verified · changed message rejected · signing state advanced",
      timings: measure([
        ["Key generation and cleanup", () => api.keyGen().destroy()],
        // Warm-up plus five batches of up to 128 calls stay within the 1,024 leaves.
        ["Sign", sign, 128],
        ["Verify", () => api.verify(message, signature, publicKey)],
      ]),
    };
  } finally {
    key.destroy();
  }
}

function kemBench(api) {
  const { publicKey, secretKey } = api.keyGen();
  const encapsulate = () => api.encapsulate(publicKey);
  const { sharedSecret, ciphertext } = encapsulate();
  const decapsulate = () => api.decapsulate(ciphertext, secretKey);
  const sameSecret = secret => secret.length === api.sharedSecretBytes &&
    secret.length === sharedSecret.length && secret.every((byte, index) => byte === sharedSecret[index]);
  requireCheck(sameSecret(decapsulate()), "Shared secrets differ");
  const altered = ciphertext.slice();
  altered[0] ^= 1;
  requireCheck(!sameSecret(api.decapsulate(altered, secretKey)), "Altered ciphertext recovered the original secret");
  return {
    detail: "Shared secrets match · changed ciphertext yields a different secret",
    timings: measure([
      ["Key generation", api.keyGen],
      ["Encapsulate", encapsulate],
      ["Decapsulate", decapsulate],
    ]),
  };
}

async function runBenchmarks() {
  const response = await fetch(new URL("../dist/shake256.wasm", import.meta.url));
  if (!response.ok) throw new Error(`Could not load WebAssembly (HTTP ${response.status}).`);
  const bytes = await response.arrayBuffer();
  const start = performance.now();
  const hash = await instantiateShake256(bytes);
  postMessage({ type: "setup", bytes: bytes.byteLength, ms: performance.now() - start });

  const benchmarks = [
    ["hash", "SHA3-512", name => hashBench(name, hash.sha3_512)],
    ["hash", "SHAKE256", () => shake256Bench(hash)],
    ["hash", "SHAKE128 (streaming)", name => hashBench(name, bytes => {
      const stream = hash.createShake128Stream();
      try {
        stream.update(bytes);
        return stream.read(64);
      } finally {
        stream.destroy();
      }
    })],
    ["signature", "ML-DSA-87", () => signatureBench(createMlDsa87(hash))],
    ["signature", "SLH-DSA-SHAKE-128f", name => signatureBench(createSlhDsaShake(hash, name))],
    ["signature", "XMSS-SHAKE256_10_256", () => xmssBench(hash)],
    ...["ML-KEM-768", "ML-KEM-1024", "HQC-5", "FrodoKEM-1344-SHAKE", "Classic-McEliece-8192128"]
      .map(name => ["kem", name, () => kemBench(createKem(hash, name))]),
  ];

  for (const [index, [group, name, run]] of benchmarks.entries()) {
    const total = benchmarks.length;
    postMessage({ type: "running", name, index: index + 1, total });
    let result;
    try {
      result = run(name);
    } catch (error) {
      result = { detail: error.message };
    }
    postMessage({ type: "result", group, name, total, ...result });
  }
  postMessage({ type: "done" });
}

runBenchmarks().catch(error => {
  const message = error instanceof WebAssembly.CompileError
    ? `WebAssembly could not compile. This build requires SIMD support. ${error.message}`
    : error.message;
  postMessage({ type: "error", message });
});
