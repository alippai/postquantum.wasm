const PAGE_BYTES = 65_536;
const MAX_HASH_BYTES = 0x1fff_ffff;
const digestFormats = new Map([
  ["SHA2-224", [28, 4]], ["SHA2-256", [32, 1]], ["SHA2-384", [48, 2]],
  ["SHA2-512", [64, 3]], ["SHA2-512/224", [28, 5]], ["SHA2-512/256", [32, 6]],
  ["SHA3-224", [28, 7]], ["SHA3-256", [32, 8]], ["SHA3-384", [48, 9]],
  ["SHA3-512", [64, 10]], ["SHAKE-128", [32, 11]], ["SHAKE-256", [64, 12]],
]);

export function checkBytes(value, name, length) {
  if (!(value instanceof Uint8Array)) throw new TypeError(name + " must be a Uint8Array");
  if (length !== undefined && value.length !== length) {
    throw new RangeError(name + " must be " + length + " bytes");
  }
}

export function checkHashLength(length) {
  if (length > MAX_HASH_BYTES) throw new RangeError("Message exceeds the SHAKE256 ABI length limit");
}

export function signatureFraming(context, hash) {
  checkBytes(context, "Context");
  if (context.length > 255) throw new RangeError("Context must fit in 255 bytes");
  if (hash === undefined) return { context, oid: 0 };
  const format = digestFormats.get(hash);
  if (!format) throw new RangeError("Unknown FIPS prehash function");
  const [digestLength, oid] = format;
  return { context, oid, digestLength };
}

export function randomBytes(length) {
  return globalThis.crypto.getRandomValues(new Uint8Array(length));
}

export function withKeySeeds(n, keyGen) {
  const seeds = randomBytes(3 * n);
  try {
    return keyGen(seeds.subarray(0, n), seeds.subarray(n, 2 * n), seeds.subarray(2 * n));
  } finally {
    seeds.fill(0);
  }
}

export function withArena(wasm, start, sizes, run) {
  let end = start;
  const pointers = sizes.map(size => {
    const aligned = Math.ceil(end / 16) * 16;
    end = aligned + size;
    return aligned;
  });
  const extra = end - wasm.memory.buffer.byteLength;
  if (extra > 0) wasm.memory.grow(Math.ceil(extra / PAGE_BYTES));
  const memory = new Uint8Array(wasm.memory.buffer);
  try {
    return run(memory, ...pointers);
  } finally {
    wasm.signature_wipe_io(start, end - start);
  }
}
