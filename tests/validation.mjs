const kinds = ["ShortMsg", "LongMsg", "VariableOut", "Monte"];
const labels = ["Short messages", "Long messages", "Variable output", "Monte Carlo"];

const shakeSuites = [
  { mode: "byte", counts: [273, 100, 1246, 100] },
  { mode: "bit", counts: [2177, 100, 995, 100] },
].flatMap(({ mode, counts }) => kinds.map((kind, index) => ({
  mode,
  kind,
  label: `SHAKE256 · ${mode === "byte" ? "Byte" : "Bit"} · ${labels[index]}`,
  path: `tests/nist/${mode}/SHAKE256${kind}.rsp`,
  count: counts[index],
})));
const sha3Suites = [
  ["ShortMsg", "Short messages", 73],
  ["LongMsg", "Long messages", 100],
  ["Monte", "Monte Carlo", 100],
].map(([kind, label, count]) => ({
  algorithm: "SHA3-512",
  mode: "byte",
  kind,
  label: `SHA3-512 · ${label}`,
  count,
  path: `tests/nist/byte/SHA3_512${kind}.rsp`,
}));
export const suites = [...shakeSuites, ...sha3Suites];

const hexByte = Array.from({ length: 256 }, (_, byte) => byte.toString(16).padStart(2, "0"));

function toHex(bytes) {
  return Array.from(bytes, (byte) => hexByte[byte]).join("");
}

function fromHex(hex) {
  return Uint8Array.from({ length: hex.length / 2 }, (_, i) => Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16));
}

function readInt(value, field) {
  const number = Number(value);
  if (!/^\d+$/.test(value) || !Number.isSafeInteger(number)) {
    throw new Error(`Invalid ${field} field`);
  }
  return number;
}

function readHex(value, bits, field) {
  if (value === "00" && bits === 0 && field === "Msg") return "";
  if (typeof value !== "string" || !/^[\da-f]*$/i.test(value) || value.length !== 2 * Math.ceil(bits / 8)) {
    throw new Error(`Invalid ${field} for a ${bits}-bit value`);
  }
  return value.toLowerCase();
}

export function parseResponse(text, suite) {
  const isMonte = suite.kind === "Monte";
  const sha3 = suite.algorithm === "SHA3-512";
  const digestField = sha3 ? "MD" : "Output";
  const headers = new Map();
  const fields = new Map();
  const cases = [];
  let seed;

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;

    const header = /^\[([^=\]]+?)(?:\s*=\s*(\d+))?\]$/.exec(line);
    if (header) {
      if (header[2] !== undefined) headers.set(header[1].trim(), header[2]);
      continue;
    }

    const entry = /^(COUNT|Len|Msg|Outputlen|Output|Seed|MD)\s*=\s*([\da-f]*)$/i.exec(line);
    if (!entry || fields.has(entry[1])) throw new Error(`Invalid response line: ${line.slice(0, 80)}`);
    const [, key, value] = entry;
    if (sha3 && isMonte && key === "Seed") {
      if (seed !== undefined || cases.length) throw new Error("Unexpected Monte Carlo seed");
      seed = fromHex(readHex(value, 512, "Seed"));
      continue;
    }
    fields.set(key, value);
    if (key !== digestField) continue;

    if ((isMonte || suite.kind === "VariableOut") && readInt(fields.get("COUNT"), "COUNT") !== cases.length) {
      throw new Error(`Unexpected COUNT at record ${cases.length}`);
    }
    const outputBits = sha3 ? readInt(headers.get("L"), "L") :
      readInt(fields.get("Outputlen") ?? headers.get("Outputlen"), "Outputlen");
    if (sha3 && outputBits !== 512) throw new Error("Expected a 512-bit SHA3-512 digest");
    const expected = readHex(value, outputBits, digestField);

    if (isMonte) {
      if (!sha3 && cases.length === 0) seed = fromHex(readHex(fields.get("Msg"), 128, "Msg"));
      if (outputBits % 8 !== 0) throw new Error("Monte Carlo output must be byte aligned");
      cases.push({ outputBits, expected });
    } else {
      const inputBits = readInt(fields.get("Len") ?? headers.get("Input Length"), "input length");
      const input = fromHex(readHex(fields.get("Msg"), inputBits, "Msg"));
      if (suite.mode === "byte" && (inputBits % 8 !== 0 || outputBits % 8 !== 0)) {
        throw new Error("Byte-oriented vectors must be byte aligned");
      }
      cases.push({ input, inputBits, outputBits, expected });
    }
    fields.clear();
  }

  if (fields.size || cases.length !== suite.count) {
    throw new Error(`Expected ${suite.count} complete records, found ${cases.length}`);
  }
  if (!isMonte) return { cases };
  if (seed === undefined) throw new Error("Missing Monte Carlo seed");
  if (sha3) return { cases, seed };

  const minBytes = Math.ceil(readInt(headers.get("Minimum Output Length (bits)"), "minimum output length") / 8);
  const maxBytes = Math.floor(readInt(headers.get("Maximum Output Length (bits)"), "maximum output length") / 8);
  if (minBytes < 2 || maxBytes < minBytes) throw new Error("Invalid Monte Carlo output length range");
  return { cases, seed, minBytes, maxBytes };
}

function compare(result, expected, output) {
  if (!(output instanceof Uint8Array)) throw new TypeError("Expected a Uint8Array result");
  const actual = toHex(output);
  if (actual === expected) {
    result.passed++;
    return;
  }
  throw new Error(`Expected ${expected}, got ${actual || "(empty)"}`);
}

function fail(result, label, error) {
  result.failed++;
  if (result.failed === 1) result.firstFailure = `${label}. ${error.message}`;
}

function runMonte(api, { cases, seed, minBytes, maxBytes }, result) {
  const input = new Uint8Array(16);
  let previous = seed;
  let outputBytes = maxBytes;

  // SHA3VS §6.3.3 carries the computed output and next length across checkpoints.
  for (const [count, { expected }] of cases.entries()) {
    for (let round = 0; round < 1_000; round++) {
      input.fill(0);
      input.set(previous.subarray(0, 16));
      try {
        previous = api.shake256(input, outputBytes);
        if (!(previous instanceof Uint8Array) || previous.length !== outputBytes) {
          throw new Error(`Expected a ${outputBytes}-byte Uint8Array`);
        }
      } catch (error) {
        fail(result, `COUNT ${count}, iteration ${round + 1}`, error);
        result.blocked = cases.length - count - 1;
        return;
      }
      const last = previous.length - 1;
      const rightmost = previous[last - 1] * 256 + previous[last];
      outputBytes = minBytes + rightmost % (maxBytes - minBytes + 1);
    }
    try {
      compare(result, expected, previous);
    } catch (error) {
      fail(result, `COUNT ${count}`, error);
    }
  }
}

function runSha3Monte(api, { cases, seed }, result) {
  let previous = seed;
  for (const [count, { expected }] of cases.entries()) {
    try {
      for (let round = 0; round < 1_000; round++) previous = api.sha3_512(previous);
      compare(result, expected, previous);
    } catch (error) {
      fail(result, `COUNT ${count}`, error);
    }
  }
}

export function validateSuite(api, suite, text) {
  const parsed = parseResponse(text, suite);
  const result = { label: suite.label, passed: 0, failed: 0, blocked: 0, firstFailure: "" };
  if (suite.kind === "Monte") {
    if (suite.algorithm === "SHA3-512") runSha3Monte(api, parsed, result);
    else runMonte(api, parsed, result);
    return result;
  }

  for (const [index, { input, inputBits, outputBits, expected }] of parsed.cases.entries()) {
    try {
      let output;
      if (suite.algorithm === "SHA3-512") output = api.sha3_512(input);
      else if (suite.mode === "byte") output = api.shake256(input, outputBits / 8);
      else output = api.shake256Bits(input, inputBits, outputBits);
      compare(result, expected, output);
    } catch (error) {
      fail(result, `Case ${index + 1} (${inputBits} input bits, ${outputBits} output bits)`, error);
    }
  }
  return result;
}

export function summarize(results) {
  return results.reduce((total, result) => ({
    passed: total.passed + result.passed,
    failed: total.failed + result.failed,
    blocked: total.blocked + result.blocked,
  }), { passed: 0, failed: 0, blocked: 0 });
}
