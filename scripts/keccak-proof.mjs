import assert from "node:assert/strict";
import { checkFullBlock, checkStream } from "./sponge-proof.mjs";

// Lift the straight-line round body after checking the surrounding Wasm
// schedule. Each SIMD instruction in the supported subset acts independently
// on the two 64-bit lanes, so the same lifted expression covers both.
const i32 = value => ["i32.const", String(value)];
const local = index => ["local.get", String(index)];
const roundTableBase = 768;
const laneCount = 25;
const roundCount = 24;

function unsigned(token) {
  assert.match(token, /^(?:0|[1-9]\d*)$/);
  const value = Number(token);
  assert.ok(Number.isSafeInteger(value), "invalid Wasm operand");
  return value;
}

function memoryOperands(operands) {
  const values = [...operands];
  const address = typeof values[0] === "string" && values[0].startsWith("offset=")
    ? unsigned(values.shift().slice(7)) : 0;
  assert.ok(values.every(Array.isArray), "unexpected Wasm memory operand");
  return [address, ...values];
}

function laneIndex(offset, base, width) {
  const lane = (offset - base) / width;
  assert.ok(Number.isInteger(lane) && lane >= 0 && lane < laneCount, `unexpected lane address ${offset}`);
  return lane;
}

function liftRounds(loop, { offsetLocal, roundsPerLoop, width, alternate }) {
  assert.equal(loop[0], "loop");
  const stride = roundsPerLoop * 8;
  assert.deepEqual(loop.slice(-2), [
    ["local.set", String(offsetLocal), ["i32.add", local(offsetLocal), i32(stride)]],
    ["br_if", "0", ["i32.lt_u", local(offsetLocal), i32(roundCount * 8)]],
  ]);
  assert.equal(roundCount % roundsPerLoop, 0);
  const vector = width === 16;
  const store = vector ? "v128.store" : "i64.store";
  const rounds = [];
  let outputs = [];
  const registers = new Map();
  let constantLoads = 0;

  function lift([opcode, ...args]) {
    switch (opcode) {
      case "i64.const": {
        assert.ok(!vector);
        assert.equal(args.length, 1);
        assert.match(args[0], /^-?\d+$/);
        return `(${BigInt.asUintN(64, BigInt(args[0]))} : Lane)`;
      }
      case "local.get":
        assert.equal(args.length, 1);
        assert.ok(registers.has(args[0]), `unknown round local ${args[0]}`);
        return registers.get(args[0]);
      case "i64.load":
      case "v128.load":
      case "v128.load64_splat": {
        const [offset, base, ...rest] = memoryOperands(args);
        assert.equal(rest.length, 0);
        if (offset >= roundTableBase && offset < roundTableBase + roundCount * 8) {
          assert.equal(opcode, vector ? "v128.load64_splat" : "i64.load");
          assert.deepEqual(base, local(offsetLocal));
          assert.equal(offset, roundTableBase + rounds.length * 8);
          constantLoads++;
          return "rc";
        }
        assert.equal(opcode, vector ? "v128.load" : "i64.load");
        assert.deepEqual(base, i32(0));
        return `(s ${laneIndex(offset, rounds.length % 2 ? alternate : 0, width)})`;
      }
      case "i64.rotl": {
        assert.ok(!vector);
        assert.equal(args.length, 2);
        const [tag, immediate, ...rest] = args[1];
        assert.equal(tag, "i64.const");
        assert.equal(rest.length, 0);
        const shift = unsigned(immediate);
        assert.ok(shift < 64, "shift must fit the Wasm lane");
        return `(rot ${lift(args[0])} ${shift})`;
      }
      case "v128.or": {
        // Both i64x2 shifts are lane-local. The checked pair is exactly a
        // 64-bit rotate, including the requirement that both read one value.
        assert.ok(vector);
        assert.equal(args.length, 2);
        const [leftOp, leftValue, leftShift, ...leftRest] = args[0];
        const [rightOp, rightValue, rightShift, ...rightRest] = args[1];
        assert.equal(leftOp, "i64x2.shl");
        assert.equal(rightOp, "i64x2.shr_u");
        assert.equal(leftRest.length + rightRest.length, 0);
        assert.deepEqual(leftValue, rightValue);
        const shift = unsigned(leftShift[1]);
        assert.ok(shift > 0 && shift < 64, "shift must fit the Wasm lane");
        assert.deepEqual(leftShift, i32(shift));
        assert.deepEqual(rightShift, i32(64 - shift));
        return `(rot ${lift(leftValue)} ${shift})`;
      }
      case "i64.xor":
      case "i64.and":
      case "i64.or":
      case "v128.xor":
      case "v128.andnot": {
        assert.equal(opcode.startsWith("v128."), vector);
        assert.equal(args.length, 2);
        const [left, right] = args.map(lift);
        if (opcode.endsWith(".andnot")) return `(${left} &&& ~~~${right})`;
        const symbol = { xor: "^^^", and: "&&&", or: "|||" }[opcode.split(".")[1]];
        return `(${left} ${symbol} ${right})`;
      }
      default:
        assert.fail(`unmodeled Keccak round opcode ${opcode}`);
    }
  }

  for (const [op, ...args] of loop.slice(1, -2)) {
    assert.ok(rounds.length < roundsPerLoop, "excess Keccak round instructions");
    if (op === "local.set") {
      assert.equal(args.length, 2);
      const index = unsigned(args[0]);
      assert.ok(index > offsetLocal && index <= offsetLocal + (vector ? 15 : 17),
        "Keccak round may only write its lane temporaries");
      registers.set(args[0], lift(args[1]));
      continue;
    }
    assert.equal(op, store, "unexpected Keccak round statement");
    const [offset, base, value, ...rest] = memoryOperands(args);
    assert.equal(rest.length, 0);
    assert.deepEqual(base, i32(0));
    assert.equal(laneIndex(offset, rounds.length % 2 ? 0 : alternate, width), outputs.length);
    outputs.push(lift(value));
    if (outputs.length === laneCount) {
      assert.equal(constantLoads, 1, "one iota constant per Keccak round");
      rounds.push(outputs);
      outputs = [];
      registers.clear();
      constantLoads = 0;
    }
  }
  assert.equal(rounds.length, roundsPerLoop);
  for (const round of rounds.slice(1)) assert.deepEqual(round, rounds[0], "different unrolled Keccak round");
  return rounds[0];
}

function liftScalar(functions) {
  const lookup = name => {
    const index = functions.findIndex(field => field[1] === "$" + name);
    assert.ok(index >= 0, `missing ${name}`);
    return { index: String(index), body: functions[index].slice(3) };
  };
  const absorb = lookup("keccak_absorb_blocks");
  const toggle = lookup("keccak_toggle_lanes");
  const bare = lookup("keccak_p1600_24");
  assert.deepEqual(bare.body, [["drop", ["call", absorb.index, i32(0), i32(0), i32(0)]]]);

  // At rate zero the bare entry skips the absorption branch and takes the
  // outer loop once. No other instruction precedes or follows the rounds.
  const [save, guard, enter, block, exit, result, ...tail] = absorb.body.slice(23);
  assert.equal(tail.length, 0);
  assert.deepEqual(save, ["local.set", "21", local(1)]);
  assert.deepEqual(guard, ["if", ["i32.lt_u", local(21), local(2)], ["then", ["return", i32(0)]]]);
  assert.deepEqual(enter, ["call", toggle.index]);
  assert.deepEqual(exit, enter);
  assert.deepEqual(result, ["i32.sub", local(1), local(21)]);
  const [loop, skipAbsorb, initialize, rounds, repeat, ...blockTail] = block;
  assert.equal(loop, "loop");
  assert.equal(blockTail.length, 0);
  assert.equal(skipAbsorb.length, 3);
  assert.equal(skipAbsorb[0], "if");
  assert.deepEqual(skipAbsorb[1], local(2));
  assert.equal(skipAbsorb[2][0], "then");
  checkFullBlock(skipAbsorb[2].slice(1));
  assert.deepEqual(initialize, ["local.set", "3", i32(0)]);
  assert.deepEqual(repeat, ["br_if", "0", ["i32.and", ["i32.ne", local(2), i32(0)],
    ["i32.ge_u", local(21), local(2)]]]);

  const complemented = toggle.body.map(([op, ...args]) => {
    assert.equal(op, "i64.store");
    const [offset, base, value, ...rest] = memoryOperands(args);
    assert.equal(rest.length, 0);
    assert.deepEqual(base, i32(0));
    assert.deepEqual(value, ["i64.xor", ["i64.load", `offset=${offset}`, i32(0)], ["i64.const", "-1"]]);
    return laneIndex(offset, 0, 8);
  });
  assert.equal(new Set(complemented).size, complemented.length);

  return { complemented, scalar: liftRounds(rounds, {
    offsetLocal: 3, roundsPerLoop: 4, width: 8, alternate: 200,
  }) };
}

function liftPair(functions) {
  const body = functions.find(field => field[1] === "$keccak_p1600_24x2")?.slice(3);
  assert.ok(body, "missing paired Keccak permutation");
  const [initialize, rounds, ...rest] = body.slice(16);
  assert.equal(rest.length, 0);
  assert.deepEqual(initialize, ["local.set", "0", i32(0)]);
  return liftRounds(rounds, { offsetLocal: 0, roundsPerLoop: 2, width: 16, alternate: 7680 });
}

function roundConstants(fields) {
  const segments = fields.filter(field => field[0] === "data");
  const bytes = segments.map(([, position, ...strings]) => {
    if (typeof position === "string" && position.startsWith('"')) return [0, Buffer.alloc(0)];
    assert.ok(Array.isArray(position) && position.length === 2 && position[0] === "i32.const",
      "unexpected active data segment");
    const [, start] = position;
    const data = strings.flatMap(string => {
      assert.match(string, /^"(?:\\[\da-f]{2}|[\x20-\x21\x23-\x5b\x5d-\x7e])*"$/i);
      return [...string.slice(1, -1).matchAll(/\\([\da-f]{2})|([^\\])/gi)]
        .map(([, hex, literal]) => hex === undefined ? literal.charCodeAt(0) : Number.parseInt(hex, 16));
    });
    return [unsigned(start), Buffer.from(data)];
  });
  const tables = bytes.filter(([base, data]) => base < roundTableBase + roundCount * 8 &&
    roundTableBase < base + data.length);
  assert.equal(tables.length, 1, "overlapping Keccak constant data");
  const [[base, table]] = tables;
  assert.equal(base, roundTableBase);
  assert.equal(table.length, roundCount * 8);
  return Array.from({ length: roundCount }, (_, i) => table.readBigUInt64LE(i * 8));
}

function leanRound(name, expressions) {
  return `def ${name} (s : State) (rc : Lane) (i : Nat) : Lane :=
  if i < 25 then (#[${expressions.join(",\n     ")}] : Array Lane)[i]! else 0`;
}

export function keccakCertificate(fields) {
  checkStream(fields);
  const functions = fields.filter(field => field[0] === "func");
  const { complemented, scalar } = liftScalar(functions);
  const pair = liftPair(functions);
  const sections = [
    "import Sponge",
    "set_option warningAsError true",
    "set_option maxRecDepth 4096",
    "namespace Keccak",
    `def complemented : List Nat := [${complemented.join(", ")}]`,
    `def constants : List Lane := [${roundConstants(fields).join(", ")}]`,
    "theorem constants_correct : constants = (List.range 24).map roundConstant := by decide",
    leanRound("scalarRound", scalar),
    leanRound("pairLaneRound", pair),
  ];
  for (const [name, equation, defs] of [
    ["scalar", "toggle complemented (scalarRound (toggle complemented s) rc)", "toggle, complemented, scalarRound"],
    ["pair", "pairLaneRound s rc", "pairLaneRound"],
  ]) {
    for (let i = 0; i < laneCount; i++) {
      sections.push(`private theorem ${name}${i} (s : State) (rc : Lane) :
    ${equation} ${i} = round s rc ${i} := by
  simp [${defs}, round, rhoPi, theta, parity, lane, rhoOffsets, rot]
  bv_decide`);
    }
    const indices = Array.from({ length: laneCount }, (_, i) => i);
    sections.push(`theorem ${name}_round_correct (s : State) (rc : Lane) (i : Nat) (hi : i < 25) :
    ${equation} i = round s rc i := by
  have h : ${indices.map(i => `i = ${i}`).join(" ∨ ")} := by omega
  rcases h with ${indices.map(() => "rfl").join(" | ")}
  ${indices.map(i => `· exact ${name}${i} s rc`).join("\n  ")}`);
  }
  sections.push(`
private theorem scalarRound_encoded (s : State) (rc : Lane) :
    scalarRound (toggle complemented s) rc = toggle complemented (round s rc) := by
  have h : toggle complemented (scalarRound (toggle complemented s) rc) = round s rc := by
    funext i
    by_cases hi : i < 25
    · exact scalar_round_correct s rc i hi
    · have clear : i ∉ complemented := by
        simp [complemented]
        omega
      simp [toggle, clear, scalarRound, round, hi]
  rw [← h, toggle_twice]

private theorem scalarRounds_encoded (s : State) (rcs : List Lane) :
    rcs.foldl scalarRound (toggle complemented s) = toggle complemented (rcs.foldl round s) := by
  induction rcs generalizing s with
  | nil => rfl
  | cons rc tail ih => simpa only [List.foldl_cons, scalarRound_encoded] using ih (round s rc)

theorem scalar_permutation_correct (s : State) :
    toggle complemented (constants.foldl scalarRound (toggle complemented s)) =
      ((List.range 24).map roundConstant).foldl round s := by
  rw [scalarRounds_encoded, toggle_twice, constants_correct]

theorem paired_lane_permutation_correct (s : State) :
    constants.foldl pairLaneRound s = ((List.range 24).map roundConstant).foldl round s := by
  have same : pairLaneRound = round := by
    funext s rc i
    by_cases hi : i < 25
    · exact pair_round_correct s rc i hi
    · simp [pairLaneRound, round, hi]
  rw [same, constants_correct]

-- Specialize the streaming refinement to the permutation lifted above.
theorem shake256_full_blocks (s : State) (blocks : List (List Shake256.Byte)) :
    blocks.foldl (fun enc bs => constants.foldl scalarRound (Shake256.mix enc 0 bs)) (toggle complemented s) =
      toggle complemented (blocks.foldl (fun st bs =>
        ((List.range 24).map roundConstant).foldl round (Shake256.mix st 0 bs)) s) := by
  induction blocks generalizing s with
  | nil => rfl
  | cons block tail ih =>
    simp only [List.foldl_cons, Shake256.mix_complemented, scalarRounds_encoded]
    rw [ih, constants_correct]

theorem shake256_streaming (chunks : List (List Shake256.Byte)) (sizes : List Nat) :
    let impl := fun s => toggle complemented (constants.foldl scalarRound (toggle complemented s))
    let fips := fun s => ((List.range 24).map roundConstant).foldl round s
    Shake256.reads impl (Shake256.finalState impl (Shake256.updates impl (fun _ => 0) 0 chunks), 0) sizes =
      Shake256.prefixBytes (Shake256.output fips (Shake256.specAbsorb fips (fun _ => 0) chunks.flatten, 0)) 0 sizes.sum := by
  simp only [scalar_permutation_correct]
  apply Shake256.streaming_correct
`.trim());
  return sections.join("\n\n") + "\n\nend Keccak\n";
}
