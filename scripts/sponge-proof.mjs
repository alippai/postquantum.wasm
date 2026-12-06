import assert from "node:assert/strict";

// Match the complete streaming control flow against the transitions in
// Sponge.lean. Resolve indices from the artifact, including exported entries.
const word = n => ["i32.const", String(n)];
const local = n => ["local.get", String(n)];
const set = (n, value) => ["local.set", String(n), value];
const op = (name, ...args) => ["i32." + name, ...args];
const min = (a, b) => ["select", a, b, op("lt_u", a, b)];
const when = (cond, ...steps) => ["if", cond, ["then", ...steps]];
const loop = (exit, ...steps) => ["block", ["loop", ["br_if", "1", exit], ...steps, ["br", "0"]]];

export function checkStream(fields) {
  const funcs = fields.filter(([tag]) => tag === "func");
  const globals = fields.filter(([tag]) => tag === "global");
  const index = (entries, name) => {
    const i = entries.findIndex(([, id]) => id === "$" + name);
    assert.ok(i >= 0, name);
    return String(i);
  };
  const globalIndex = name => index(globals, name);
  const global = name => ["global.get", globalIndex(name)];
  const assign = (name, value) => ["global.set", globalIndex(name), value];
  const call = (name, ...args) => ["call", index(funcs, name), ...args];
  const check = (name, params, locals, steps) => {
    const id = index(funcs, "stream_" + name);
    assert.ok(fields.some(field => field[0] === "export" && field[1] === '"sponge_' + name + '"'
      && field[2][0] === "func" && field[2][1] === id));
    const body = funcs[Number(id)].slice(3);
    assert.deepEqual(body.slice(0, params + locals).map(([tag, , type]) => [tag, type]),
      [...Array(params).fill(["param", "i32"]), ...Array(locals).fill(["local", "i32"])]);
    assert.deepEqual(body.slice(params + locals), steps, "streaming proof: " + name);
  };
  for (const [name, value] of [["a", 0], ["workspace_bytes", 552]]) {
    assert.deepEqual(globals[globalIndex(name)].slice(2), ["i32", word(value)]);
  }
  const offset = global("stream_offset");
  const rate = global("stream_rate");
  const clearOffset = assign("stream_offset", word(0));
  const bare = call("keccak_p1600_24");
  const [ptr, size, pos, take, i, left, state, r] = Array.from({ length: 8 }, (_, j) => local(j));
  const inc = (n, delta) => set(n, op("add", local(n), delta));
  const consume = [inc(0, take), set(1, op("sub", size, take))];
  const finished = op("eqz", size);
  check("init", 2, 0, [assign("stream_rate", ptr), assign("stream_suffix", size),
    clearOffset, ["memory.fill", global("a"), word(0), global("workspace_bytes")]]);

  function xorSpan(bytes) {
    const type = { 16: "v128", 8: "i64", 1: "i32" }[bytes];
    const align = bytes === 1 ? [] : ["align=1"];
    const load = addr => [type + (bytes === 1 ? ".load8_u" : ".load"), ...align, addr];
    return [set(6, op("add", pos, i)),
      [type + (bytes === 1 ? ".store8" : ".store"), ...align, state,
        [type + ".xor", load(state), load(op("add", ptr, i))]], inc(4, word(bytes))];
  }
  const supported = op("or", op("eq", r, word(72)), op("or", op("eq", r, word(136)), op("eq", r, word(168))));
  check("update", 2, 6, [set(2, offset), set(7, rate), loop(finished,
    when(op("and", op("eqz", pos), op("and", op("ge_u", size, r), supported)),
      set(3, call("keccak_absorb_blocks", ptr, size, r)), ...consume, ["br", "1"]),
    set(5, op("sub", r, pos)), set(3, min(size, left)), set(4, word(0)),
    loop(op("gt_u", op("add", i, word(16)), take), ...xorSpan(16)),
    when(op("ge_u", op("sub", take, i), word(8)), ...xorSpan(8)),
    loop(op("eq", i, take), ...xorSpan(1)), inc(2, take), ...consume,
    when(op("eq", pos, r), bare, set(2, word(0)))), assign("stream_offset", pos)]);
  const xorByte = (addr, x) => ["i32.store8", addr, op("xor", op("load8_u", addr), x)];
  check("finalize", 0, 1, [xorByte(offset, global("stream_suffix")), set(0, op("sub", rate, word(1))),
    xorByte(ptr, word(128)), bare, clearOffset]);
  check("read", 2, 2, [loop(finished, when(op("eq", offset, rate), bare, clearOffset),
    set(2, op("sub", rate, offset)), set(3, min(size, pos)),
    ["memory.copy", ptr, offset, take], assign("stream_offset", op("add", offset, take)), ...consume)]);
}

// In the multi-block implementation specialize only public rate tests.
// Check every resulting load, XOR, store, and pointer increment at rate 136.
export function checkFullBlock(steps) {
  const rate = local(2);
  function specialize(code) {
    return code.flatMap(stmt => {
      if (stmt[0] !== "if") return [stmt];
      const [, condition, yes, no] = stmt;
      const value = Number(condition[2]?.[1]);
      assert.deepEqual(condition, op("eq", rate, word(value)));
      assert.equal(yes[0], "then");
      assert.equal(no[0], "else");
      return specialize((value === 136 ? yes : no).slice(1));
    });
  }
  const expected = [];
  for (let i = 0; i < 136; i += 16) {
    const type = i === 128 ? "i64" : "v128";
    const offset = i === 0 ? [] : ["offset=" + i];
    expected.push([type + ".store", ...offset, word(0), [type + ".xor",
      [type + ".load", ...offset, word(0)], [type + ".load", ...offset, "align=1", local(0)]]]);
  }
  expected.push(set(0, op("add", local(0), rate)), set(21, op("sub", local(21), rate)));
  assert.deepEqual(specialize(steps), expected, "SHAKE256 full-block absorption");
}
