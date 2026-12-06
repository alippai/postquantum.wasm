import assert from "node:assert/strict";

const forbiddenX64 = /^(?:i?div[bwlq]?|fi?div(?:r|p|rp)?|fsqrt|v?(?:divp[sd]|divs[sd]|sqrtp[sd]|sqrts[sd])|v\w*(?:gather|scatter)\w*)$/i;
const earlyExitX64 = /^rep(?:e|ne|z|nz)?\s+(?:cmps|scas)[bwlqd]?\b/i;
const forbiddenArm64 = /^(?:[su]divr?|fdivr?|fsqrt)$/i;

export function checkNativeOpcode(mnemonic, operands, label, arch) {
  const instruction = `${mnemonic} ${operands}`;
  const forbidden = arch === "arm64" ? forbiddenArm64.test(mnemonic)
    : forbiddenX64.test(mnemonic) || earlyExitX64.test(instruction);
  assert.ok(!forbidden, `${label}: ${instruction}`);
}
