import Std.Tactic.BVDecide

namespace X64Select

abbrev Word := BitVec 32
abbrev Registers := Nat → Word

-- Decode the register-only x86-64 instructions emitted for the leaf's
-- 32-bit return value. An unmodeled opcode or addressing form fails closed.
def execute (r : Registers) : List Nat → Option Word
  | [] => some (r 0)
  | opcode :: modRM :: tail => do
    if modRM / 64 != 3 then none else
      let reg := (modRM / 8) % 8
      let rm := modRM % 8
      let (dst, value) ← match opcode with
        | 0x33 => some (reg, r reg ^^^ r rm)
        | 0x23 => some (reg, r reg &&& r rm)
        | 0x8b => some (reg, r rm)
        | 0xf7 => if reg = 3 then some (rm, -r rm) else none
        | _ => none
      execute (fun i => if i = dst then value else r i) tail
  | [_] => none

-- V8's x64 Wasm ABI puts the three i32 arguments in eax, edx, ecx.
def entry (yes no condition : Word) (other : Registers) : Registers := fun i =>
  if i = 0 then yes else if i = 2 then no else if i = 1 then condition else other i

end X64Select
