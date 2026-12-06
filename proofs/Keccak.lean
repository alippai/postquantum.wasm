import Std.Tactic

set_option warningAsError true
set_option maxRecDepth 4096

namespace Keccak

abbrev Lane := BitVec 64
abbrev State := Nat → Lane

-- FIPS 202 round in little-endian 64-bit lanes, in x + 5*y order.
-- SymCrypt's Spec/SHA3/Spec.lean uses the same mapping over Boolean vectors.
def lane (s : State) (x y : Nat) : Lane := s (x + 5 * y)

def rot (v : Lane) (n : Nat) : Lane := v.rotateLeft n

def parity (s : State) (x : Nat) : Lane :=
  lane s x 0 ^^^ (lane s x 1 ^^^ (lane s x 2 ^^^ (lane s x 3 ^^^ lane s x 4)))

def theta (s : State) (x y : Nat) : Lane :=
  lane s x y ^^^ (parity s ((x + 4) % 5) ^^^ rot (parity s ((x + 1) % 5)) 1)

def rhoOffsets : Array Nat :=
  #[0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14]

-- FIPS 202 Algorithm 2 generates the rho table by walking the nonorigin coordinates.
theorem rhoOffsets_correct :
    ((List.range 24).foldl (fun ((x, y), offsets) t =>
      ((y, (2 * x + 3 * y) % 5), offsets.set! (x + 5 * y) (((t + 1) * (t + 2) / 2) % 64)))
      ((1, 0), Array.replicate 25 0)).2 = rhoOffsets := by decide

def rhoPi (s : State) (x y : Nat) : Lane :=
  -- Pi sends (a,b) to (b,2a+3b). This is the inverse coordinate map.
  let sourceX := (x + 3 * y) % 5
  rot (theta s sourceX x) rhoOffsets[sourceX + 5 * x]!

def round (s : State) (rc : Lane) (i : Nat) : Lane :=
  if i < 25 then
    let x := i % 5
    let y := i / 5
    rhoPi s x y ^^^ ((~~~rhoPi s ((x + 1) % 5) y) &&& rhoPi s ((x + 2) % 5) y) ^^^
      (if i == 0 then rc else 0)
  else 0

def toggle (lanes : List Nat) (s : State) (i : Nat) : Lane :=
  if lanes.contains i then ~~~(s i) else s i

theorem toggle_twice (lanes : List Nat) (s : State) : toggle lanes (toggle lanes s) = s := by
  funext i
  simp [toggle]
  split <;> rename_i h <;> simp [h]

-- FIPS 202 Algorithms 5 and 6. The low bit of the eight-bit LFSR is rc(t).
def rcBit (t : Nat) : Bool :=
  let register := (List.range (t % 255)).foldl (fun (r : BitVec 8) _ =>
    (r <<< 1) ^^^ (if r.getLsbD 7 then 0x71 else 0)) 1
  register.getLsbD 0

def roundConstant (r : Nat) : Lane :=
  (List.range 7).foldl (fun word j =>
    if rcBit (7 * r + j) then word ||| ((1 : Lane) <<< (2^j - 1)) else word) 0

end Keccak
