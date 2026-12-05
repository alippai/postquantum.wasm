import ReleaseArtifact
import Std.Tactic

set_option warningAsError true

namespace ReleaseProofs

open ReleaseArtifact

-- Unsigned i32 extension, i64 multiplication and shift, then i32 wrap.
def mlDivQ (x : Nat) : Nat :=
  ((((x % 2^32) * reciprocal) % 2^64) / 2^(shiftAmount % 64)) % 2^32

theorem mlDivQ_correct (x : Nat) (hx : x < 268435456) :
    mlDivQ x = x / 3329 := by
  have hx32 : x < 4294967296 := by omega
  have hx64 : x * 330282857 < 18446744073709551616 := by omega
  have hdiv : x * 330282857 / 1099511627776 = x / 3329 := by
    have hsplit := Nat.mod_add_div x 3329
    have hrem := Nat.mod_lt x (by decide : 0 < 3329)
    omega
  unfold mlDivQ
  change (((x % 4294967296) * 330282857) % 18446744073709551616
    / 1099511627776) % 4294967296 = x / 3329
  rw [Nat.mod_eq_of_lt hx32, Nat.mod_eq_of_lt hx64, hdiv]
  exact Nat.mod_eq_of_lt (by omega)

-- i32 multiplication and subtraction both wrap at 2^32.
def mlMod (x : Nat) : Nat :=
  ((x % 4294967296 + 4294967296) - ((mlDivQ x * 3329) % 4294967296)) % 4294967296

theorem mlMod_correct (x : Nat) (hx : x < 268435456) :
    mlMod x = x % 3329 := by
  have hsplit := Nat.mod_add_div x 3329
  have hrem := Nat.mod_lt x (by decide : 0 < 3329)
  have hx32 : x < 4294967296 := by omega
  have hmul : x / 3329 * 3329 < 4294967296 := by omega
  unfold mlMod
  rw [mlDivQ_correct x hx, Nat.mod_eq_of_lt hx32, Nat.mod_eq_of_lt hmul]
  omega

def scaledRoot (z : Int) : Int := (z * 32768 + 1664) / 3329

def roundedProduct (a scaled : Int) : Int := (a * scaled + 16384) / 32768

theorem inverse_scale_correct : scaledRoot 3303 = 32512 := by decide

theorem q15_range (a z : Int) (ha : 0 ≤ a ∧ a < 3329) (hz : 0 ≤ z ∧ z < 3329) :
    0 ≤ scaledRoot z ∧ scaledRoot z < 32768 ∧
    0 ≤ roundedProduct a (scaledRoot z) ∧ roundedProduct a (scaledRoot z) < 32768 := by
  have hs : 0 ≤ scaledRoot z ∧ scaledRoot z < 32768 := by unfold scaledRoot; omega
  have hlow := Int.mul_nonneg ha.1 hs.1
  have hhigh : a * scaledRoot z ≤ 3328 * 32767 :=
    Int.mul_le_mul (by omega) (by omega) hs.1 (by decide)
  unfold roundedProduct
  omega

def twiddleResidual (a z : Int) : Int := a * z - 3329 * roundedProduct a (scaledRoot z)

theorem q15_residual_range (a z : Int) (ha : 0 ≤ a ∧ a < 3329) :
    -3329 < twiddleResidual a z ∧ twiddleResidual a z < 3329 := by
  have hb : -1664 ≤ 3329 * scaledRoot z - 32768 * z ∧
      3329 * scaledRoot z - 32768 * z ≤ 1664 := by unfold scaledRoot; omega
  have hlow := Int.mul_le_mul_of_nonneg_left hb.1 ha.1
  have hhigh := Int.mul_le_mul_of_nonneg_left hb.2 ha.1
  have hexpand : a * (3329 * scaledRoot z - 32768 * z) =
      3329 * (a * scaledRoot z) - 32768 * (a * z) := by
    simp only [Int.mul_sub, Int.mul_left_comm a]
  rw [hexpand] at hlow hhigh
  unfold twiddleResidual roundedProduct
  omega

theorem q15_twiddle_correct (a z : Int) (ha : 0 ≤ a ∧ a < 3329) :
    (if twiddleResidual a z < 0 then twiddleResidual a z + 3329 else twiddleResidual a z) =
    (a * z) % 3329 := by
  have bounds := q15_residual_range a z ha
  unfold twiddleResidual at *
  split <;> omega

-- The multiplier is the unsigned word for -58728449. The extracted
-- operations multiply low words modulo R and take the upper 32 bits.
def montLift (t : Nat) : Nat :=
  t + 8380417 * ((t * 4236238847) % 4294967296)

theorem montLift_divisible (t : Nat) : montLift t % 4294967296 = 0 := by
  unfold montLift
  omega

theorem montLift_bounds (t : Nat) (ht : t < 9 * 8380417 * 8380417) :
    montLift t < 18446744073709551616 ∧ montLift t / 4294967296 < 2 * 8380417 := by
  have hm := Nat.mod_lt (t * 4236238847) (by decide : 0 < 4294967296)
  unfold montLift
  omega

theorem montLift_congruent (t : Nat) :
    (montLift t / 4294967296 * 4294967296) % 8380417 = t % 8380417 := by
  rw [Nat.div_mul_cancel (Nat.dvd_of_mod_eq_zero (montLift_divisible t))]
  unfold montLift
  omega

theorem montgomery_one : (4294967296 : Nat) % 8380417 = 4193792 := by decide

theorem forwardButterfly_bound (x t stage : Nat)
    (hx : x < (stage + 1) * 8380417) (ht : t < 8380417) :
    x + t < (stage + 2) * 8380417 ∧ t ≤ x + 8380417 ∧
    x + 8380417 - t < (stage + 2) * 8380417 := by
  omega

theorem forwardFold (x : Nat) (hx : x < 9 * 8380417) :
    x % 8388608 + x / 8388608 * 8191 < 2 * 8380417 ∧
    (x % 8388608 + x / 8388608 * 8191) % 8380417 = x % 8380417 := by
  omega

-- The unsigned SIMD minimum compares against the wrapped subtraction.
theorem dsaReduceOnce (x : Nat) (hx : x < 2 * 8380417) :
    min x ((x + 4294967296 - 8380417) % 4294967296) = x % 8380417 := by
  simp only [Nat.min_def]
  split <;> omega

-- i8x16.splat replicates the low byte of the i32 mask into each lane.
def selectByte (valid fallback : BitVec 8) (ok : BitVec 32) : BitVec 8 :=
  let mask := (0 - ok).truncate 8
  (valid &&& mask) ||| (fallback &&& ~~~mask)

theorem kemSelectByte_correct (valid fallback : BitVec 8) (ok : Bool) :
    selectByte valid fallback (if ok then 1 else 0) = if ok then valid else fallback := by
  cases ok <;> simp [selectByte] <;> bv_decide

abbrev Memory := Nat → UInt8

-- Every validated, in-bounds fill updates only the destination bytes.
def erase : List (Nat × Nat) → Memory → Memory
  | [], mem => mem
  | (start, length) :: rest, mem =>
    erase rest (fun address => if start ≤ address ∧ address < start + length then 0 else mem address)

theorem fills_in_bounds :
    (sponge ++ pairScratch ++ xmss).all (fun (start, length) => start + length ≤ minBytes) = true := by
  decide

theorem sponge_exact (mem : Memory) (address : Nat) :
    erase sponge mem address = if address < 552 then 0 else mem address := by
  simp [erase, sponge]

theorem pair_scratch_exact (mem : Memory) (address : Nat) :
    erase pairScratch mem address =
      if 7680 ≤ address ∧ address < 8080 then 0 else mem address := by
  simp [erase, pairScratch]

theorem xmss_destroy_exact (mem : Memory) (address : Nat) :
    erase xmss mem address =
      if address < 552 ∨ (1024 ≤ address ∧ address < 8352) then 0 else mem address := by
  simp [erase, xmss]
  by_cases spongeRange : address < 552
  · rw [if_pos spongeRange, if_pos (Or.inl spongeRange)]
  by_cases signatureRange : 1024 ≤ address ∧ address < 8192
  · have inside : 1024 ≤ address ∧ address < 8352 := by omega
    rw [if_neg spongeRange, if_pos signatureRange, if_pos (Or.inr inside)]
  by_cases stateRange : 8192 ≤ address ∧ address < 8352
  · have inside : 1024 ≤ address ∧ address < 8352 := by omega
    rw [if_neg spongeRange, if_neg signatureRange, if_pos stateRange, if_pos (Or.inr inside)]
  · have outside : ¬ (1024 ≤ address ∧ address < 8352) := by omega
    rw [if_neg spongeRange, if_neg signatureRange, if_neg stateRange,
      if_neg (fun h => h.elim spongeRange outside)]

end ReleaseProofs
