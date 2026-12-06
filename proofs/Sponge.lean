import Keccak

namespace Shake256
open Keccak

abbrev Byte := BitVec 8
abbrev Perm := State → State
abbrev Cursor := State × Nat

-- FIPS 202 numbers bytes and bits little-endian within each lane.
def xorByte (s : State) (i : Nat) (b : Byte) : State := fun lane =>
  if lane = i / 8 then s lane ^^^ ((b.zeroExtend 64) <<< (8 * (i % 8))) else s lane

def peek (s : State) (i : Nat) : Byte :=
  ((s (i / 8)) >>> (8 * (i % 8))).truncate 8

def mix (s : State) (i : Nat) : List Byte → State
  | [] => s
  | b :: bs => mix (xorByte s i b) (i+1) bs

theorem mix_append (s : State) (i : Nat) (a b : List Byte) :
    mix s i (a ++ b) = mix (mix s i a) (i+a.length) b := by
  induction a generalizing s i with
  | nil => simp [mix]
  | cons x xs ih => simp [mix, ih, Nat.add_assoc, Nat.add_comm, Nat.add_left_comm]

theorem mix_zeros (s : State) (i n : Nat) : mix s i (List.replicate n 0) = s := by
  induction n generalizing i with
  | zero => rfl
  | succ n ih =>
    have z : xorByte s i 0 = s := by funext j; simp [xorByte]
    rw [List.replicate_succ, mix, z, ih]

-- Unaligned word/SIMD XOR acts bytewise. Grouping those bytes into the
-- vector prefix, optional 64-bit word, and scalar tail preserves absorption.
theorem mix_split (s : State) (i n : Nat) (bs : List Byte) :
    mix (mix s i (bs.take n)) (i + (bs.take n).length) (bs.drop n) = mix s i bs := by
  rw [← mix_append, List.take_append_drop]

theorem partial_widths (n : Nat) :
    16 * (n / 16) + 8 * ((n % 16) / 8) + n % 8 = n := by omega

theorem mix_complemented (mask : List Nat) (s : State) (i : Nat) (bs : List Byte) :
    mix (toggle mask s) i bs = toggle mask (mix s i bs) := by
  induction bs generalizing s i with
  | nil => rfl
  | cons b rest ih =>
    simp only [mix]
    have commutes : xorByte (toggle mask s) i b = toggle mask (xorByte s i b) := by
      funext j
      by_cases hj : j = i / 8
      · subst j
        by_cases hm : i / 8 ∈ mask <;> simp [toggle, xorByte, hm] <;> bv_decide
      · simp [toggle, xorByte, hj]
    rw [commutes, ih]

-- The independent block specification appends SHAKE's 1111 suffix and pad10*1.
-- 0x9f is the single-byte suffix/padding when exactly one rate byte remains.
def padding (used : Nat) : List Byte :=
  if used = 135 then [0x9f] else [0x1f] ++ List.replicate (134-used) 0 ++ [0x80]

def finalState (p : Perm) (c : Cursor) : State :=
  p (xorByte (xorByte c.1 c.2 0x1f) 135 0x80)

theorem padding_correct (s : State) (used : Nat) (h : used < 136) :
    mix s used (padding used) = xorByte (xorByte s used 0x1f) 135 0x80 := by
  by_cases last : used = 135
  · subst used
    funext j
    simp [padding, mix, xorByte]
    split <;> bv_decide
  · have stop : used + 1 + (134-used) = 135 := by omega
    simp only [padding, last, if_false, mix_append, mix, List.length_append,
      List.length_cons, List.length_nil, List.length_replicate, mix_zeros, Nat.zero_add]
    rw [← Nat.add_assoc, stop]

def specAbsorb (p : Perm) (s : State) (msg : List Byte) : State :=
  if 136 ≤ msg.length then
    specAbsorb p (p (mix s 0 (msg.take 136))) (msg.drop 136)
  else p (mix s 0 (msg ++ padding msg.length))
termination_by msg.length
decreasing_by simp; omega

def step (p : Perm) (c : Cursor) (b : Byte) : Cursor :=
  let s := xorByte c.1 c.2 b
  if c.2 + 1 = 136 then (p s, 0) else (s, c.2+1)

-- A WAT update consumes one contiguous span inside the current rate block.
def absorbSpan (p : Perm) (c : Cursor) (xs : List Byte) : Cursor :=
  let s := mix c.1 c.2 xs
  if c.2 + xs.length = 136 then (p s, 0) else (s, c.2 + xs.length)

theorem span_correct (p : Perm) (s : State) (i : Nat) (xs : List Byte)
    (valid : i < 136) (fits : i + xs.length ≤ 136) :
    xs.foldl (step p) (s,i) = absorbSpan p (s,i) xs := by
  induction xs generalizing s i with
  | nil => simp [absorbSpan, mix, Nat.ne_of_lt valid]
  | cons b bs ih =>
    simp only [List.length_cons] at fits
    by_cases full : i+1 = 136
    · have : bs = [] := List.length_eq_zero_iff.mp (by omega)
      subst bs
      simp [step, absorbSpan, mix, full]
    · have h := ih (xorByte s i b) (i+1) (by omega) (by omega)
      simpa [step, absorbSpan, mix, full, Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using h

-- The batched path repeats this same full-block transition. The partial path
-- consumes min(input remaining, rate remaining); no never-ending empty span.
def update (p : Perm) (s : State) (i : Fin 136) (msg : List Byte) : Cursor :=
  if msg.length = 0 then (s,i) else
    let n := min msg.length (136-i.val)
    let c := absorbSpan p (s,i) (msg.take n)
    if hf : c.2 < 136 then update p c.1 ⟨c.2,hf⟩ (msg.drop n) else c
termination_by msg.length
decreasing_by
  have hi := i.isLt
  simp only [List.length_drop]
  omega

theorem update_correct (p : Perm) (s : State) (i : Fin 136) (msg : List Byte) :
    update p s i msg = msg.foldl (step p) (s,i) := by
  rw [update]
  split
  · rename_i h; have := List.length_eq_zero_iff.mp h; subst msg; rfl
  · let n := min msg.length (136-i.val)
    let c := absorbSpan p (s,i.val) (msg.take n)
    have hi := i.isLt
    have fits : i.val + (msg.take n).length ≤ 136 := by simp [n]; omega
    have hc : c.2 < 136 := by
      simp only [c, absorbSpan]; split <;> simp_all <;> omega
    have rec := update_correct p c.1 ⟨c.2,hc⟩ (msg.drop n)
    change (if hf : c.2 < 136 then _ else _) = _
    rw [dif_pos hc, rec]
    conv => rhs; rw [← List.take_append_drop n msg, List.foldl_append, span_correct p s i.val _ hi fits]
termination_by msg.length
decreasing_by simp only [List.length_drop]; omega

theorem spec_correct (p : Perm) (s : State) (msg : List Byte) :
    finalState p (msg.foldl (step p) (s,0)) = specAbsorb p s msg := by
  rw [specAbsorb]
  split
  · rename_i h
    conv => lhs; rw [← List.take_append_drop 136 msg, List.foldl_append,
      span_correct p s 0 _ (by decide) (by simp [Nat.min_eq_left h])]
    simp only [absorbSpan, List.length_take, Nat.min_eq_left h, Nat.zero_add, if_true]
    exact spec_correct p _ _
  · rename_i h
    rw [span_correct p s 0 _ (by decide) (by omega)]
    simp [absorbSpan, Nat.ne_of_lt (show msg.length < 136 by omega), finalState,
      mix_append, padding_correct _ _ (by omega : msg.length < 136)]
termination_by msg.length
decreasing_by simp; omega

-- Do not permute at the end of a read until another byte is requested.
def advance (p : Perm) (s : State) : Nat → State
  | 0 => s
  | n+1 => advance p (p s) n

def output (p : Perm) (c : Cursor) (i : Nat) : Byte :=
  peek (advance p c.1 ((c.2+i)/136)) ((c.2+i)%136)

def prefixBytes (f : Nat → Byte) (start n : Nat) : List Byte :=
  (List.range' start n).map f

def readBytes (p : Perm) (c : Cursor) (size : Nat) : List Byte × Cursor :=
  if size = 0 then ([],c) else
    let active : Cursor := if c.2 = 136 then (p c.1,0) else c
    let n := min size (136-active.2)
    let next := (active.1, active.2+n)
    if _h : 0 < n then
      let rest := readBytes p next (size-n)
      (prefixBytes (peek active.1) active.2 n ++ rest.1, rest.2)
    else ([],c)
termination_by size
decreasing_by have hp : size > 0 := by omega
              exact Nat.sub_lt hp _h

theorem read_correct (p : Perm) (c : Cursor) (size : Nat) (hc : c.2 ≤ 136) :
    let r := readBytes p c size
    r.1 = prefixBytes (output p c) 0 size ∧ r.2.2 ≤ 136 ∧
      ∀ j, output p r.2 j = output p c (size+j) := by
  rw [readBytes]
  by_cases empty : size = 0
  · subst size; simp [prefixBytes, hc]
  · simp only [empty, if_false]
    let a : Cursor := if c.2 = 136 then (p c.1,0) else c
    have ha : a.2 < 136 := by dsimp only [a]; split <;> (try dsimp) <;> omega
    have same (j : Nat) : output p a j = output p c j := by
      simp only [a]; split
      · rename_i full
        have hd : (136+j)/136 = j/136+1 := by omega
        have hm : (136+j)%136 = j%136 := by omega
        simp [output, full, hd, hm, advance]
      · rfl
    let n := min size (136-a.2)
    have hn : 0 < n := by dsimp [n]; omega
    have hn' : a.2 + n ≤ 136 := by dsimp [n]; omega
    let next : Cursor := (a.1,a.2+n)
    have shift (j : Nat) : output p next j = output p c (n+j) := by
      rw [← same]; simp [next, output, Nat.add_assoc]
    have rec := read_correct p next (size-n) hn'
    simp only [show 0 < min size (136 - (if c.2 = 136 then (p c.1, 0) else c).2) from hn, dite_true]
    refine ⟨?_, rec.2.1, ?_⟩
    · rw [rec.1]
      have le : n ≤ size := Nat.min_le_left ..
      have rangeSplit : List.range' 0 size = List.range' 0 n ++ List.range' n (size-n) := by
        simpa [Nat.add_sub_of_le le] using
          (List.range'_append (s := 0) (m := n) (n := size-n) (step := 1)).symm
      simp only [prefixBytes, rangeSplit, List.map_append]
      congr 1
      · rw [List.range'_eq_map_range, List.range'_eq_map_range, List.map_map, List.map_map]
        apply List.map_congr_left
        intro j hj
        have hj' : j < n := List.mem_range.mp hj
        rw [Function.comp_apply, Function.comp_apply, Nat.zero_add, ← same]
        have hlt : a.2+j < 136 := by omega
        change peek a.1 (a.2+j) = output p a j
        simp [output, Nat.div_eq_of_lt hlt, Nat.mod_eq_of_lt hlt, advance]
      · rw [List.range'_eq_map_range, List.range'_eq_map_range, List.map_map, List.map_map]
        simp [Function.comp_def, shift]
    · intro j
      rw [rec.2.2, shift]
      congr 1
      dsimp [n]; omega
termination_by size
decreasing_by exact Nat.sub_lt (by omega) hn

theorem fold_valid (p : Perm) (c : Cursor) (h : c.2 < 136) (bs : List Byte) :
    (bs.foldl (step p) c).2 < 136 := by
  induction bs generalizing c with
  | nil => exact h
  | cons b bs ih =>
    apply ih
    simp only [step]; split <;> (try dsimp) <;> omega

def updates (p : Perm) (s : State) (i : Fin 136) : List (List Byte) → Cursor
  | [] => (s,i)
  | xs :: rest =>
    let c := update p s i xs
    updates p c.1 ⟨c.2, by dsimp [c]; rw [update_correct]; exact fold_valid _ _ i.isLt _⟩ rest

theorem updates_correct (p : Perm) (s : State) (i : Fin 136) (chunks : List (List Byte)) :
    updates p s i chunks = chunks.flatten.foldl (step p) (s,i) := by
  induction chunks generalizing s i with
  | nil => rfl
  | cons xs rest ih => simp [updates, ih, update_correct, List.foldl_append]

def reads (p : Perm) (c : Cursor) : List Nat → List Byte
  | [] => []
  | n :: ns => let (bs, next) := readBytes p c n; bs ++ reads p next ns

theorem reads_correct (p : Perm) (c : Cursor) (ns : List Nat) (hc : c.2 ≤ 136) :
    reads p c ns = prefixBytes (output p c) 0 ns.sum := by
  induction ns generalizing c with
  | nil => rfl
  | cons n ns ih =>
    have h := read_correct p c n hc
    simp only [reads, ih _ h.2.1, h.1, List.sum_cons, prefixBytes]
    have ranges := List.range'_append (s := 0) (m := n) (n := ns.sum) (step := 1)
    simp only [Nat.one_mul, Nat.zero_add] at ranges
    rw [← ranges, List.map_append]
    congr 1
    simp only [List.range'_eq_map_range, List.map_map]
    simp [Function.comp_def, h.2.2]

-- Both partitions may contain any number of empty calls.
theorem streaming_correct (p : Perm) (chunks : List (List Byte)) (readsizes : List Nat) :
    reads p (finalState p (updates p (fun _ => 0) 0 chunks), 0) readsizes =
      prefixBytes (output p (specAbsorb p (fun _ => 0) chunks.flatten, 0)) 0 readsizes.sum := by
  rw [reads_correct _ _ _ (Nat.zero_le _), updates_correct]
  simp only [Fin.val_zero, spec_correct]

end Shake256
