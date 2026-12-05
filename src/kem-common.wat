  ;; Byte-oriented Keccak sponge shared by the KEMs. The rates are multiples of
  ;; eight. The XOF keeps its current output block in the Keccak state.
  (func $kem_absorb (param $rate i32) (param $suffix i32) (param $in i32) (param $len i32)
    (local $i i32)
    (memory.fill (global.get $a) (i32.const 0) (global.get $workspace_bytes))
    (block $last
      (loop $blocks
        (br_if $last (i32.lt_u (local.get $len) (local.get $rate)))
        (local.set $i (i32.const 0))
        (block $tail
          (loop $lanes
            (br_if $tail (i32.gt_u (i32.add (local.get $i) (i32.const 16)) (local.get $rate)))
            (v128.store (local.get $i)
              (v128.xor (v128.load (local.get $i)) (v128.load (i32.add (local.get $in) (local.get $i)))))
            (local.set $i (i32.add (local.get $i) (i32.const 16)))
            (br $lanes)))
        (if (i32.lt_u (local.get $i) (local.get $rate))
          (then (i64.store (local.get $i)
            (i64.xor (i64.load (local.get $i)) (i64.load (i32.add (local.get $in) (local.get $i)))))))
        (call $keccak_p1600_24)
        (local.set $in (i32.add (local.get $in) (local.get $rate)))
        (local.set $len (i32.sub (local.get $len) (local.get $rate)))
        (br $blocks)))
    (local.set $i (i32.const 0))
    (block $pad
      (loop $bytes
        (br_if $pad (i32.eq (local.get $i) (local.get $len)))
        (i32.store8 (local.get $i) (i32.xor (i32.load8_u (local.get $i))
          (i32.load8_u (i32.add (local.get $in) (local.get $i)))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $bytes)))
    (i32.store8 (local.get $len) (i32.xor (i32.load8_u (local.get $len)) (local.get $suffix)))
    (local.set $i (i32.sub (local.get $rate) (i32.const 1)))
    (i32.store8 (local.get $i) (i32.xor (i32.load8_u (local.get $i)) (i32.const 128)))
    (call $keccak_p1600_24))

  (func $kem_sponge (param $rate i32) (param $suffix i32)
    (param $in i32) (param $len i32) (param $out i32) (param $size i32)
    (call $kem_absorb (local.get $rate) (local.get $suffix) (local.get $in) (local.get $len))
    (block $last
      (loop $blocks
        (br_if $last (i32.le_u (local.get $size) (local.get $rate)))
        (memory.copy (local.get $out) (global.get $a) (local.get $rate))
        (local.set $out (i32.add (local.get $out) (local.get $rate)))
        (local.set $size (i32.sub (local.get $size) (local.get $rate)))
        (call $keccak_p1600_24)
        (br $blocks)))
    (memory.copy (local.get $out) (global.get $a) (local.get $size)))

  (func $kem_select (param $out i32) (param $valid i32) (param $fallback i32) (param $ok i32)
    (local $mask v128)
    (local.set $mask (i8x16.splat (i32.sub (i32.const 0) (local.get $ok))))
    (v128.store (local.get $out)
      (v128.bitselect (v128.load (local.get $valid)) (v128.load (local.get $fallback)) (local.get $mask)))
    (v128.store offset=16 (local.get $out)
      (v128.bitselect (v128.load offset=16 (local.get $valid)) (v128.load offset=16 (local.get $fallback))
        (local.get $mask))))

  (func $kem_xor_lanes (param $out i32) (param $a i32) (param $b i32) (param $bytes i32)
    (local $end i32)
    (local.set $end (i32.add (local.get $out) (local.get $bytes)))
    (loop $lanes
      (v128.store (local.get $out) (v128.xor (v128.load (local.get $a)) (v128.load (local.get $b))))
      (local.set $out (i32.add (local.get $out) (i32.const 16)))
      (local.set $a (i32.add (local.get $a) (i32.const 16)))
      (local.set $b (i32.add (local.get $b) (i32.const 16)))
      (br_if $lanes (i32.lt_u (local.get $out) (local.get $end)))))

  ;; The binary fields represent a polynomial by its coefficients from the low bit up.
  (func $kem_gf_mul (param $a i32) (param $b i32) (param $bits i32) (param $modulus i32) (result i32)
    (local $result i32) (local $i i32)
    (loop $coefficients
      (local.set $result (i32.xor (local.get $result) (i32.and (local.get $a)
        (i32.sub (i32.const 0) (i32.and (local.get $b) (i32.const 1))))))
      (local.set $a (i32.shl (local.get $a) (i32.const 1)))
      (local.set $a (i32.xor (local.get $a) (i32.and (local.get $modulus)
        (i32.sub (i32.const 0) (i32.shr_u (local.get $a) (local.get $bits))))))
      (local.set $b (i32.shr_u (local.get $b) (i32.const 1)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $coefficients (i32.lt_u (local.get $i) (local.get $bits))))
    (local.get $result))

  (func $kem_gf_inv (param $x i32) (param $bits i32) (param $modulus i32) (result i32)
    (local $r i32) (local $i i32)
    (local.set $r (local.get $x))
    (local.set $i (i32.const 2))
    (loop $powers
      (local.set $r (call $kem_gf_mul
        (call $kem_gf_mul (local.get $r) (local.get $r) (local.get $bits) (local.get $modulus))
        (local.get $x) (local.get $bits) (local.get $modulus)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $powers (i32.lt_u (local.get $i) (local.get $bits))))
    (call $kem_gf_mul (local.get $r) (local.get $r) (local.get $bits) (local.get $modulus)))

  ;; Berlekamp-Massey on 2*t syndromes, writing the locator in ascending order.
  ;; B already contains the one-position shift needed by the next discrepancy.
  (func $kem_locator (param $c i32) (param $b i32) (param $syndromes i32)
    (param $t i32) (param $bits i32) (param $modulus i32)
    (local $degree i32) (local $previous i32) (local $n i32) (local $end i32)
    (local $i i32) (local $bound i32) (local $d i32) (local $factor i32) (local $replace i32)
    (local $p i32) (local $q i32) (local $size i32) (local $mask i32) (local $old i32)
    (local.set $end (i32.shl (local.get $t) (i32.const 1)))
    (local.set $size (i32.add (local.get $end) (i32.const 2)))
    (memory.fill (local.get $c) (i32.const 0) (local.get $size))
    (memory.fill (local.get $b) (i32.const 0) (local.get $size))
    (i32.store16 (local.get $c) (i32.const 1))
    (i32.store16 offset=2 (local.get $b) (i32.const 1))
    (local.set $previous (i32.const 1))
    (loop $steps
      (local.set $p (i32.add (local.get $syndromes) (i32.shl (local.get $n) (i32.const 1))))
      (local.set $d (i32.load16_u (local.get $p)))
      (local.set $bound (select (i32.shl (local.get $n) (i32.const 1)) (local.get $end)
        (i32.lt_u (local.get $n) (local.get $t))))
      (local.set $i (i32.const 2))
      (block $discrepancy
        (loop $sum
          (br_if $discrepancy (i32.gt_u (local.get $i) (local.get $bound)))
          (local.set $d (i32.xor (local.get $d) (call $kem_gf_mul
            (i32.load16_u (i32.add (local.get $c) (local.get $i)))
            (i32.load16_u (i32.sub (local.get $p) (local.get $i))) (local.get $bits) (local.get $modulus))))
          (local.set $i (i32.add (local.get $i) (i32.const 2)))
          (br $sum)))
      (local.set $factor (call $kem_gf_mul (local.get $d) (local.get $previous) (local.get $bits) (local.get $modulus)))
      (local.set $replace (i32.and (i32.ne (local.get $d) (i32.const 0))
        (i32.le_u (i32.shl (local.get $degree) (i32.const 1)) (local.get $n))))
      (local.set $previous (call $select_masked (call $kem_gf_inv (local.get $d) (local.get $bits) (local.get $modulus))
        (local.get $previous) (local.get $replace)))
      (local.set $degree (call $select_masked (i32.sub (i32.add (local.get $n) (i32.const 1)) (local.get $degree))
        (local.get $degree) (local.get $replace)))
      (local.set $mask (i32.sub (i32.const 0) (local.get $replace)))
      (local.set $i (local.get $end))
      (loop $update
        (local.set $p (i32.add (local.get $c) (local.get $i)))
        (local.set $q (i32.add (local.get $b) (local.get $i)))
        (i32.store16 (local.get $p) (i32.xor (i32.load16_u (local.get $p))
          (call $kem_gf_mul (local.get $factor) (i32.load16_u (local.get $q)) (local.get $bits) (local.get $modulus))))
        (local.set $old (i32.load16_u (i32.sub (local.get $q) (i32.const 2))))
        (i32.store16 (local.get $q) (i32.xor (local.get $old) (i32.and (local.get $mask)
          (i32.xor (local.get $old) (i32.load16_u (i32.sub (local.get $p) (i32.const 2)))))))
        (local.set $i (i32.sub (local.get $i) (i32.const 2)))
        (br_if $update (local.get $i)))
      (local.set $n (i32.add (local.get $n) (i32.const 1)))
      (br_if $steps (i32.lt_u (local.get $n) (local.get $end)))))
