  ;; FIPS 203. Polynomials hold 256 little-endian u16 coefficients in [0, q).
  ;; Only the public ranks k=3 and k=4 enter these functions. Both use eta=2.
  ;; Their compression widths (du,dv) are (10,4) and (11,5), respectively.
  ;; A 12-bit encoded polynomial occupies 384 bytes, a decoded one 512 bytes.
  ;; The private KEM instance reserves [16384, 24576) for this workspace.
  (global $ml_io_base (export "ml_kem_io_base") i32 (i32.const 24576))
  (export "ml_kem_768_io_base" (global $ml_io_base))
  ;; Both ranks store decoded s and t, H(ek) and z, then k*k transposed matrix polynomials.
  (global (export "ml_kem_768_prepared_key_bytes") i32 (i32.const 7744))
  (global (export "ml_kem_prepared_key_bytes") i32 (i32.const 12352))
  (global $ml_zetas i32 (i32.const 16384))
  (global $ml_vector i32 (i32.const 16640)) ;; Four NTT polynomials
  (global $ml_acc i32 (i32.const 18688))
  (global $ml_poly i32 (i32.const 19200))
  (global $ml_matrix i32 (i32.const 19712))
  (global $ml_seed i32 (i32.const 20224)) ;; Seed and sampler domain bytes
  (global $ml_noise i32 (i32.const 20272))
  (global $ml_digest i32 (i32.const 20400))
  (global $ml_message i32 (i32.const 20464))
  (global $ml_reject i32 (i32.const 20528))
  (global $ml_trial i32 (i32.const 22128))
  (global $ml_zetas_scaled i32 (i32.const 23712))

  ;; All callers have x < 2^28, including scaled twiddles and sums of products.
  ;; ceil(2^40 / 3329) = 330282857. The reciprocal rounds upward, but its
  ;; error after multiplying by x is below 2^-12 < 1/3329, so the floor is exact.
  (func $ml_div_q (param $x i32) (result i32)
    (i32.wrap_i64 (i64.shr_u (i64.mul (i64.extend_i32_u (local.get $x))
      (i64.const 330282857)) (i64.const 40))))

  (func $ml_mod (param $x i32) (result i32)
    ;; Keep the reciprocal here too so baseline Wasm compilers need one call.
    (i32.sub (local.get $x) (i32.mul (i32.wrap_i64 (i64.shr_u
      (i64.mul (i64.extend_i32_u (local.get $x)) (i64.const 330282857)) (i64.const 40)))
      (i32.const 3329))))

  ;; For x in [0, 2q), subtract q and add it back under a sign mask.
  (func $ml_reduce_once (param $x i32) (result i32)
    (local $reduced i32)
    (local.set $reduced (i32.sub (local.get $x) (i32.const 3329)))
    (i32.add (local.get $reduced)
      (i32.and (i32.shr_s (local.get $reduced) (i32.const 31)) (i32.const 3329))))

  ;; x is in [0, 2q). A subtraction that wraps is larger as an unsigned u16.
  (func $ml_reduce8 (param $x v128) (result v128)
    (i16x8.min_u (local.get $x) (i16x8.sub (local.get $x) (i16x8.splat (i32.const 3329)))))

  ;; Both a and z are canonical. With scaled = round(z * 2^15 / q),
  ;; the two roundings perturb a*z/q by at most 1/2 + a/2^16 < 1.
  ;; The signed residual lies in (-q, q) and fits in an i16.
  (func $ml_twiddle8 (param $a v128) (param $z v128) (param $scaled v128) (result v128)
    (local $r v128)
    (local.set $r (i16x8.sub (i16x8.mul (local.get $a) (local.get $z))
      (i16x8.mul (i16x8.q15mulr_sat_s (local.get $a) (local.get $scaled))
        (i16x8.splat (i32.const 3329)))))
    (i16x8.add (local.get $r)
      (v128.and (i16x8.shr_s (local.get $r) (i32.const 15)) (i16x8.splat (i32.const 3329)))))

  (func $ml_add (param $out i32) (param $a i32) (param $b i32)
    (local $end i32)
    (local.set $end (i32.add (local.get $out) (i32.const 512)))
    (loop $lanes
      (v128.store (local.get $out)
        (call $ml_reduce8 (i16x8.add (v128.load (local.get $a)) (v128.load (local.get $b)))))
      (local.set $a (i32.add (local.get $a) (i32.const 16)))
      (local.set $b (i32.add (local.get $b) (i32.const 16)))
      (local.set $out (i32.add (local.get $out) (i32.const 16)))
      (br_if $lanes (i32.ne (local.get $out) (local.get $end)))))

  (func $ml_init
    (local $i i32) (local $x i32) (local $rev i32) (local $power i32)
    (local.set $power (i32.const 1))
    (loop $powers
      (local.set $x (local.get $i))
      (local.set $x (i32.or (i32.shl (i32.and (local.get $x) (i32.const 85)) (i32.const 1))
        (i32.and (i32.shr_u (local.get $x) (i32.const 1)) (i32.const 85))))
      (local.set $x (i32.or (i32.shl (i32.and (local.get $x) (i32.const 51)) (i32.const 2))
        (i32.and (i32.shr_u (local.get $x) (i32.const 2)) (i32.const 51))))
      ;; Reversing eight bits gives 2 * BitRev7(i), the byte offset.
      (local.set $rev (i32.or (i32.shl (i32.and (local.get $x) (i32.const 15)) (i32.const 4))
        (i32.shr_u (local.get $x) (i32.const 4))))
      (i32.store16 (i32.add (global.get $ml_zetas) (local.get $rev)) (local.get $power))
      (i32.store16 (i32.add (global.get $ml_zetas_scaled) (local.get $rev))
        (call $ml_div_q (i32.add (i32.shl (local.get $power) (i32.const 15)) (i32.const 1664))))
      (local.set $power (call $ml_mod (i32.mul (local.get $power) (i32.const 17))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $powers (i32.lt_u (local.get $i) (i32.const 128)))))

  (func $ml_butterflies8 (param $left i32) (param $len i32) (param $end i32)
    (param $z v128) (param $scaled v128) (param $inverse i32)
    (local $right i32) (local $a v128) (local $b v128) (local $diff v128)
    (local $q v128)
    (local.set $q (i16x8.splat (i32.const 3329)))
    (loop $groups
      (local.set $right (i32.add (local.get $left) (local.get $len)))
      (local.set $a (v128.load (local.get $left)))
      (local.set $b (v128.load (local.get $right)))
      (if (local.get $inverse)
        (then
          (local.set $diff (call $ml_reduce8 (i16x8.sub (i16x8.add (local.get $b) (local.get $q)) (local.get $a))))
          (v128.store (local.get $right) (call $ml_twiddle8 (local.get $diff) (local.get $z) (local.get $scaled))))
        (else
          (local.set $b (call $ml_twiddle8 (local.get $b) (local.get $z) (local.get $scaled)))
          (v128.store (local.get $right) (call $ml_reduce8
            (i16x8.sub (i16x8.add (local.get $a) (local.get $q)) (local.get $b))))))
      (v128.store (local.get $left) (call $ml_reduce8 (i16x8.add (local.get $a) (local.get $b))))
      (local.set $left (i32.add (local.get $left) (i32.const 16)))
      (br_if $groups (i32.lt_u (local.get $left) (local.get $end)))))

  (func $ml_short_roots (param $p i32) (param $len i32) (param $inverse i32) (result v128)
    (local $values v128)
    (if (i32.eq (local.get $len) (i32.const 8))
      (then
        (local.set $values (v128.load32_zero (i32.sub (local.get $p) (i32.shl (local.get $inverse) (i32.const 1)))))
        (if (local.get $inverse)
          (then (return (i8x16.shuffle 2 3 2 3 2 3 2 3 0 1 0 1 0 1 0 1 (local.get $values) (local.get $values)))))
        (return (i8x16.shuffle 0 1 0 1 0 1 0 1 2 3 2 3 2 3 2 3 (local.get $values) (local.get $values)))))
    (local.set $values (v128.load64_zero (i32.sub (local.get $p) (i32.mul (local.get $inverse) (i32.const 6)))))
    (if (local.get $inverse)
      (then (return (i8x16.shuffle 6 7 6 7 4 5 4 5 2 3 2 3 0 1 0 1 (local.get $values) (local.get $values)))))
    (i8x16.shuffle 0 1 0 1 2 3 2 3 4 5 4 5 6 7 6 7 (local.get $values) (local.get $values)))

  ;; Gather two or four adjacent groups in the short stages. The shuffles,
  ;; root addresses and loop bounds depend only on the public stage number.
  (func $ml_short_ntt (param $p i32) (param $len i32) (param $k i32) (param $inverse i32) (result i32)
    (local $end i32) (local $stride i32)
    (local $a v128) (local $b v128) (local $x v128) (local $y v128)
    (local $z v128) (local $scaled v128) (local $q v128) (local $right v128)
    (local.set $end (i32.add (local.get $p) (i32.const 512)))
    (local.set $stride (select (i32.const 4) (i32.const 8) (i32.eq (local.get $len) (i32.const 8))))
    (local.set $stride (select (i32.sub (i32.const 0) (local.get $stride)) (local.get $stride) (local.get $inverse)))
    (local.set $q (i16x8.splat (i32.const 3329)))
    (loop $groups
      (local.set $a (v128.load (local.get $p)))
      (local.set $b (v128.load offset=16 (local.get $p)))
      (if (i32.eq (local.get $len) (i32.const 8))
        (then
          (local.set $x (i8x16.shuffle 0 1 2 3 4 5 6 7 16 17 18 19 20 21 22 23 (local.get $a) (local.get $b)))
          (local.set $y (i8x16.shuffle 8 9 10 11 12 13 14 15 24 25 26 27 28 29 30 31 (local.get $a) (local.get $b))))
        (else
          (local.set $x (i8x16.shuffle 0 1 2 3 8 9 10 11 16 17 18 19 24 25 26 27 (local.get $a) (local.get $b)))
          (local.set $y (i8x16.shuffle 4 5 6 7 12 13 14 15 20 21 22 23 28 29 30 31 (local.get $a) (local.get $b)))))
      (local.set $z (call $ml_short_roots (i32.add (global.get $ml_zetas) (local.get $k))
        (local.get $len) (local.get $inverse)))
      (local.set $scaled (call $ml_short_roots (i32.add (global.get $ml_zetas_scaled) (local.get $k))
        (local.get $len) (local.get $inverse)))
      (if (local.get $inverse)
        (then (local.set $right (call $ml_twiddle8
          (call $ml_reduce8 (i16x8.sub (i16x8.add (local.get $y) (local.get $q)) (local.get $x)))
          (local.get $z) (local.get $scaled))))
        (else
          (local.set $y (call $ml_twiddle8 (local.get $y) (local.get $z) (local.get $scaled)))
          (local.set $right (call $ml_reduce8 (i16x8.sub (i16x8.add (local.get $x) (local.get $q)) (local.get $y))))))
      (local.set $x (call $ml_reduce8 (i16x8.add (local.get $x) (local.get $y))))
      (if (i32.eq (local.get $len) (i32.const 8))
        (then
          (v128.store (local.get $p) (i8x16.shuffle 0 1 2 3 4 5 6 7 16 17 18 19 20 21 22 23 (local.get $x) (local.get $right)))
          (v128.store offset=16 (local.get $p) (i8x16.shuffle 8 9 10 11 12 13 14 15 24 25 26 27 28 29 30 31 (local.get $x) (local.get $right))))
        (else
          (v128.store (local.get $p) (i8x16.shuffle 0 1 2 3 16 17 18 19 4 5 6 7 20 21 22 23 (local.get $x) (local.get $right)))
          (v128.store offset=16 (local.get $p) (i8x16.shuffle 8 9 10 11 24 25 26 27 12 13 14 15 28 29 30 31 (local.get $x) (local.get $right)))))
      (local.set $p (i32.add (local.get $p) (i32.const 32)))
      (local.set $k (i32.add (local.get $k) (local.get $stride)))
      (br_if $groups (i32.lt_u (local.get $p) (local.get $end))))
    (local.get $k))

  (func $ml_ntt (param $p i32) (param $inverse i32)
    (local $len i32) (local $k i32) (local $start i32) (local $end i32)
    ;; Lengths and indices are in bytes, so the first forward butterfly spans 256.
    (local.set $len (select (i32.const 4) (i32.const 256) (local.get $inverse)))
    (local.set $k (select (i32.const 254) (i32.const 2) (local.get $inverse)))
    (loop $stage
      (if (i32.lt_u (local.get $len) (i32.const 16))
        (then (local.set $k (call $ml_short_ntt (local.get $p) (local.get $len) (local.get $k) (local.get $inverse))))
        (else
          (local.set $start (local.get $p))
          (loop $group
            (local.set $end (i32.add (local.get $start) (local.get $len)))
            (call $ml_butterflies8 (local.get $start) (local.get $len) (local.get $end)
              (v128.load16_splat (i32.add (global.get $ml_zetas) (local.get $k)))
              (v128.load16_splat (i32.add (global.get $ml_zetas_scaled) (local.get $k)))
              (local.get $inverse))
            (local.set $k (i32.add (local.get $k) (select (i32.const -2) (i32.const 2) (local.get $inverse))))
            (local.set $start (i32.add (local.get $end) (local.get $len)))
            (br_if $group (i32.lt_u (local.get $start) (i32.add (local.get $p) (i32.const 512)))))))
      (local.set $len (select (i32.shl (local.get $len) (i32.const 1))
        (i32.shr_u (local.get $len) (i32.const 1)) (local.get $inverse)))
      (br_if $stage (i32.and (i32.ge_u (local.get $len) (i32.const 4)) (i32.le_u (local.get $len) (i32.const 256)))))
    (if (local.get $inverse)
      (then
        (local.set $end (i32.add (local.get $p) (i32.const 512)))
        (loop $scale
          ;; 3303 = 128^(-1) mod q; round(3303 * 2^15 / q) = 32512.
          (v128.store (local.get $p) (call $ml_twiddle8 (v128.load (local.get $p))
            (i16x8.splat (i32.const 3303)) (i16x8.splat (i32.const 32512))))
          (local.set $p (i32.add (local.get $p) (i32.const 16)))
          (br_if $scale (i32.lt_u (local.get $p) (local.get $end)))))))

  ;; Four exact remainders, with the same bound and reciprocal as $ml_div_q.
  (func $ml_mod4 (param $x v128) (result v128)
    (local $reciprocal v128) (local $quotient v128)
    (local.set $reciprocal (i32x4.splat (i32.const 330282857)))
    (local.set $quotient (i8x16.shuffle 0 1 2 3 8 9 10 11 16 17 18 19 24 25 26 27
      (i64x2.shr_u (i64x2.extmul_low_i32x4_u (local.get $x) (local.get $reciprocal)) (i32.const 40))
      (i64x2.shr_u (i64x2.extmul_high_i32x4_u (local.get $x) (local.get $reciprocal)) (i32.const 40))))
    (i32x4.sub (local.get $x) (i32x4.mul (local.get $quotient) (i32x4.splat (i32.const 3329)))))

  ;; Four NTT pairs. Canonical residues fit signed i16, and each dot product
  ;; plus its accumulator fits below 2^25. Consecutive pairs use gamma and -gamma.
  (func $ml_product (param $out i32) (param $a i32) (param $b i32)
    (local $i i32) (local $g0 i32) (local $g1 i32) (local $z i32) (local $dst i32)
    (local $x v128) (local $y v128) (local $gamma v128) (local $acc v128)
    (local $even v128) (local $odd v128) (local $low16 v128)
    (local.set $low16 (i32x4.splat (i32.const 65535)))
    (loop $pairs
      (local.set $z (i32.add (global.get $ml_zetas) (i32.shr_u (local.get $i) (i32.const 2))))
      (local.set $g0 (i32.load16_u offset=128 (local.get $z)))
      (local.set $g1 (i32.load16_u offset=130 (local.get $z)))
      (local.set $gamma (i32x4.replace_lane 3 (i32x4.replace_lane 2 (i32x4.replace_lane 1
        (i32x4.splat (local.get $g0)) (i32.sub (i32.const 3329) (local.get $g0)))
        (local.get $g1)) (i32.sub (i32.const 3329) (local.get $g1))))
      (local.set $x (v128.load (i32.add (local.get $a) (local.get $i))))
      (local.set $y (v128.load (i32.add (local.get $b) (local.get $i))))
      (local.set $dst (i32.add (local.get $out) (local.get $i)))
      (local.set $acc (v128.load (local.get $dst)))
      (local.set $even (i32x4.dot_i16x8_s (v128.and (local.get $x) (local.get $low16)) (local.get $y)))
      (local.set $odd (i32x4.dot_i16x8_s (v128.andnot (local.get $x) (local.get $low16)) (local.get $y)))
      (local.set $even (call $ml_mod4 (i32x4.add (v128.and (local.get $acc) (local.get $low16))
        (i32x4.add (local.get $even) (i32x4.mul (local.get $gamma) (call $ml_mod4 (local.get $odd)))))))
      (local.set $odd (call $ml_mod4 (i32x4.add (i32x4.shr_u (local.get $acc) (i32.const 16))
        (i32x4.dot_i16x8_s (local.get $x)
          (i8x16.shuffle 2 3 0 1 6 7 4 5 10 11 8 9 14 15 12 13 (local.get $y) (local.get $y))))))
      (v128.store (local.get $dst) (v128.or (local.get $even) (i32x4.shl (local.get $odd) (i32.const 16))))
      (local.set $i (i32.add (local.get $i) (i32.const 16)))
      (br_if $pairs (i32.lt_u (local.get $i) (i32.const 512)))))

  (func $ml_sample_ntt (param $seed i32) (param $col i32) (param $row i32) (param $out i32)
    (local $i i32) (local $end i32) (local $bits i32) (local $coef i32)
    (memory.copy (global.get $ml_seed) (local.get $seed) (i32.const 32))
    (i32.store8 offset=32 (global.get $ml_seed) (local.get $col))
    (i32.store8 offset=33 (global.get $ml_seed) (local.get $row))
    (call $kem_absorb (i32.const 168) (i32.const 31) (global.get $ml_seed) (i32.const 34))
    (local.set $end (i32.add (local.get $out) (i32.const 512)))
    (block $done
      (loop $sample
        (if (i32.eq (local.get $i) (i32.const 168))
          (then (call $keccak_p1600_24) (local.set $i (i32.const 0))))
        (local.set $bits (i32.load (local.get $i)))
        (local.set $coef (i32.and (local.get $bits) (i32.const 4095)))
        (if (i32.lt_u (local.get $coef) (i32.const 3329))
          (then
            (i32.store16 (local.get $out) (local.get $coef))
            (local.set $out (i32.add (local.get $out) (i32.const 2)))
            (br_if $done (i32.eq (local.get $out) (local.get $end)))))
        (local.set $coef (i32.and (i32.shr_u (local.get $bits) (i32.const 12)) (i32.const 4095)))
        (if (i32.lt_u (local.get $coef) (i32.const 3329))
          (then
            (i32.store16 (local.get $out) (local.get $coef))
            (local.set $out (i32.add (local.get $out) (i32.const 2)))
            (br_if $done (i32.eq (local.get $out) (local.get $end)))))
        (local.set $i (i32.add (local.get $i) (i32.const 3)))
        (br $sample))))

  (func $ml_sample_noise (param $out i32) (param $seed i32) (param $nonce i32)
    (local $i i32) (local $x i32) (local $counts i32) (local $coef i32)
    (memory.copy (global.get $ml_seed) (local.get $seed) (i32.const 32))
    (i32.store8 offset=32 (global.get $ml_seed) (local.get $nonce))
    (call $sig_hash (global.get $ml_seed) (i32.const 33) (global.get $ml_noise) (i32.const 128))
    (loop $bytes
      (local.set $x (i32.load8_u (i32.add (global.get $ml_noise) (local.get $i))))
      (local.set $counts (i32.add (i32.and (local.get $x) (i32.const 85))
        (i32.and (i32.shr_u (local.get $x) (i32.const 1)) (i32.const 85))))
      (local.set $coef (i32.sub (i32.and (local.get $counts) (i32.const 3))
        (i32.and (i32.shr_u (local.get $counts) (i32.const 2)) (i32.const 3))))
      (i32.store16 (local.get $out) (i32.add (local.get $coef)
        (i32.and (i32.shr_s (local.get $coef) (i32.const 31)) (i32.const 3329))))
      (local.set $coef (i32.sub (i32.and (i32.shr_u (local.get $counts) (i32.const 4)) (i32.const 3))
        (i32.shr_u (local.get $counts) (i32.const 6))))
      (i32.store16 offset=2 (local.get $out) (i32.add (local.get $coef)
        (i32.and (i32.shr_s (local.get $coef) (i32.const 31)) (i32.const 3329))))
      (local.set $out (i32.add (local.get $out) (i32.const 4)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $bytes (i32.lt_u (local.get $i) (i32.const 128)))))

  (func $ml_encode (param $out i32) (param $poly i32) (param $d i32)
    (local $end i32) (local $coef i32) (local $mask i32) (local $word i32) (local $bits i32)
    (local.set $end (i32.add (local.get $poly) (i32.const 512)))
    (local.set $mask (i32.sub (i32.shl (i32.const 1) (local.get $d)) (i32.const 1)))
    (loop $coefficients
      (local.set $coef (i32.load16_u (local.get $poly)))
      (if (i32.ne (local.get $d) (i32.const 12))
        (then (local.set $coef (i32.and (local.get $mask) (call $ml_div_q
          (i32.add (i32.shl (local.get $coef) (local.get $d)) (i32.const 1664)))))))
      (local.set $word (i32.or (local.get $word) (i32.shl (local.get $coef) (local.get $bits))))
      (local.set $bits (i32.add (local.get $bits) (local.get $d)))
      (block $next
        (loop $bytes
          (br_if $next (i32.lt_u (local.get $bits) (i32.const 8)))
          (i32.store8 (local.get $out) (local.get $word))
          (local.set $out (i32.add (local.get $out) (i32.const 1)))
          (local.set $word (i32.shr_u (local.get $word) (i32.const 8)))
          (local.set $bits (i32.sub (local.get $bits) (i32.const 8)))
          (br $bytes)))
      (local.set $poly (i32.add (local.get $poly) (i32.const 2)))
      (br_if $coefficients (i32.lt_u (local.get $poly) (local.get $end)))))

  (func $ml_decode (param $poly i32) (param $in i32) (param $d i32)
    (local $end i32) (local $coef i32) (local $mask i32) (local $word i32) (local $bits i32)
    (local.set $end (i32.add (local.get $poly) (i32.const 512)))
    (local.set $mask (i32.sub (i32.shl (i32.const 1) (local.get $d)) (i32.const 1)))
    (loop $coefficients
      (block $ready
        (loop $bytes
          (br_if $ready (i32.ge_u (local.get $bits) (local.get $d)))
          (local.set $word (i32.or (local.get $word) (i32.shl (i32.load8_u (local.get $in)) (local.get $bits))))
          (local.set $in (i32.add (local.get $in) (i32.const 1)))
          (local.set $bits (i32.add (local.get $bits) (i32.const 8)))
          (br $bytes)))
      (local.set $coef (i32.and (local.get $word) (local.get $mask)))
      (local.set $word (i32.shr_u (local.get $word) (local.get $d)))
      (local.set $bits (i32.sub (local.get $bits) (local.get $d)))
      (local.set $coef (select (call $ml_reduce_once (local.get $coef))
        (i32.shr_u (i32.add (i32.mul (local.get $coef) (i32.const 3329))
          (i32.shl (i32.const 1) (i32.sub (local.get $d) (i32.const 1)))) (local.get $d))
        (i32.eq (local.get $d) (i32.const 12))))
      (i32.store16 (local.get $poly) (local.get $coef))
      (local.set $poly (i32.add (local.get $poly) (i32.const 2)))
      (br_if $coefficients (i32.lt_u (local.get $poly) (local.get $end)))))

  (func $ml_ciphertext_bytes (param $k i32) (result i32)
    (select (i32.const 1088) (i32.const 1568) (i32.eq (local.get $k) (i32.const 3))))

  (func $ml_check_pk (param $k i32) (param $pk i32) (result i32)
    (local $end i32) (local $pair i32) (local $bad i32)
    (local.set $end (i32.add (local.get $pk) (i32.mul (local.get $k) (i32.const 384))))
    (loop $pairs
      (local.set $pair (i32.load (local.get $pk)))
      (local.set $bad (i32.or (local.get $bad) (i32.or
        (i32.ge_u (i32.and (local.get $pair) (i32.const 4095)) (i32.const 3329))
        (i32.ge_u (i32.and (i32.shr_u (local.get $pair) (i32.const 12)) (i32.const 4095)) (i32.const 3329)))))
      (local.set $pk (i32.add (local.get $pk) (i32.const 3)))
      (br_if $pairs (i32.lt_u (local.get $pk) (local.get $end))))
    (i32.eqz (local.get $bad)))

  (func $ml_matrix_row (param $k i32) (param $rho i32) (param $row i32) (param $transpose i32) (param $matrix i32)
    (local $j i32) (local $poly i32)
    (memory.fill (global.get $ml_acc) (i32.const 0) (i32.const 512))
    (loop $columns
      (if (local.get $matrix)
        (then
          (local.set $poly (i32.add (local.get $matrix)
            (i32.shl (i32.add (i32.mul (local.get $row) (local.get $k)) (local.get $j)) (i32.const 9)))))
        (else
          (local.set $poly (global.get $ml_matrix))
          (call $ml_sample_ntt (local.get $rho)
            (select (local.get $row) (local.get $j) (local.get $transpose))
            (select (local.get $j) (local.get $row) (local.get $transpose))
            (local.get $poly))))
      (call $ml_product (global.get $ml_acc) (local.get $poly)
        (i32.add (global.get $ml_vector) (i32.shl (local.get $j) (i32.const 9))))
      (local.set $j (i32.add (local.get $j) (i32.const 1)))
      (br_if $columns (i32.lt_u (local.get $j) (local.get $k)))))

  (func $ml_sample_vector (param $k i32) (param $seed i32)
    (local $i i32) (local $p i32)
    (local.set $p (global.get $ml_vector))
    (loop $sample
      (call $ml_sample_noise (local.get $p) (local.get $seed) (local.get $i))
      (call $ml_ntt (local.get $p) (i32.const 0))
      (local.set $p (i32.add (local.get $p) (i32.const 512)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $sample (i32.lt_u (local.get $i) (local.get $k)))))

  (func $ml_api_keygen (param $k i32) (param $seed i32) (param $pk i32) (param $sk i32) (result i32)
    (local $i i32)
    (call $ml_init)
    (memory.copy (global.get $ml_seed) (local.get $seed) (i32.const 32))
    (i32.store8 offset=32 (global.get $ml_seed) (local.get $k))
    (call $kem_sponge (i32.const 72) (i32.const 6) (global.get $ml_seed) (i32.const 33)
      (global.get $ml_digest) (i32.const 64))
    (call $ml_sample_vector (local.get $k) (i32.add (global.get $ml_digest) (i32.const 32)))
    (loop $rows
      (call $ml_matrix_row (local.get $k) (global.get $ml_digest) (local.get $i) (i32.const 0) (i32.const 0))
      (call $ml_sample_noise (global.get $ml_poly) (i32.add (global.get $ml_digest) (i32.const 32))
        (i32.add (local.get $i) (local.get $k)))
      (call $ml_ntt (global.get $ml_poly) (i32.const 0))
      (call $ml_add (global.get $ml_acc) (global.get $ml_acc) (global.get $ml_poly))
      (call $ml_encode (i32.add (local.get $pk) (i32.mul (local.get $i) (i32.const 384)))
        (global.get $ml_acc) (i32.const 12))
      (call $ml_encode (i32.add (local.get $sk) (i32.mul (local.get $i) (i32.const 384)))
        (i32.add (global.get $ml_vector) (i32.shl (local.get $i) (i32.const 9))) (i32.const 12))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $rows (i32.lt_u (local.get $i) (local.get $k))))
    ;; ek = t || rho; dk = s || ek || H(ek) || z.
    (memory.copy (i32.add (local.get $pk) (i32.mul (local.get $k) (i32.const 384)))
      (global.get $ml_digest) (i32.const 32))
    (memory.copy (i32.add (local.get $sk) (i32.mul (local.get $k) (i32.const 384)))
      (local.get $pk) (i32.add (i32.mul (local.get $k) (i32.const 384)) (i32.const 32)))
    (call $kem_sponge (i32.const 136) (i32.const 6) (local.get $pk)
      (i32.add (i32.mul (local.get $k) (i32.const 384)) (i32.const 32))
      (i32.add (local.get $sk) (i32.add (i32.mul (local.get $k) (i32.const 768)) (i32.const 32))) (i32.const 32))
    (memory.copy (i32.add (local.get $sk) (i32.add (i32.mul (local.get $k) (i32.const 768)) (i32.const 64))) (i32.add (local.get $seed) (i32.const 32)) (i32.const 32))
    (call $clear_polynomial_workspace (global.get $ml_io_base))
    (i32.const 1))

  (func $ml_encrypt (param $k i32) (param $pk i32) (param $m i32) (param $r i32) (param $ct i32) (param $matrix i32)
    (local $i i32) (local $poly i32)
    (call $ml_sample_vector (local.get $k) (local.get $r))
    (loop $rows
      (call $ml_matrix_row (local.get $k) (i32.add (local.get $pk) (i32.mul (local.get $k) (i32.const 384))) (local.get $i) (i32.const 1) (local.get $matrix))
      (call $ml_ntt (global.get $ml_acc) (i32.const 1))
      (call $ml_sample_noise (global.get $ml_poly) (local.get $r) (i32.add (local.get $i) (local.get $k)))
      (call $ml_add (global.get $ml_acc) (global.get $ml_acc) (global.get $ml_poly))
      (call $ml_encode (i32.add (local.get $ct) (i32.mul (local.get $i) (i32.shl (i32.add (local.get $k) (i32.const 7)) (i32.const 5))))
        (global.get $ml_acc) (i32.add (local.get $k) (i32.const 7)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $rows (i32.lt_u (local.get $i) (local.get $k))))
    (local.set $i (i32.const 0))
    (memory.fill (global.get $ml_acc) (i32.const 0) (i32.const 512))
    (loop $dot
      (if (local.get $matrix)
        (then (local.set $poly (i32.add (local.get $pk) (i32.shl (local.get $i) (i32.const 9)))))
        (else
          (local.set $poly (global.get $ml_poly))
          (call $ml_decode (local.get $poly) (i32.add (local.get $pk) (i32.mul (local.get $i) (i32.const 384))) (i32.const 12))))
      (call $ml_product (global.get $ml_acc) (local.get $poly)
        (i32.add (global.get $ml_vector) (i32.shl (local.get $i) (i32.const 9))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $dot (i32.lt_u (local.get $i) (local.get $k))))
    (call $ml_ntt (global.get $ml_acc) (i32.const 1))
    (call $ml_sample_noise (global.get $ml_poly) (local.get $r) (i32.mul (local.get $k) (i32.const 2)))
    (call $ml_add (global.get $ml_acc) (global.get $ml_acc) (global.get $ml_poly))
    (call $ml_decode (global.get $ml_poly) (local.get $m) (i32.const 1))
    (call $ml_add (global.get $ml_acc) (global.get $ml_acc) (global.get $ml_poly))
    (call $ml_encode (i32.add (local.get $ct) (i32.mul (local.get $k) (i32.shl (i32.add (local.get $k) (i32.const 7)) (i32.const 5)))) (global.get $ml_acc) (i32.add (local.get $k) (i32.const 1))))

  (func $ml_decrypt (param $k i32) (param $sk i32) (param $ct i32) (param $m i32) (param $matrix i32)
    (local $i i32) (local $poly i32) (local $diff v128)
    (memory.fill (global.get $ml_acc) (i32.const 0) (i32.const 512))
    (loop $dot
      (call $ml_decode (global.get $ml_poly) (i32.add (local.get $ct) (i32.mul (local.get $i) (i32.shl (i32.add (local.get $k) (i32.const 7)) (i32.const 5))))
        (i32.add (local.get $k) (i32.const 7)))
      (call $ml_ntt (global.get $ml_poly) (i32.const 0))
      (if (local.get $matrix)
        (then (local.set $poly (i32.add (local.get $sk) (i32.shl (local.get $i) (i32.const 9)))))
        (else
          (local.set $poly (global.get $ml_matrix))
          (call $ml_decode (local.get $poly) (i32.add (local.get $sk) (i32.mul (local.get $i) (i32.const 384))) (i32.const 12))))
      (call $ml_product (global.get $ml_acc) (global.get $ml_poly) (local.get $poly))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $dot (i32.lt_u (local.get $i) (local.get $k))))
    (call $ml_ntt (global.get $ml_acc) (i32.const 1))
    (call $ml_decode (global.get $ml_poly) (i32.add (local.get $ct) (i32.mul (local.get $k) (i32.shl (i32.add (local.get $k) (i32.const 7)) (i32.const 5)))) (i32.add (local.get $k) (i32.const 1)))
    (local.set $i (i32.const 0))
    (loop $subtract
      (local.set $diff (i16x8.sub
        (i16x8.add (v128.load (i32.add (global.get $ml_poly) (local.get $i)))
          (v128.const i16x8 3329 3329 3329 3329 3329 3329 3329 3329))
        (v128.load (i32.add (global.get $ml_acc) (local.get $i)))))
      (v128.store (i32.add (global.get $ml_poly) (local.get $i))
        (i16x8.min_u (local.get $diff) (i16x8.sub (local.get $diff) (v128.const i16x8 3329 3329 3329 3329 3329 3329 3329 3329))))
      (local.set $i (i32.add (local.get $i) (i32.const 16)))
      (br_if $subtract (i32.lt_u (local.get $i) (i32.const 512))))
    (call $ml_encode (local.get $m) (global.get $ml_poly) (i32.const 1)))

  (func $ml_api_encapsulate (param $k i32) (param $seed i32) (param $pk i32)
    (param $ct i32) (param $key i32) (result i32)
    (if (i32.eqz (call $ml_check_pk (local.get $k) (local.get $pk))) (then (return (i32.const 0))))
    (call $ml_init)
    (memory.copy (global.get $ml_message) (local.get $seed) (i32.const 32))
    (call $kem_sponge (i32.const 136) (i32.const 6) (local.get $pk) (i32.add (i32.mul (local.get $k) (i32.const 384)) (i32.const 32))
      (i32.add (global.get $ml_message) (i32.const 32)) (i32.const 32))
    (call $kem_sponge (i32.const 72) (i32.const 6) (global.get $ml_message) (i32.const 64)
      (global.get $ml_digest) (i32.const 64))
    (call $ml_encrypt (local.get $k) (local.get $pk) (local.get $seed)
      (i32.add (global.get $ml_digest) (i32.const 32)) (local.get $ct) (i32.const 0))
    (memory.copy (local.get $key) (global.get $ml_digest) (i32.const 32))
    (call $clear_polynomial_workspace (global.get $ml_io_base))
    (i32.const 1))

  (func $ml_check_sk (param $k i32) (param $sk i32) (result i32)
    (call $kem_sponge (i32.const 136) (i32.const 6) (i32.add (local.get $sk) (i32.mul (local.get $k) (i32.const 384))) (i32.add (i32.mul (local.get $k) (i32.const 384)) (i32.const 32))
      (global.get $ml_digest) (i32.const 32))
    (call $sig_equal (global.get $ml_digest) (i32.add (local.get $sk) (i32.add (i32.mul (local.get $k) (i32.const 768)) (i32.const 32))) (i32.const 32))
    (memory.fill (global.get $ml_digest) (i32.const 0) (i32.const 32))
    (call $sponge_clear_workspace))

  (func $ml_decapsulate (param $k i32)
    (param $ct i32) (param $sk i32) (param $key i32) (param $matrix i32) (result i32)
    (local $pk i32) (local $hash i32)
    (local.set $pk (i32.add (local.get $sk) (select
      (i32.mul (local.get $k) (i32.const 512))
      (i32.mul (local.get $k) (i32.const 384)) (local.get $matrix))))
    (local.set $hash (i32.add (local.get $sk) (select
      (i32.mul (local.get $k) (i32.const 1024))
      (i32.add (i32.mul (local.get $k) (i32.const 768)) (i32.const 32)) (local.get $matrix))))
    (call $ml_init)
    (call $ml_decrypt (local.get $k) (local.get $sk) (local.get $ct) (global.get $ml_message) (local.get $matrix))
    (memory.copy (i32.add (global.get $ml_message) (i32.const 32))
      (local.get $hash) (i32.const 32))
    (call $kem_sponge (i32.const 72) (i32.const 6) (global.get $ml_message) (i32.const 64)
      (global.get $ml_digest) (i32.const 64))
    (memory.copy (global.get $ml_reject) (i32.add (local.get $hash) (i32.const 32)) (i32.const 32))
    (memory.copy (i32.add (global.get $ml_reject) (i32.const 32)) (local.get $ct) (call $ml_ciphertext_bytes (local.get $k)))
    (call $sig_hash (global.get $ml_reject) (i32.add (call $ml_ciphertext_bytes (local.get $k)) (i32.const 32)) (global.get $ml_reject) (i32.const 32))
    (call $ml_encrypt (local.get $k) (local.get $pk) (global.get $ml_message)
      (i32.add (global.get $ml_digest) (i32.const 32)) (global.get $ml_trial) (local.get $matrix))
    (call $kem_select (local.get $key) (global.get $ml_digest) (global.get $ml_reject)
      (call $sig_equal (local.get $ct) (global.get $ml_trial) (call $ml_ciphertext_bytes (local.get $k))))
    (call $clear_polynomial_workspace (global.get $ml_io_base))
    (i32.const 1))

  (func $ml_api_decapsulate_prepared (param $k i32) (param $ct i32) (param $prepared i32) (param $key i32) (result i32)
    (call $ml_decapsulate (local.get $k) (local.get $ct) (local.get $prepared) (local.get $key)
      (i32.add (local.get $prepared) (i32.add (i32.mul (local.get $k) (i32.const 1024)) (i32.const 64)))))

  (func $ml_api_decapsulate (param $k i32) (param $ct i32) (param $sk i32) (param $key i32) (result i32)
    (if (i32.eqz (call $ml_check_sk (local.get $k) (local.get $sk))) (then (return (i32.const 0))))
    (call $ml_decapsulate (local.get $k) (local.get $ct) (local.get $sk) (local.get $key) (i32.const 0)))

  (func $ml_api_prepare_decapsulation (param $k i32) (param $sk i32) (param $prepared i32) (result i32)
    (local $i i32) (local $j i32) (local $matrix i32) (local $rho i32)
    (if (i32.eqz (call $ml_check_sk (local.get $k) (local.get $sk))) (then (return (i32.const 0))))
    ;; Preserve overlapping raw inputs using two adjacent scratch regions.
    ;; Together the rejection and trial regions hold one encoded key.
    (if (select
        (i32.lt_u (i32.sub (local.get $prepared) (local.get $sk)) (i32.add (i32.mul (local.get $k) (i32.const 768)) (i32.const 96)))
        (i32.lt_u (i32.sub (local.get $sk) (local.get $prepared)) (select (i32.const 7744) (i32.const 12352) (i32.eq (local.get $k) (i32.const 3))))
        (i32.ge_u (local.get $prepared) (local.get $sk)))
      (then
        (memory.copy (global.get $ml_reject) (local.get $sk) (i32.add (i32.mul (local.get $k) (i32.const 768)) (i32.const 96)))
        (local.set $sk (global.get $ml_reject))))
    (local.set $matrix (local.get $prepared))
    (local.set $rho (local.get $sk))
    (loop $decoded
      (call $ml_decode (local.get $matrix) (local.get $rho) (i32.const 12))
      (local.set $matrix (i32.add (local.get $matrix) (i32.const 512)))
      (local.set $rho (i32.add (local.get $rho) (i32.const 384)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $decoded (i32.lt_u (local.get $i) (i32.mul (local.get $k) (i32.const 2)))))
    (memory.copy (local.get $matrix) (i32.add (local.get $sk) (i32.add (i32.mul (local.get $k) (i32.const 768)) (i32.const 32))) (i32.const 64))
    (local.set $matrix (i32.add (local.get $matrix) (i32.const 64)))
    (local.set $i (i32.const 0))
    (loop $rows
      (local.set $j (i32.const 0))
      (loop $columns
        (call $ml_sample_ntt (local.get $rho) (local.get $i) (local.get $j) (local.get $matrix))
        (local.set $matrix (i32.add (local.get $matrix) (i32.const 512)))
        (local.set $j (i32.add (local.get $j) (i32.const 1)))
        (br_if $columns (i32.lt_u (local.get $j) (local.get $k))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $rows (i32.lt_u (local.get $i) (local.get $k))))
    (call $clear_polynomial_workspace (global.get $ml_io_base))
    (i32.const 1))

  (func (export "ml_kem_keygen") (param $seed i32) (param $pk i32) (param $sk i32) (result i32)
    (call $ml_api_keygen (i32.const 4) (local.get $seed) (local.get $pk) (local.get $sk)))

  (func (export "ml_kem_768_keygen") (param $seed i32) (param $pk i32) (param $sk i32) (result i32)
    (call $ml_api_keygen (i32.const 3) (local.get $seed) (local.get $pk) (local.get $sk)))

  (func (export "ml_kem_encapsulate") (param $seed i32) (param $pk i32) (param $ct i32) (param $key i32) (result i32)
    (call $ml_api_encapsulate (i32.const 4) (local.get $seed) (local.get $pk) (local.get $ct) (local.get $key)))

  (func (export "ml_kem_768_encapsulate") (param $seed i32) (param $pk i32) (param $ct i32) (param $key i32) (result i32)
    (call $ml_api_encapsulate (i32.const 3) (local.get $seed) (local.get $pk) (local.get $ct) (local.get $key)))

  (func (export "ml_kem_decapsulate_prepared") (param $ct i32) (param $prepared i32) (param $key i32) (result i32)
    (call $ml_api_decapsulate_prepared (i32.const 4) (local.get $ct) (local.get $prepared) (local.get $key)))

  (func (export "ml_kem_768_decapsulate_prepared") (param $ct i32) (param $prepared i32) (param $key i32) (result i32)
    (call $ml_api_decapsulate_prepared (i32.const 3) (local.get $ct) (local.get $prepared) (local.get $key)))

  (func (export "ml_kem_decapsulate") (param $ct i32) (param $sk i32) (param $key i32) (result i32)
    (call $ml_api_decapsulate (i32.const 4) (local.get $ct) (local.get $sk) (local.get $key)))

  (func (export "ml_kem_768_decapsulate") (param $ct i32) (param $sk i32) (param $key i32) (result i32)
    (call $ml_api_decapsulate (i32.const 3) (local.get $ct) (local.get $sk) (local.get $key)))

  (func (export "ml_kem_prepare_decapsulation") (param $sk i32) (param $prepared i32) (result i32)
    (call $ml_api_prepare_decapsulation (i32.const 4) (local.get $sk) (local.get $prepared)))

  (func (export "ml_kem_768_prepare_decapsulation") (param $sk i32) (param $prepared i32) (result i32)
    (call $ml_api_prepare_decapsulation (i32.const 3) (local.get $sk) (local.get $prepared)))
