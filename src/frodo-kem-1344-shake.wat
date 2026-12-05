  ;; Salted FrodoKEM-1344-SHAKE. Native matrix elements are little-endian u16.
  ;; Wasm i16x8 arithmetic supplies reduction modulo 2^16.
  (global $frodo_io_base (export "frodo_io_base") i32 (i32.const 131072))
  (global $frodo_frame i32 (i32.const 16384)) ;; pkh || mu || salt
  (global $frodo_g i32 (i32.const 16512)) ;; seedSE || k
  (global $frodo_input i32 (i32.const 16608)) ;; Noise domain or row index and seedA
  (global $frodo_a i32 (i32.const 16688)) ;; One streamed row of A
  (global $frodo_noise i32 (i32.const 19376)) ;; S^T or S', E or E', E''
  (global $frodo_e i32 (i32.const 40880))
  (global $frodo_e2 i32 (i32.const 62384))
  (global $frodo_matrix i32 (i32.const 62512)) ;; 1344 by 8
  (global $frodo_trial i32 (i32.const 84016))
  (global $frodo_final i32 (i32.const 105712)) ;; Ciphertext || selected key
  (global $frodo_a_right i32 (i32.const 127440)) ;; Second streamed row of A
  (global $frodo_input_right i32 (i32.const 130128))

  (func $frodo_sample (param $domain i32) (param $seed i32) (param $bytes i32)
    (local $p i32) (local $end i32) (local $raw i32) (local $r i32) (local $e i32) (local $mask i32)
    (i32.store8 (global.get $frodo_input) (local.get $domain))
    (memory.copy (i32.add (global.get $frodo_input) (i32.const 1)) (local.get $seed) (i32.const 64))
    (call $sig_hash (global.get $frodo_input) (i32.const 65) (global.get $frodo_noise) (local.get $bytes))
    (local.set $p (global.get $frodo_noise))
    (local.set $end (i32.add (local.get $p) (local.get $bytes)))
    (loop $samples
      (local.set $raw (i32.load16_u (local.get $p)))
      (local.set $r (i32.shr_u (local.get $raw) (i32.const 1)))
      (local.set $e (i32.add
        (i32.add (i32.gt_u (local.get $r) (i32.const 9142)) (i32.gt_u (local.get $r) (i32.const 23462)))
        (i32.add
          (i32.add (i32.gt_u (local.get $r) (i32.const 30338)) (i32.gt_u (local.get $r) (i32.const 32361)))
          (i32.add (i32.gt_u (local.get $r) (i32.const 32725)) (i32.gt_u (local.get $r) (i32.const 32765))))))
      (local.set $mask (i32.sub (i32.const 0) (i32.and (local.get $raw) (i32.const 1))))
      (i32.store16 (local.get $p) (i32.sub (i32.xor (local.get $e) (local.get $mask)) (local.get $mask)))
      (local.set $p (i32.add (local.get $p) (i32.const 2)))
      (br_if $samples (i32.lt_u (local.get $p) (local.get $end)))))

  (func $frodo_matrix_seed (param $seed i32)
    (memory.copy (i32.add (global.get $frodo_input) (i32.const 2)) (local.get $seed) (i32.const 16))
    (memory.copy (i32.add (global.get $frodo_input_right) (i32.const 2)) (local.get $seed) (i32.const 16)))

  (func $frodo_rows (param $i i32)
    (i32.store16 (global.get $frodo_input) (local.get $i))
    (i32.store16 (global.get $frodo_input_right) (i32.add (local.get $i) (i32.const 1)))
    (call $shake_pair (i32.const 168) (i32.const 18)
      (global.get $frodo_input) (global.get $frodo_input_right) (i32.const 2688)
      (global.get $frodo_a) (global.get $frodo_a_right)))

  (func $frodo_transpose_s (param $s i32)
    (local $i i32) (local $j i32) (local $out i32)
    (local.set $out (global.get $frodo_matrix))
    (loop $rows
      (local.set $j (i32.const 0))
      (loop $columns
        (i32.store16 (local.get $out) (i32.load16_u (i32.add (local.get $s)
          (i32.add (local.get $i) (i32.mul (local.get $j) (i32.const 2688))))))
        (local.set $out (i32.add (local.get $out) (i32.const 2)))
        (local.set $j (i32.add (local.get $j) (i32.const 1)))
        (br_if $columns (i32.lt_u (local.get $j) (i32.const 8))))
      (local.set $i (i32.add (local.get $i) (i32.const 2)))
      (br_if $rows (i32.lt_u (local.get $i) (i32.const 2688)))))

  ;; Dot one row of length 1344 with a 1344 by 8 matrix, plus the initial error.
  (func $frodo_dot (param $row i32) (param $initial v128) (result v128)
    (local $p i32) (local $v v128)
    (local.set $p (global.get $frodo_matrix))
    (local.set $v (local.get $initial))
    (loop $terms
      (local.set $v (i16x8.add (local.get $v) (i16x8.mul
        (i16x8.splat (i32.load16_u (local.get $row))) (v128.load (local.get $p)))))
      (local.set $row (i32.add (local.get $row) (i32.const 2)))
      (local.set $p (i32.add (local.get $p) (i32.const 16)))
      (br_if $terms (i32.lt_u (local.get $p) (i32.add (global.get $frodo_matrix) (i32.const 21504)))))
    (local.get $v))

  ;; Multiply two A rows by S while loading each vector of S once.
  (func $frodo_dot_pair (param $left i32) (param $right i32)
    (param $sum_left v128) (param $sum_right v128) (result v128 v128)
    (local $p i32) (local $coefficients v128)
    (local.set $p (global.get $frodo_matrix))
    (loop $terms
      (local.set $coefficients (v128.load (local.get $p)))
      (local.set $sum_left (i16x8.add (local.get $sum_left) (i16x8.mul
        (v128.load16_splat (local.get $left)) (local.get $coefficients))))
      (local.set $sum_right (i16x8.add (local.get $sum_right) (i16x8.mul
        (v128.load16_splat (local.get $right)) (local.get $coefficients))))
      (local.set $left (i32.add (local.get $left) (i32.const 2)))
      (local.set $right (i32.add (local.get $right) (i32.const 2)))
      (local.set $p (i32.add (local.get $p) (i32.const 16)))
      (br_if $terms (i32.lt_u (local.get $p) (i32.add (global.get $frodo_matrix) (i32.const 21504)))))
    (local.get $sum_left)
    (local.get $sum_right))

  (func $frodo_swap (param $v v128) (result v128)
    (i8x16.shuffle 1 0 3 2 5 4 7 6 9 8 11 10 13 12 15 14 (local.get $v) (local.get $v)))

  (func $frodo_pack (param $out i32) (param $in i32) (param $bytes i32)
    (local $end i32)
    (local.set $end (i32.add (local.get $in) (local.get $bytes)))
    (loop $lanes
      (v128.store (local.get $out) (call $frodo_swap (v128.load (local.get $in))))
      (local.set $in (i32.add (local.get $in) (i32.const 16)))
      (local.set $out (i32.add (local.get $out) (i32.const 16)))
      (br_if $lanes (i32.lt_u (local.get $in) (local.get $end)))))

  (func (export "frodo_keygen") (param $seed i32) (param $pk i32) (param $sk i32) (result i32)
    (local $i i32) (local $offset i32)
    (local $left v128) (local $right v128)
    (call $sig_hash (i32.add (local.get $seed) (i32.const 96)) (i32.const 16) (local.get $pk) (i32.const 16))
    (call $frodo_sample (i32.const 95) (i32.add (local.get $seed) (i32.const 32)) (i32.const 43008))
    (call $frodo_transpose_s (global.get $frodo_noise))
    (call $frodo_matrix_seed (local.get $pk))
    (loop $rows
      (call $frodo_rows (local.get $i))
      (local.set $offset (i32.shl (local.get $i) (i32.const 4)))
      (call $frodo_dot_pair (global.get $frodo_a) (global.get $frodo_a_right)
        (v128.load (i32.add (global.get $frodo_e) (local.get $offset)))
        (v128.load offset=16 (i32.add (global.get $frodo_e) (local.get $offset))))
      (local.set $right)
      (local.set $left)
      (v128.store offset=16 (i32.add (local.get $pk) (local.get $offset))
        (call $frodo_swap (local.get $left)))
      (v128.store offset=32 (i32.add (local.get $pk) (local.get $offset))
        (call $frodo_swap (local.get $right)))
      (local.set $i (i32.add (local.get $i) (i32.const 2)))
      (br_if $rows (i32.lt_u (local.get $i) (i32.const 1344))))
    (memory.copy (local.get $sk) (local.get $seed) (i32.const 32))
    (memory.copy (i32.add (local.get $sk) (i32.const 32)) (local.get $pk) (i32.const 21520))
    (memory.copy (i32.add (local.get $sk) (i32.const 21552)) (global.get $frodo_noise) (i32.const 21504))
    (call $sig_hash (local.get $pk) (i32.const 21520) (i32.add (local.get $sk) (i32.const 43056)) (i32.const 32))
    (call $keccak_clear_pair_scratch)
    (call $clear_polynomial_workspace (global.get $frodo_io_base))
    (i32.const 1))

  ;; Accumulate both A rows into two adjacent output vectors before storing.
  ;; The load offsets use the fixed addresses of $frodo_a and $frodo_a_right.
  (func $frodo_add_a_pair (param $i i32)
    (local $s i32) (local $out i32) (local $column i32) (local $row i32)
    (local $left v128) (local $right v128)
    (local.set $s (i32.add (global.get $frodo_noise) (i32.shl (local.get $i) (i32.const 1))))
    (local.set $out (global.get $frodo_e))
    (loop $rows
      (local.set $left (v128.load16_splat (local.get $s)))
      (local.set $right (v128.load16_splat offset=2 (local.get $s)))
      (local.set $column (i32.const 0))
      (loop $columns
        (v128.store offset=0 (local.get $out)
          (i16x8.add (v128.load offset=0 (local.get $out))
            (i16x8.add
              (i16x8.mul (local.get $left) (v128.load offset=16688 (local.get $column)))
              (i16x8.mul (local.get $right) (v128.load offset=127440 (local.get $column))))))
        (v128.store offset=16 (local.get $out)
          (i16x8.add (v128.load offset=16 (local.get $out))
            (i16x8.add
              (i16x8.mul (local.get $left) (v128.load offset=16704 (local.get $column)))
              (i16x8.mul (local.get $right) (v128.load offset=127456 (local.get $column))))))
        (local.set $out (i32.add (local.get $out) (i32.const 32)))
        (local.set $column (i32.add (local.get $column) (i32.const 32)))
        (br_if $columns (i32.lt_u (local.get $column) (i32.const 2688))))
      (local.set $s (i32.add (local.get $s) (i32.const 2688)))
      (local.set $row (i32.add (local.get $row) (i32.const 1)))
      (br_if $rows (i32.lt_u (local.get $row) (i32.const 8)))))

  (func $frodo_encrypt (param $pk i32) (param $ct i32)
    (local $i i32) (local $s i32) (local $e i32) (local $mu i32) (local $c i32)
    (local $word i32) (local $encoded v128)
    (call $sig_hash (global.get $frodo_frame) (i32.const 128) (global.get $frodo_g) (i32.const 96))
    (call $frodo_sample (i32.const 150) (global.get $frodo_g) (i32.const 43136))
    (call $frodo_matrix_seed (local.get $pk))
    (loop $a_rows
      (call $frodo_rows (local.get $i))
      (call $frodo_add_a_pair (local.get $i))
      (local.set $i (i32.add (local.get $i) (i32.const 2)))
      (br_if $a_rows (i32.lt_u (local.get $i) (i32.const 1344))))
    (call $frodo_pack (local.get $ct) (global.get $frodo_e) (i32.const 21504))
    (call $frodo_pack (global.get $frodo_matrix) (i32.add (local.get $pk) (i32.const 16)) (i32.const 21504))
    (local.set $s (global.get $frodo_noise))
    (local.set $e (global.get $frodo_e2))
    (local.set $mu (i32.add (global.get $frodo_frame) (i32.const 32)))
    (local.set $c (i32.add (local.get $ct) (i32.const 21504)))
    (loop $small_rows
      ;; Each row encodes eight nibbles from one little-endian word.
      (local.set $word (i32.load (local.get $mu)))
      (local.set $encoded (i16x8.shl
        (i16x8.replace_lane 7
          (i16x8.replace_lane 6
            (i16x8.replace_lane 5
              (i16x8.replace_lane 4
                (i16x8.replace_lane 3
                  (i16x8.replace_lane 2
                    (i16x8.replace_lane 1 (i16x8.splat (local.get $word))
                      (i32.shr_u (local.get $word) (i32.const 4)))
                    (i32.shr_u (local.get $word) (i32.const 8)))
                  (i32.shr_u (local.get $word) (i32.const 12)))
                (i32.shr_u (local.get $word) (i32.const 16)))
              (i32.shr_u (local.get $word) (i32.const 20)))
            (i32.shr_u (local.get $word) (i32.const 24)))
          (i32.shr_u (local.get $word) (i32.const 28))) (i32.const 12)))
      (v128.store (local.get $c)
        (call $frodo_swap (i16x8.add (local.get $encoded) (call $frodo_dot (local.get $s) (v128.load (local.get $e))))))
      (local.set $s (i32.add (local.get $s) (i32.const 2688)))
      (local.set $e (i32.add (local.get $e) (i32.const 16)))
      (local.set $mu (i32.add (local.get $mu) (i32.const 4)))
      (local.set $c (i32.add (local.get $c) (i32.const 16)))
      (br_if $small_rows (i32.lt_u (local.get $c) (i32.add (local.get $ct) (i32.const 21632)))))
    (memory.copy (local.get $c) (i32.add (global.get $frodo_frame) (i32.const 64)) (i32.const 64)))

  (func $frodo_decrypt (param $ct i32) (param $sk i32)
    (local $bp i32) (local $c i32) (local $mu i32) (local $w v128)
    (call $frodo_transpose_s (i32.add (local.get $sk) (i32.const 21552)))
    (call $frodo_pack (global.get $frodo_noise) (local.get $ct) (i32.const 21504))
    (local.set $bp (global.get $frodo_noise))
    (local.set $c (i32.add (local.get $ct) (i32.const 21504)))
    (local.set $mu (i32.add (global.get $frodo_frame) (i32.const 32)))
    (loop $rows
      (local.set $w (i16x8.shr_u (i16x8.add (i16x8.splat (i32.const 2048))
        (i16x8.sub (call $frodo_swap (v128.load (local.get $c)))
          (call $frodo_dot (local.get $bp) (v128.const i32x4 0 0 0 0)))) (i32.const 12)))
      (i32.store (local.get $mu) (i32.or
        (i32.or (i16x8.extract_lane_u 0 (local.get $w)) (i32.shl (i16x8.extract_lane_u 1 (local.get $w)) (i32.const 4)))
        (i32.or
          (i32.or (i32.shl (i16x8.extract_lane_u 2 (local.get $w)) (i32.const 8))
            (i32.shl (i16x8.extract_lane_u 3 (local.get $w)) (i32.const 12)))
          (i32.or
            (i32.or (i32.shl (i16x8.extract_lane_u 4 (local.get $w)) (i32.const 16))
              (i32.shl (i16x8.extract_lane_u 5 (local.get $w)) (i32.const 20)))
            (i32.or (i32.shl (i16x8.extract_lane_u 6 (local.get $w)) (i32.const 24))
              (i32.shl (i16x8.extract_lane_u 7 (local.get $w)) (i32.const 28)))))))
      (local.set $mu (i32.add (local.get $mu) (i32.const 4)))
      (local.set $bp (i32.add (local.get $bp) (i32.const 2688)))
      (local.set $c (i32.add (local.get $c) (i32.const 16)))
      (br_if $rows (i32.lt_u (local.get $c) (i32.add (local.get $ct) (i32.const 21632))))))

  (func (export "frodo_encapsulate") (param $seed i32) (param $pk i32)
    (param $ct i32) (param $key i32) (result i32)
    (call $sig_hash (local.get $pk) (i32.const 21520) (global.get $frodo_frame) (i32.const 32))
    (memory.copy (i32.add (global.get $frodo_frame) (i32.const 32)) (local.get $seed) (i32.const 96))
    (call $frodo_encrypt (local.get $pk) (local.get $ct))
    (memory.copy (global.get $frodo_final) (local.get $ct) (i32.const 21696))
    (memory.copy (i32.add (global.get $frodo_final) (i32.const 21696))
      (i32.add (global.get $frodo_g) (i32.const 64)) (i32.const 32))
    (call $sig_hash (global.get $frodo_final) (i32.const 21728) (local.get $key) (i32.const 32))
    (call $keccak_clear_pair_scratch)
    (call $clear_polynomial_workspace (global.get $frodo_io_base))
    (i32.const 1))

  (func (export "frodo_decapsulate") (param $ct i32) (param $sk i32) (param $key i32) (result i32)
    (call $frodo_decrypt (local.get $ct) (local.get $sk))
    (memory.copy (global.get $frodo_frame) (i32.add (local.get $sk) (i32.const 43056)) (i32.const 32))
    (memory.copy (i32.add (global.get $frodo_frame) (i32.const 64))
      (i32.add (local.get $ct) (i32.const 21632)) (i32.const 64))
    (call $frodo_encrypt (i32.add (local.get $sk) (i32.const 32)) (global.get $frodo_trial))
    (memory.copy (global.get $frodo_final) (local.get $ct) (i32.const 21696))
    (call $kem_select (i32.add (global.get $frodo_final) (i32.const 21696))
      (i32.add (global.get $frodo_g) (i32.const 64)) (local.get $sk)
      (call $sig_equal (local.get $ct) (global.get $frodo_trial) (i32.const 21696)))
    (call $sig_hash (global.get $frodo_final) (i32.const 21728) (local.get $key) (i32.const 32))
    (call $keccak_clear_pair_scratch)
    (call $clear_polynomial_workspace (global.get $frodo_io_base))
    (i32.const 1))
