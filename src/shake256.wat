(module $shake256
  (memory (export "memory") 1)
  (global (export "io_base") i32 (i32.const 1024))

  ;; Scalar A uses [0, 200). The two-state permutation uses [0, 400).
  ;; Both are in x + 5*y lane order. The final scalar block uses [416, 552).
  (global $a i32 (i32.const 0))
  (global $block i32 (i32.const 416))
  (global $workspace_bytes i32 (i32.const 552))
  (global $rate_bytes i32 (i32.const 136))
  (global $rate_bits i32 (i32.const 1088))

  ;; FIPS 202 iota constants, stored as 24 little-endian u64 values.
  (global $round_constants i32 (i32.const 768))
  (data (i32.const 768)
    "\01\00\00\00\00\00\00\00\82\80\00\00\00\00\00\00\8a\80\00\00\00\00\00\80\00\80\00\80\00\00\00\80"
    "\8b\80\00\00\00\00\00\00\01\00\00\80\00\00\00\00\81\80\00\80\00\00\00\80\09\80\00\00\00\00\00\80"
    "\8a\00\00\00\00\00\00\00\88\00\00\00\00\00\00\00\09\80\00\80\00\00\00\00\0a\00\00\80\00\00\00\00"
    "\8b\80\00\80\00\00\00\00\8b\00\00\00\00\00\00\80\89\80\00\00\00\00\00\80\03\80\00\00\00\00\00\80"
    "\02\80\00\00\00\00\00\80\80\00\00\00\00\00\00\80\0a\80\00\00\00\00\00\00\0a\00\00\80\00\00\00\80"
    "\81\80\00\80\00\00\00\80\80\80\00\00\00\00\00\80\01\00\00\80\00\00\00\00\08\80\00\80\00\00\00\80")

  ;; The state stays in locals for all 24 rounds. The lane schedules are unrolled,
  ;; and linear memory holds the round constants and the state between permutations.
  (func $keccak_p1600_24
    (local $a0 i64) (local $a1 i64) (local $a2 i64) (local $a3 i64) (local $a4 i64)
    (local $a5 i64) (local $a6 i64) (local $a7 i64) (local $a8 i64) (local $a9 i64)
    (local $a10 i64) (local $a11 i64) (local $a12 i64) (local $a13 i64) (local $a14 i64)
    (local $a15 i64) (local $a16 i64) (local $a17 i64) (local $a18 i64) (local $a19 i64)
    (local $a20 i64) (local $a21 i64) (local $a22 i64) (local $a23 i64) (local $a24 i64)
    (local $b0 i64) (local $b1 i64) (local $b2 i64) (local $b3 i64) (local $b4 i64)
    (local $b5 i64) (local $b6 i64) (local $b7 i64) (local $b8 i64) (local $b9 i64)
    (local $b10 i64) (local $b11 i64) (local $b12 i64) (local $b13 i64) (local $b14 i64)
    (local $b15 i64) (local $b16 i64) (local $b17 i64) (local $b18 i64) (local $b19 i64)
    (local $b20 i64) (local $b21 i64) (local $b22 i64) (local $b23 i64) (local $b24 i64)
    (local $c0 i64) (local $c1 i64) (local $c2 i64) (local $c3 i64) (local $c4 i64)
    (local $d0 i64) (local $d1 i64) (local $d2 i64) (local $d3 i64) (local $d4 i64)
    (local $offset i32)
    (local.set $a0 (i64.load offset=0 (global.get $a)))
    (local.set $a1 (i64.load offset=8 (global.get $a)))
    (local.set $a2 (i64.load offset=16 (global.get $a)))
    (local.set $a3 (i64.load offset=24 (global.get $a)))
    (local.set $a4 (i64.load offset=32 (global.get $a)))
    (local.set $a5 (i64.load offset=40 (global.get $a)))
    (local.set $a6 (i64.load offset=48 (global.get $a)))
    (local.set $a7 (i64.load offset=56 (global.get $a)))
    (local.set $a8 (i64.load offset=64 (global.get $a)))
    (local.set $a9 (i64.load offset=72 (global.get $a)))
    (local.set $a10 (i64.load offset=80 (global.get $a)))
    (local.set $a11 (i64.load offset=88 (global.get $a)))
    (local.set $a12 (i64.load offset=96 (global.get $a)))
    (local.set $a13 (i64.load offset=104 (global.get $a)))
    (local.set $a14 (i64.load offset=112 (global.get $a)))
    (local.set $a15 (i64.load offset=120 (global.get $a)))
    (local.set $a16 (i64.load offset=128 (global.get $a)))
    (local.set $a17 (i64.load offset=136 (global.get $a)))
    (local.set $a18 (i64.load offset=144 (global.get $a)))
    (local.set $a19 (i64.load offset=152 (global.get $a)))
    (local.set $a20 (i64.load offset=160 (global.get $a)))
    (local.set $a21 (i64.load offset=168 (global.get $a)))
    (local.set $a22 (i64.load offset=176 (global.get $a)))
    (local.set $a23 (i64.load offset=184 (global.get $a)))
    (local.set $a24 (i64.load offset=192 (global.get $a)))

    (loop $round
      ;; Theta: column parities and corrections.
      (local.set $c0
        (i64.xor (i64.xor (i64.xor (i64.xor (local.get $a0) (local.get $a5)) (local.get $a10)) (local.get $a15)) (local.get $a20)))
      (local.set $c1
        (i64.xor (i64.xor (i64.xor (i64.xor (local.get $a1) (local.get $a6)) (local.get $a11)) (local.get $a16)) (local.get $a21)))
      (local.set $c2
        (i64.xor (i64.xor (i64.xor (i64.xor (local.get $a2) (local.get $a7)) (local.get $a12)) (local.get $a17)) (local.get $a22)))
      (local.set $c3
        (i64.xor (i64.xor (i64.xor (i64.xor (local.get $a3) (local.get $a8)) (local.get $a13)) (local.get $a18)) (local.get $a23)))
      (local.set $c4
        (i64.xor (i64.xor (i64.xor (i64.xor (local.get $a4) (local.get $a9)) (local.get $a14)) (local.get $a19)) (local.get $a24)))
      (local.set $d0 (i64.xor (local.get $c4) (i64.rotl (local.get $c1) (i64.const 1))))
      (local.set $d1 (i64.xor (local.get $c0) (i64.rotl (local.get $c2) (i64.const 1))))
      (local.set $d2 (i64.xor (local.get $c1) (i64.rotl (local.get $c3) (i64.const 1))))
      (local.set $d3 (i64.xor (local.get $c2) (i64.rotl (local.get $c4) (i64.const 1))))
      (local.set $d4 (i64.xor (local.get $c3) (i64.rotl (local.get $c0) (i64.const 1))))

      ;; Apply the theta correction, rotate, and place the lane at its pi destination.
      (local.set $b0 (i64.xor (local.get $a0) (local.get $d0)))
      (local.set $b10 (i64.rotl (i64.xor (local.get $a1) (local.get $d1)) (i64.const 1)))
      (local.set $b20 (i64.rotl (i64.xor (local.get $a2) (local.get $d2)) (i64.const 62)))
      (local.set $b5 (i64.rotl (i64.xor (local.get $a3) (local.get $d3)) (i64.const 28)))
      (local.set $b15 (i64.rotl (i64.xor (local.get $a4) (local.get $d4)) (i64.const 27)))
      (local.set $b16 (i64.rotl (i64.xor (local.get $a5) (local.get $d0)) (i64.const 36)))
      (local.set $b1 (i64.rotl (i64.xor (local.get $a6) (local.get $d1)) (i64.const 44)))
      (local.set $b11 (i64.rotl (i64.xor (local.get $a7) (local.get $d2)) (i64.const 6)))
      (local.set $b21 (i64.rotl (i64.xor (local.get $a8) (local.get $d3)) (i64.const 55)))
      (local.set $b6 (i64.rotl (i64.xor (local.get $a9) (local.get $d4)) (i64.const 20)))
      (local.set $b7 (i64.rotl (i64.xor (local.get $a10) (local.get $d0)) (i64.const 3)))
      (local.set $b17 (i64.rotl (i64.xor (local.get $a11) (local.get $d1)) (i64.const 10)))
      (local.set $b2 (i64.rotl (i64.xor (local.get $a12) (local.get $d2)) (i64.const 43)))
      (local.set $b12 (i64.rotl (i64.xor (local.get $a13) (local.get $d3)) (i64.const 25)))
      (local.set $b22 (i64.rotl (i64.xor (local.get $a14) (local.get $d4)) (i64.const 39)))
      (local.set $b23 (i64.rotl (i64.xor (local.get $a15) (local.get $d0)) (i64.const 41)))
      (local.set $b8 (i64.rotl (i64.xor (local.get $a16) (local.get $d1)) (i64.const 45)))
      (local.set $b18 (i64.rotl (i64.xor (local.get $a17) (local.get $d2)) (i64.const 15)))
      (local.set $b3 (i64.rotl (i64.xor (local.get $a18) (local.get $d3)) (i64.const 21)))
      (local.set $b13 (i64.rotl (i64.xor (local.get $a19) (local.get $d4)) (i64.const 8)))
      (local.set $b14 (i64.rotl (i64.xor (local.get $a20) (local.get $d0)) (i64.const 18)))
      (local.set $b24 (i64.rotl (i64.xor (local.get $a21) (local.get $d1)) (i64.const 2)))
      (local.set $b9 (i64.rotl (i64.xor (local.get $a22) (local.get $d2)) (i64.const 61)))
      (local.set $b19 (i64.rotl (i64.xor (local.get $a23) (local.get $d3)) (i64.const 56)))
      (local.set $b4 (i64.rotl (i64.xor (local.get $a24) (local.get $d4)) (i64.const 14)))

      ;; Chi: compute each row from its unmodified B lanes.
      (local.set $a0 (i64.xor (local.get $b0) (i64.and (i64.xor (local.get $b1) (i64.const -1)) (local.get $b2))))
      (local.set $a1 (i64.xor (local.get $b1) (i64.and (i64.xor (local.get $b2) (i64.const -1)) (local.get $b3))))
      (local.set $a2 (i64.xor (local.get $b2) (i64.and (i64.xor (local.get $b3) (i64.const -1)) (local.get $b4))))
      (local.set $a3 (i64.xor (local.get $b3) (i64.and (i64.xor (local.get $b4) (i64.const -1)) (local.get $b0))))
      (local.set $a4 (i64.xor (local.get $b4) (i64.and (i64.xor (local.get $b0) (i64.const -1)) (local.get $b1))))
      (local.set $a5 (i64.xor (local.get $b5) (i64.and (i64.xor (local.get $b6) (i64.const -1)) (local.get $b7))))
      (local.set $a6 (i64.xor (local.get $b6) (i64.and (i64.xor (local.get $b7) (i64.const -1)) (local.get $b8))))
      (local.set $a7 (i64.xor (local.get $b7) (i64.and (i64.xor (local.get $b8) (i64.const -1)) (local.get $b9))))
      (local.set $a8 (i64.xor (local.get $b8) (i64.and (i64.xor (local.get $b9) (i64.const -1)) (local.get $b5))))
      (local.set $a9 (i64.xor (local.get $b9) (i64.and (i64.xor (local.get $b5) (i64.const -1)) (local.get $b6))))
      (local.set $a10 (i64.xor (local.get $b10) (i64.and (i64.xor (local.get $b11) (i64.const -1)) (local.get $b12))))
      (local.set $a11 (i64.xor (local.get $b11) (i64.and (i64.xor (local.get $b12) (i64.const -1)) (local.get $b13))))
      (local.set $a12 (i64.xor (local.get $b12) (i64.and (i64.xor (local.get $b13) (i64.const -1)) (local.get $b14))))
      (local.set $a13 (i64.xor (local.get $b13) (i64.and (i64.xor (local.get $b14) (i64.const -1)) (local.get $b10))))
      (local.set $a14 (i64.xor (local.get $b14) (i64.and (i64.xor (local.get $b10) (i64.const -1)) (local.get $b11))))
      (local.set $a15 (i64.xor (local.get $b15) (i64.and (i64.xor (local.get $b16) (i64.const -1)) (local.get $b17))))
      (local.set $a16 (i64.xor (local.get $b16) (i64.and (i64.xor (local.get $b17) (i64.const -1)) (local.get $b18))))
      (local.set $a17 (i64.xor (local.get $b17) (i64.and (i64.xor (local.get $b18) (i64.const -1)) (local.get $b19))))
      (local.set $a18 (i64.xor (local.get $b18) (i64.and (i64.xor (local.get $b19) (i64.const -1)) (local.get $b15))))
      (local.set $a19 (i64.xor (local.get $b19) (i64.and (i64.xor (local.get $b15) (i64.const -1)) (local.get $b16))))
      (local.set $a20 (i64.xor (local.get $b20) (i64.and (i64.xor (local.get $b21) (i64.const -1)) (local.get $b22))))
      (local.set $a21 (i64.xor (local.get $b21) (i64.and (i64.xor (local.get $b22) (i64.const -1)) (local.get $b23))))
      (local.set $a22 (i64.xor (local.get $b22) (i64.and (i64.xor (local.get $b23) (i64.const -1)) (local.get $b24))))
      (local.set $a23 (i64.xor (local.get $b23) (i64.and (i64.xor (local.get $b24) (i64.const -1)) (local.get $b20))))
      (local.set $a24 (i64.xor (local.get $b24) (i64.and (i64.xor (local.get $b20) (i64.const -1)) (local.get $b21))))

      ;; Iota: apply the round constant to the first lane of each state.
      (local.set $a0 (i64.xor (local.get $a0) (i64.load (i32.add (global.get $round_constants) (local.get $offset)))))
      (local.set $offset (i32.add (local.get $offset) (i32.const 8)))
      (br_if $round (i32.lt_u (local.get $offset) (i32.const 192))))

    (i64.store offset=0 (global.get $a) (local.get $a0))
    (i64.store offset=8 (global.get $a) (local.get $a1))
    (i64.store offset=16 (global.get $a) (local.get $a2))
    (i64.store offset=24 (global.get $a) (local.get $a3))
    (i64.store offset=32 (global.get $a) (local.get $a4))
    (i64.store offset=40 (global.get $a) (local.get $a5))
    (i64.store offset=48 (global.get $a) (local.get $a6))
    (i64.store offset=56 (global.get $a) (local.get $a7))
    (i64.store offset=64 (global.get $a) (local.get $a8))
    (i64.store offset=72 (global.get $a) (local.get $a9))
    (i64.store offset=80 (global.get $a) (local.get $a10))
    (i64.store offset=88 (global.get $a) (local.get $a11))
    (i64.store offset=96 (global.get $a) (local.get $a12))
    (i64.store offset=104 (global.get $a) (local.get $a13))
    (i64.store offset=112 (global.get $a) (local.get $a14))
    (i64.store offset=120 (global.get $a) (local.get $a15))
    (i64.store offset=128 (global.get $a) (local.get $a16))
    (i64.store offset=136 (global.get $a) (local.get $a17))
    (i64.store offset=144 (global.get $a) (local.get $a18))
    (i64.store offset=152 (global.get $a) (local.get $a19))
    (i64.store offset=160 (global.get $a) (local.get $a20))
    (i64.store offset=168 (global.get $a) (local.get $a21))
    (i64.store offset=176 (global.get $a) (local.get $a22))
    (i64.store offset=184 (global.get $a) (local.get $a23))
    (i64.store offset=192 (global.get $a) (local.get $a24))
  )

  ;; A full 136-byte rate block uses eight SIMD XORs and a final i64 XOR.
  ;; The source can be byte-aligned, including at the end of linear memory.
  (func $absorb_block (param $src i32)
    (v128.store (global.get $a)
      (v128.xor (v128.load (global.get $a)) (v128.load align=1 (local.get $src))))
    (v128.store offset=16 (global.get $a)
      (v128.xor (v128.load offset=16 (global.get $a)) (v128.load offset=16 align=1 (local.get $src))))
    (v128.store offset=32 (global.get $a)
      (v128.xor (v128.load offset=32 (global.get $a)) (v128.load offset=32 align=1 (local.get $src))))
    (v128.store offset=48 (global.get $a)
      (v128.xor (v128.load offset=48 (global.get $a)) (v128.load offset=48 align=1 (local.get $src))))
    (v128.store offset=64 (global.get $a)
      (v128.xor (v128.load offset=64 (global.get $a)) (v128.load offset=64 align=1 (local.get $src))))
    (v128.store offset=80 (global.get $a)
      (v128.xor (v128.load offset=80 (global.get $a)) (v128.load offset=80 align=1 (local.get $src))))
    (v128.store offset=96 (global.get $a)
      (v128.xor (v128.load offset=96 (global.get $a)) (v128.load offset=96 align=1 (local.get $src))))
    (v128.store offset=112 (global.get $a)
      (v128.xor (v128.load offset=112 (global.get $a)) (v128.load offset=112 align=1 (local.get $src))))
    (i64.store offset=128 (global.get $a)
      (i64.xor (i64.load offset=128 (global.get $a)) (i64.load offset=128 align=1 (local.get $src))))
    (call $keccak_p1600_24))

  ;; FIPS 202 §§4–6.2. The buffer has already been zeroed by the caller.
  (func $absorb_final (param $src i32) (param $bits i32)
    (local $bytes i32) (local $tail_bits i32) (local $pad_at i32) (local $suffix i32)
    (local.set $bytes (i32.shr_u (local.get $bits) (i32.const 3)))
    (local.set $tail_bits (i32.and (local.get $bits) (i32.const 7)))
    (local.set $pad_at (i32.add (global.get $block) (local.get $bytes)))
    ;; Packed LSB first, 0x1f contains SHAKE's four suffix bits and pad10*1's first 1.
    (local.set $suffix (i32.shl (i32.const 0x1f) (local.get $tail_bits)))
    (memory.copy (global.get $block) (local.get $src) (local.get $bytes))
    (if (local.get $tail_bits)
      (then
        (local.set $suffix
          (i32.or (local.get $suffix)
            (i32.and
              (i32.load8_u (i32.add (local.get $src) (local.get $bytes)))
              (i32.sub (i32.shl (i32.const 1) (local.get $tail_bits)) (i32.const 1)))))))
    (i32.store8 (local.get $pad_at) (local.get $suffix))

    (if (i32.lt_u (local.get $bytes) (i32.const 135))
      (then
        (i32.store8 offset=1 (local.get $pad_at) (i32.shr_u (local.get $suffix) (i32.const 8))))
      (else
        ;; If the first padding 1 hits or passes the block's last bit,
        ;; put the final 1 in a fresh block and carry any suffix bits over.
        (if (i32.ge_u (local.get $tail_bits) (i32.const 3))
          (then
            (call $absorb_block (global.get $block))
            (memory.fill (global.get $block) (i32.const 0) (global.get $rate_bytes))
            (i32.store8 (global.get $block) (i32.shr_u (local.get $suffix) (i32.const 8)))))))
    (i32.store8 offset=135 (global.get $block)
      (i32.or (i32.load8_u offset=135 (global.get $block)) (i32.const 0x80)))
    (call $absorb_block (global.get $block)))

  (func $squeeze (param $dst i32) (param $bits i32)
    (local $bytes i32) (local $tail_bits i32) (local $last i32)
    (block $last_block
      (loop $full_blocks
        (br_if $last_block (i32.le_u (local.get $bits) (global.get $rate_bits)))
        (memory.copy (local.get $dst) (global.get $a) (global.get $rate_bytes))
        (local.set $dst (i32.add (local.get $dst) (global.get $rate_bytes)))
        (local.set $bits (i32.sub (local.get $bits) (global.get $rate_bits)))
        (call $keccak_p1600_24)
        (br $full_blocks)))

    ;; The remaining length is at most one rate block, so adding 7 is safe.
    (local.set $bytes (i32.shr_u (i32.add (local.get $bits) (i32.const 7)) (i32.const 3)))
    (local.set $tail_bits (i32.and (local.get $bits) (i32.const 7)))
    (memory.copy (local.get $dst) (global.get $a) (local.get $bytes))
    (if (local.get $tail_bits)
      (then
        (local.set $last (i32.sub (i32.add (local.get $dst) (local.get $bytes)) (i32.const 1)))
        (i32.store8 (local.get $last)
          (i32.and
            (i32.load8_u (local.get $last))
            (i32.sub (i32.shl (i32.const 1) (local.get $tail_bits)) (i32.const 1)))))))

  ;; Pointers and bit lengths are unsigned i32 values. See README.md for the ABI.
  (func $shake256
    (param $input_ptr i32) (param $input_bits i32)
    (param $output_ptr i32) (param $output_bits i32)
    (result i32)
    (memory.fill (global.get $a) (i32.const 0) (global.get $workspace_bytes))
    (block $final_block
      (loop $full_blocks
        (br_if $final_block (i32.lt_u (local.get $input_bits) (global.get $rate_bits)))
        (call $absorb_block (local.get $input_ptr))
        (local.set $input_ptr (i32.add (local.get $input_ptr) (global.get $rate_bytes)))
        (local.set $input_bits (i32.sub (local.get $input_bits) (global.get $rate_bits)))
        (br $full_blocks)))
    (call $absorb_final (local.get $input_ptr) (local.get $input_bits))
    (call $squeeze (local.get $output_ptr) (local.get $output_bits))
    (i32.const 0))

  (func $sponge_clear_workspace
    (memory.fill (global.get $a) (i32.const 0) (global.get $workspace_bytes)))

  (func (export "shake256") (param $in i32) (param $bits i32)
    (param $out i32) (param $out_bits i32) (result i32)
    (call $shake256 (local.get $in) (local.get $bits) (local.get $out) (local.get $out_bits))
    (call $sponge_clear_workspace)))
