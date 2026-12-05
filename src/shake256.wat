(module $shake256
  (memory (export "memory") 1)
  (global (export "io_base") i32 (i32.const 1024))

  ;; Scalar rounds alternate [0, 200) and [200, 400). Paired rounds use
  ;; [0, 400) and [7680, 8080). Both use x + 5*y lane
  ;; order. The final scalar block uses [416, 552).
  (global $a i32 (i32.const 0))
  (global $block i32 (i32.const 416))
  (global $workspace_bytes i32 (i32.const 552))
  (global $rate_bytes i32 (i32.const 136))
  (global $rate_bits i32 (i32.const 1088))

  ;; FIPS 202 iota constants at [768, 960), stored as 24 little-endian u64 values.
  ;; Both Keccak kernels encode the table address in their round load offsets.
  (data (i32.const 768)
    "\01\00\00\00\00\00\00\00\82\80\00\00\00\00\00\00\8a\80\00\00\00\00\00\80\00\80\00\80\00\00\00\80"
    "\8b\80\00\00\00\00\00\00\01\00\00\80\00\00\00\00\81\80\00\80\00\00\00\80\09\80\00\00\00\00\00\80"
    "\8a\00\00\00\00\00\00\00\88\00\00\00\00\00\00\00\09\80\00\80\00\00\00\00\0a\00\00\80\00\00\00\00"
    "\8b\80\00\80\00\00\00\00\8b\00\00\00\00\00\00\80\89\80\00\00\00\00\00\80\03\80\00\00\00\00\00\80"
    "\02\80\00\00\00\00\00\80\80\00\00\00\00\00\00\80\0a\80\00\00\00\00\00\00\0a\00\00\80\00\00\00\80"
    "\81\80\00\80\00\00\00\80\80\80\00\00\00\00\00\80\01\00\00\80\00\00\00\00\08\80\00\80\00\00\00\80")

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

  ;; Pointers and bit lengths are unsigned i32 values.
  (func $shake256
    (param $input_ptr i32) (param $input_bits i32)
    (param $output_ptr i32) (param $output_bits i32)
    (result i32)
    (local $full_bytes i32)
    (memory.fill (global.get $a) (i32.const 0) (global.get $workspace_bytes))
    (local.set $full_bytes (call $keccak_absorb_blocks (local.get $input_ptr)
      (i32.shr_u (local.get $input_bits) (i32.const 3)) (global.get $rate_bytes)))
    (local.set $input_ptr (i32.add (local.get $input_ptr) (local.get $full_bytes)))
    (local.set $input_bits (i32.sub (local.get $input_bits) (i32.shl (local.get $full_bytes) (i32.const 3))))
    (call $absorb_final (local.get $input_ptr) (local.get $input_bits))
    (call $squeeze (local.get $output_ptr) (local.get $output_bits))
    (i32.const 0))

  (func $sponge_clear_workspace
    (memory.fill (global.get $a) (i32.const 0) (global.get $workspace_bytes)))

  (func (export "shake256") (param $in i32) (param $bits i32)
    (param $out i32) (param $out_bits i32) (result i32)
    (call $shake256 (local.get $in) (local.get $bits) (local.get $out) (local.get $out_bits))
    (call $sponge_clear_workspace)))
