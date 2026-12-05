  ;; Shared signature module fields. The SHAKE ABI uses [0, 552) as scratch.
  ;; [576, 648) holds immutable parameter data. Signature working memory is
  ;; [1024, 8192), with [8192, 16384) reserved for persistent XMSS metadata.
  ;; SLH I/O and XMSS tree storage start at 16384 in their respective instances.
  (global $sig_base (export "signature_io_base") i32 (i32.const 16384))
  (global $sig_digits i32 (i32.const 5504))
  (global $xmss_state i32 (i32.const 8192))

  (func $sig_clear
    (memory.fill (i32.const 1024) (i32.const 0) (i32.const 7168)))

  (func $sig_clear_workspace
    (call $sig_clear)
    (call $sponge_clear_workspace))

  (func (export "signature_wipe_io") (param $ptr i32) (param $size i32)
    (call $sig_clear_workspace)
    (memory.fill (local.get $ptr) (i32.const 0) (local.get $size)))

  (func $clear_polynomial_workspace (param $end i32)
    (call $sponge_clear_workspace)
    (memory.fill (global.get $sig_base) (i32.const 0) (i32.sub (local.get $end) (global.get $sig_base))))

  (func $select_masked (param $yes i32) (param $no i32) (param $condition i32) (result i32)
    (i32.xor (local.get $no) (i32.and (i32.xor (local.get $yes) (local.get $no))
      (i32.sub (i32.const 0) (local.get $condition)))))

  (func $sig_hash (param $src i32) (param $size i32) (param $dst i32) (param $n i32)
    (drop (call $shake256 (local.get $src) (i32.shl (local.get $size) (i32.const 3))
      (local.get $dst) (i32.shl (local.get $n) (i32.const 3)))))

  ;; WOTS values are 16, 24 or 32 bytes. Masked selection keeps the
  ;; chain schedule and the source and destination addresses independent of a digit.
  (func $sig_copy_if (param $dst i32) (param $src i32) (param $n i32) (param $take i32)
    (local $mask v128)
    (local.set $mask (i8x16.splat (i32.sub (i32.const 0) (local.get $take))))
    (v128.store align=1 (local.get $dst) (v128.bitselect
      (v128.load align=1 (local.get $src)) (v128.load align=1 (local.get $dst)) (local.get $mask)))
    (if (i32.eq (local.get $n) (i32.const 32))
      (then
        (v128.store offset=16 align=1 (local.get $dst) (v128.bitselect
          (v128.load offset=16 align=1 (local.get $src)) (v128.load offset=16 align=1 (local.get $dst))
          (local.get $mask))))
      (else
        (if (i32.eq (local.get $n) (i32.const 24))
          (then
            (v128.store64_lane offset=16 align=1 0 (local.get $dst) (v128.bitselect
              (v128.load64_zero offset=16 align=1 (local.get $src))
              (v128.load64_zero offset=16 align=1 (local.get $dst)) (local.get $mask))))))))

  (func $sig_store_be (param $ptr i32) (param $word i32)
    (i32.store8 (local.get $ptr) (i32.shr_u (local.get $word) (i32.const 24)))
    (i32.store8 offset=1 (local.get $ptr) (i32.shr_u (local.get $word) (i32.const 16)))
    (i32.store8 offset=2 (local.get $ptr) (i32.shr_u (local.get $word) (i32.const 8)))
    (i32.store8 offset=3 (local.get $ptr) (local.get $word)))

  (func $sig_read_be (param $ptr i32) (param $length i32) (result i64)
    (local $end i32) (local $value i64)
    (local.set $end (i32.add (local.get $ptr) (local.get $length)))
    (block $done
      (loop $bytes
        (br_if $done (i32.eq (local.get $ptr) (local.get $end)))
        (local.set $value (i64.or (i64.shl (local.get $value) (i64.const 8))
          (i64.load8_u (local.get $ptr))))
        (local.set $ptr (i32.add (local.get $ptr) (i32.const 1)))
        (br $bytes)))
    (local.get $value))

  (func $sig_equal (param $a i32) (param $b i32) (param $length i32) (result i32)
    (local $i i32) (local $diff i32) (local $vectors v128)
    (block $tail
      (loop $vectors
        (br_if $tail (i32.gt_u (i32.add (local.get $i) (i32.const 16)) (local.get $length)))
        (local.set $vectors (v128.or (local.get $vectors)
          (v128.xor
            (v128.load align=1 (i32.add (local.get $a) (local.get $i)))
            (v128.load align=1 (i32.add (local.get $b) (local.get $i))))))
        (local.set $i (i32.add (local.get $i) (i32.const 16)))
        (br $vectors)))
    (block $done
      (loop $bytes
        (br_if $done (i32.eq (local.get $i) (local.get $length)))
        (local.set $diff (i32.or (local.get $diff) (i32.xor
          (i32.load8_u (i32.add (local.get $a) (local.get $i)))
          (i32.load8_u (i32.add (local.get $b) (local.get $i))))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $bytes)))
    (i32.eqz (i32.or (local.get $diff) (v128.any_true (local.get $vectors)))))

  ;; w=16. Each byte supplies two digits, followed by three checksum digits.
  (func $sig_wots_digits (param $message i32) (param $n i32)
    (local $i i32) (local $byte i32) (local $hi i32) (local $lo i32)
    (local $sum i32) (local $dst i32)
    (local.set $dst (global.get $sig_digits))
    (loop $digits
      (local.set $byte (i32.load8_u (i32.add (local.get $message) (local.get $i))))
      (local.set $hi (i32.shr_u (local.get $byte) (i32.const 4)))
      (local.set $lo (i32.and (local.get $byte) (i32.const 15)))
      (i32.store8 (local.get $dst) (local.get $hi))
      (i32.store8 offset=1 (local.get $dst) (local.get $lo))
      (local.set $sum (i32.add (local.get $sum)
        (i32.sub (i32.const 30) (i32.add (local.get $hi) (local.get $lo)))))
      (local.set $dst (i32.add (local.get $dst) (i32.const 2)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $digits (i32.lt_u (local.get $i) (local.get $n))))
    (i32.store8 (local.get $dst) (i32.shr_u (local.get $sum) (i32.const 8)))
    (i32.store8 offset=1 (local.get $dst)
      (i32.and (i32.shr_u (local.get $sum) (i32.const 4)) (i32.const 15)))
    (i32.store8 offset=2 (local.get $dst) (i32.and (local.get $sum) (i32.const 15))))
