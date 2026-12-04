  ;; Byte-oriented sponge state in a private instance. The adapter controls
  ;; the absorb/squeeze phase. Rates and I/O sizes are public.
  (global $stream_rate (mut i32) (i32.const 0))
  (global $stream_suffix (mut i32) (i32.const 0))
  (global $stream_offset (mut i32) (i32.const 0))

  (func $stream_init (export "sponge_init") (param $rate i32) (param $suffix i32)
    (global.set $stream_rate (local.get $rate))
    (global.set $stream_suffix (local.get $suffix))
    (global.set $stream_offset (i32.const 0))
    (memory.fill (global.get $a) (i32.const 0) (global.get $workspace_bytes)))

  (func $stream_update (export "sponge_update") (param $in i32) (param $size i32)
    (local $offset i32) (local $take i32) (local $i i32) (local $left i32)
    (local $state i32) (local $rate i32)
    (local.set $offset (global.get $stream_offset))
    (local.set $rate (global.get $stream_rate))
    (block $done
      (loop $blocks
        (br_if $done (i32.eqz (local.get $size)))
        (local.set $left (i32.sub (local.get $rate) (local.get $offset)))
        (local.set $take (select (local.get $size) (local.get $left)
          (i32.lt_u (local.get $size) (local.get $left))))
        (local.set $i (i32.const 0))
        (block $tail
          (loop $vectors
            (br_if $tail (i32.gt_u (i32.add (local.get $i) (i32.const 16)) (local.get $take)))
            (local.set $state (i32.add (local.get $offset) (local.get $i)))
            (v128.store align=1 (local.get $state) (v128.xor (v128.load align=1 (local.get $state))
              (v128.load align=1 (i32.add (local.get $in) (local.get $i)))))
            (local.set $i (i32.add (local.get $i) (i32.const 16)))
            (br $vectors)))
        (if (i32.ge_u (i32.sub (local.get $take) (local.get $i)) (i32.const 8))
          (then
            (local.set $state (i32.add (local.get $offset) (local.get $i)))
            (i64.store align=1 (local.get $state) (i64.xor (i64.load align=1 (local.get $state))
              (i64.load align=1 (i32.add (local.get $in) (local.get $i)))))
            (local.set $i (i32.add (local.get $i) (i32.const 8)))))
        (block $advanced
          (loop $bytes
            (br_if $advanced (i32.eq (local.get $i) (local.get $take)))
            (local.set $state (i32.add (local.get $offset) (local.get $i)))
            (i32.store8 (local.get $state) (i32.xor (i32.load8_u (local.get $state))
              (i32.load8_u (i32.add (local.get $in) (local.get $i)))))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $bytes)))
        (local.set $offset (i32.add (local.get $offset) (local.get $take)))
        (local.set $in (i32.add (local.get $in) (local.get $take)))
        (local.set $size (i32.sub (local.get $size) (local.get $take)))
        (if (i32.eq (local.get $offset) (local.get $rate))
          (then (call $keccak_p1600_24) (local.set $offset (i32.const 0))))
        (br $blocks)))
    (global.set $stream_offset (local.get $offset)))

  (func $stream_finalize (export "sponge_finalize")
    (local $last i32)
    (i32.store8 (global.get $stream_offset)
      (i32.xor (i32.load8_u (global.get $stream_offset)) (global.get $stream_suffix)))
    (local.set $last (i32.sub (global.get $stream_rate) (i32.const 1)))
    (i32.store8 (local.get $last) (i32.xor (i32.load8_u (local.get $last)) (i32.const 128)))
    (call $keccak_p1600_24)
    (global.set $stream_offset (i32.const 0)))

  (func $stream_read (export "sponge_read") (param $out i32) (param $size i32)
    (local $left i32) (local $take i32)
    (block $done
      (loop $blocks
        (br_if $done (i32.eqz (local.get $size)))
        (if (i32.eq (global.get $stream_offset) (global.get $stream_rate))
          (then (call $keccak_p1600_24) (global.set $stream_offset (i32.const 0))))
        (local.set $left (i32.sub (global.get $stream_rate) (global.get $stream_offset)))
        (local.set $take (select (local.get $size) (local.get $left)
          (i32.lt_u (local.get $size) (local.get $left))))
        (memory.copy (local.get $out) (global.get $stream_offset) (local.get $take))
        (global.set $stream_offset (i32.add (global.get $stream_offset) (local.get $take)))
        (local.set $out (i32.add (local.get $out) (local.get $take)))
        (local.set $size (i32.sub (local.get $size) (local.get $take)))
        (br $blocks))))

  (func (export "sha3_512") (param $in i32) (param $size i32) (param $out i32) (result i32)
    (call $kem_sponge (i32.const 72) (i32.const 6) (local.get $in) (local.get $size) (local.get $out) (i32.const 64))
    (call $sponge_clear_workspace)
    (i32.const 0))

  (func (export "sponge_wipe_io") (param $in i32) (param $in_size i32)
    (param $out i32) (param $out_size i32)
    (call $sponge_clear_workspace)
    (memory.fill (local.get $in) (i32.const 0) (local.get $in_size))
    (memory.fill (local.get $out) (i32.const 0) (local.get $out_size)))
