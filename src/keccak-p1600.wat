  ;; Keccak-f[1600] in x + 5*y order. The complemented representation
  ;; uses XKCP's lanes 1, 2, 8, 12, 17 and 20. Chi shares one NOT per row.
  ;; https://keccak.team/files/Keccak-implementation-3.2.pdf, section 2.2.
  (global $keccak_scalar_alt i32 (i32.const 200))

  (func $keccak_toggle_lanes
    (i64.store offset=8 (global.get $a)
      (i64.xor (i64.load offset=8 (global.get $a)) (i64.const -1)))
    (i64.store offset=16 (global.get $a)
      (i64.xor (i64.load offset=16 (global.get $a)) (i64.const -1)))
    (i64.store offset=64 (global.get $a)
      (i64.xor (i64.load offset=64 (global.get $a)) (i64.const -1)))
    (i64.store offset=96 (global.get $a)
      (i64.xor (i64.load offset=96 (global.get $a)) (i64.const -1)))
    (i64.store offset=136 (global.get $a)
      (i64.xor (i64.load offset=136 (global.get $a)) (i64.const -1)))
    (i64.store offset=160 (global.get $a)
      (i64.xor (i64.load offset=160 (global.get $a)) (i64.const -1))))

  ;; Absorb consecutive 72-, 136-, or 168-byte blocks and return bytes consumed.
  ;; Rate zero requests one bare permutation. XOR absorption commutes with the
  ;; fixed complement mask, so the state stays complemented between rounds and
  ;; blocks. Entry and exit use the canonical representation.
  (func $keccak_absorb_blocks (param $in i32) (param $len i32) (param $rate i32) (result i32)
    (local $round_offset i32)
    (local $c0 i64) (local $c1 i64) (local $c2 i64) (local $c3 i64) (local $c4 i64)
    (local $d0 i64) (local $d1 i64) (local $d2 i64) (local $d3 i64) (local $d4 i64)
    (local $b0 i64) (local $b1 i64) (local $b2 i64) (local $b3 i64) (local $b4 i64)
    (local $negated i64)
    (local $left i32)
    (local.set $left (local.get $len))
    (if (i32.lt_u (local.get $left) (local.get $rate)) (then (return (i32.const 0))))
    (call $keccak_toggle_lanes)
    (loop $blocks
      (if (local.get $rate)
        (then
          (v128.store offset=0 (global.get $a)
            (v128.xor (v128.load offset=0 (global.get $a))
              (v128.load offset=0 align=1 (local.get $in))))
          (v128.store offset=16 (global.get $a)
            (v128.xor (v128.load offset=16 (global.get $a))
              (v128.load offset=16 align=1 (local.get $in))))
          (v128.store offset=32 (global.get $a)
            (v128.xor (v128.load offset=32 (global.get $a))
              (v128.load offset=32 align=1 (local.get $in))))
          (v128.store offset=48 (global.get $a)
            (v128.xor (v128.load offset=48 (global.get $a))
              (v128.load offset=48 align=1 (local.get $in))))
          (if (i32.eq (local.get $rate) (i32.const 72))
            (then
              (i64.store offset=64 (global.get $a)
                (i64.xor (i64.load offset=64 (global.get $a))
                  (i64.load offset=64 align=1 (local.get $in)))))
            (else
              (v128.store offset=64 (global.get $a)
                (v128.xor (v128.load offset=64 (global.get $a))
                  (v128.load offset=64 align=1 (local.get $in))))
              (v128.store offset=80 (global.get $a)
                (v128.xor (v128.load offset=80 (global.get $a))
                  (v128.load offset=80 align=1 (local.get $in))))
              (v128.store offset=96 (global.get $a)
                (v128.xor (v128.load offset=96 (global.get $a))
                  (v128.load offset=96 align=1 (local.get $in))))
              (v128.store offset=112 (global.get $a)
                (v128.xor (v128.load offset=112 (global.get $a))
                  (v128.load offset=112 align=1 (local.get $in))))
              (if (i32.eq (local.get $rate) (i32.const 136))
                (then
                  (i64.store offset=128 (global.get $a)
                    (i64.xor (i64.load offset=128 (global.get $a))
                      (i64.load offset=128 align=1 (local.get $in)))))
                (else
                  (v128.store offset=128 (global.get $a)
                    (v128.xor (v128.load offset=128 (global.get $a))
                      (v128.load offset=128 align=1 (local.get $in))))
                  (v128.store offset=144 (global.get $a)
                    (v128.xor (v128.load offset=144 (global.get $a))
                      (v128.load offset=144 align=1 (local.get $in))))
                  (i64.store offset=160 (global.get $a)
                    (i64.xor (i64.load offset=160 (global.get $a))
                      (i64.load offset=160 align=1 (local.get $in))))))))
          (local.set $in (i32.add (local.get $in) (local.get $rate)))
          (local.set $left (i32.sub (local.get $left) (local.get $rate)))))
      (local.set $round_offset (i32.const 0))
      (loop $rounds
        ;; Round 1 of the group, $a to $keccak_scalar_alt.
        (local.set $c0
          (i64.xor (i64.xor (i64.load offset=0 (global.get $a)) (i64.load offset=40 (global.get $a)))
            (i64.xor (i64.load offset=80 (global.get $a)) (i64.xor (i64.load offset=120 (global.get $a)) (i64.load offset=160 (global.get $a))))))
        (local.set $c1
          (i64.xor (i64.xor (i64.load offset=8 (global.get $a)) (i64.load offset=48 (global.get $a)))
            (i64.xor (i64.load offset=88 (global.get $a)) (i64.xor (i64.load offset=128 (global.get $a)) (i64.load offset=168 (global.get $a))))))
        (local.set $c2
          (i64.xor (i64.xor (i64.load offset=16 (global.get $a)) (i64.load offset=56 (global.get $a)))
            (i64.xor (i64.load offset=96 (global.get $a)) (i64.xor (i64.load offset=136 (global.get $a)) (i64.load offset=176 (global.get $a))))))
        (local.set $c3
          (i64.xor (i64.xor (i64.load offset=24 (global.get $a)) (i64.load offset=64 (global.get $a)))
            (i64.xor (i64.load offset=104 (global.get $a)) (i64.xor (i64.load offset=144 (global.get $a)) (i64.load offset=184 (global.get $a))))))
        (local.set $c4
          (i64.xor (i64.xor (i64.load offset=32 (global.get $a)) (i64.load offset=72 (global.get $a)))
            (i64.xor (i64.load offset=112 (global.get $a)) (i64.xor (i64.load offset=152 (global.get $a)) (i64.load offset=192 (global.get $a))))))
        (local.set $d0 (i64.xor (local.get $c4) (i64.rotl (local.get $c1) (i64.const 1))))
        (local.set $d1 (i64.xor (local.get $c0) (i64.rotl (local.get $c2) (i64.const 1))))
        (local.set $d2 (i64.xor (local.get $c1) (i64.rotl (local.get $c3) (i64.const 1))))
        (local.set $d3 (i64.xor (local.get $c2) (i64.rotl (local.get $c4) (i64.const 1))))
        (local.set $d4 (i64.xor (local.get $c3) (i64.rotl (local.get $c0) (i64.const 1))))
        ;; Rho, pi and chi for destination row 0.
        (local.set $b0
          (i64.xor (i64.load offset=0 (global.get $a)) (local.get $d0)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=48 (global.get $a)) (local.get $d1)) (i64.const 44)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=96 (global.get $a)) (local.get $d2)) (i64.const 43)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=144 (global.get $a)) (local.get $d3)) (i64.const 21)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=192 (global.get $a)) (local.get $d4)) (i64.const 14)))
        (local.set $negated (i64.xor (local.get $b2) (i64.const -1)))
        (i64.store offset=0 (global.get $keccak_scalar_alt)
          (i64.xor (i64.xor (local.get $b0) (i64.or (local.get $b1) (local.get $b2))) (i64.load offset=0 (i32.add (global.get $round_constants) (local.get $round_offset)))))
        (i64.store offset=8 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b1) (i64.or (local.get $negated) (local.get $b3))))
        (i64.store offset=16 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b2) (i64.and (local.get $b3) (local.get $b4))))
        (i64.store offset=24 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b3) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=32 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 1.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=24 (global.get $a)) (local.get $d3)) (i64.const 28)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=72 (global.get $a)) (local.get $d4)) (i64.const 20)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=80 (global.get $a)) (local.get $d0)) (i64.const 3)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=128 (global.get $a)) (local.get $d1)) (i64.const 45)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=176 (global.get $a)) (local.get $d2)) (i64.const 61)))
        (local.set $negated (i64.xor (local.get $b4) (i64.const -1)))
        (i64.store offset=40 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b0) (i64.or (local.get $b1) (local.get $b2))))
        (i64.store offset=48 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b1) (i64.and (local.get $b2) (local.get $b3))))
        (i64.store offset=56 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b2) (i64.or (local.get $b3) (local.get $negated))))
        (i64.store offset=64 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b3) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=72 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 2.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=8 (global.get $a)) (local.get $d1)) (i64.const 1)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=56 (global.get $a)) (local.get $d2)) (i64.const 6)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=104 (global.get $a)) (local.get $d3)) (i64.const 25)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=152 (global.get $a)) (local.get $d4)) (i64.const 8)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=160 (global.get $a)) (local.get $d0)) (i64.const 18)))
        (local.set $negated (i64.xor (local.get $b3) (i64.const -1)))
        (i64.store offset=80 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b0) (i64.or (local.get $b1) (local.get $b2))))
        (i64.store offset=88 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b1) (i64.and (local.get $b2) (local.get $b3))))
        (i64.store offset=96 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b2) (i64.and (local.get $negated) (local.get $b4))))
        (i64.store offset=104 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $negated) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=112 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 3.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=32 (global.get $a)) (local.get $d4)) (i64.const 27)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=40 (global.get $a)) (local.get $d0)) (i64.const 36)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=88 (global.get $a)) (local.get $d1)) (i64.const 10)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=136 (global.get $a)) (local.get $d2)) (i64.const 15)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=184 (global.get $a)) (local.get $d3)) (i64.const 56)))
        (local.set $negated (i64.xor (local.get $b3) (i64.const -1)))
        (i64.store offset=120 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b0) (i64.and (local.get $b1) (local.get $b2))))
        (i64.store offset=128 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b1) (i64.or (local.get $b2) (local.get $b3))))
        (i64.store offset=136 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b2) (i64.or (local.get $negated) (local.get $b4))))
        (i64.store offset=144 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $negated) (i64.and (local.get $b4) (local.get $b0))))
        (i64.store offset=152 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b4) (i64.or (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 4.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=16 (global.get $a)) (local.get $d2)) (i64.const 62)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=64 (global.get $a)) (local.get $d3)) (i64.const 55)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=112 (global.get $a)) (local.get $d4)) (i64.const 39)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=120 (global.get $a)) (local.get $d0)) (i64.const 41)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=168 (global.get $a)) (local.get $d1)) (i64.const 2)))
        (local.set $negated (i64.xor (local.get $b1) (i64.const -1)))
        (i64.store offset=160 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b0) (i64.and (local.get $negated) (local.get $b2))))
        (i64.store offset=168 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $negated) (i64.or (local.get $b2) (local.get $b3))))
        (i64.store offset=176 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b2) (i64.and (local.get $b3) (local.get $b4))))
        (i64.store offset=184 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b3) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=192 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        ;; Round 2 of the group, $keccak_scalar_alt to $a.
        (local.set $c0
          (i64.xor (i64.xor (i64.load offset=0 (global.get $keccak_scalar_alt)) (i64.load offset=40 (global.get $keccak_scalar_alt)))
            (i64.xor (i64.load offset=80 (global.get $keccak_scalar_alt)) (i64.xor (i64.load offset=120 (global.get $keccak_scalar_alt)) (i64.load offset=160 (global.get $keccak_scalar_alt))))))
        (local.set $c1
          (i64.xor (i64.xor (i64.load offset=8 (global.get $keccak_scalar_alt)) (i64.load offset=48 (global.get $keccak_scalar_alt)))
            (i64.xor (i64.load offset=88 (global.get $keccak_scalar_alt)) (i64.xor (i64.load offset=128 (global.get $keccak_scalar_alt)) (i64.load offset=168 (global.get $keccak_scalar_alt))))))
        (local.set $c2
          (i64.xor (i64.xor (i64.load offset=16 (global.get $keccak_scalar_alt)) (i64.load offset=56 (global.get $keccak_scalar_alt)))
            (i64.xor (i64.load offset=96 (global.get $keccak_scalar_alt)) (i64.xor (i64.load offset=136 (global.get $keccak_scalar_alt)) (i64.load offset=176 (global.get $keccak_scalar_alt))))))
        (local.set $c3
          (i64.xor (i64.xor (i64.load offset=24 (global.get $keccak_scalar_alt)) (i64.load offset=64 (global.get $keccak_scalar_alt)))
            (i64.xor (i64.load offset=104 (global.get $keccak_scalar_alt)) (i64.xor (i64.load offset=144 (global.get $keccak_scalar_alt)) (i64.load offset=184 (global.get $keccak_scalar_alt))))))
        (local.set $c4
          (i64.xor (i64.xor (i64.load offset=32 (global.get $keccak_scalar_alt)) (i64.load offset=72 (global.get $keccak_scalar_alt)))
            (i64.xor (i64.load offset=112 (global.get $keccak_scalar_alt)) (i64.xor (i64.load offset=152 (global.get $keccak_scalar_alt)) (i64.load offset=192 (global.get $keccak_scalar_alt))))))
        (local.set $d0 (i64.xor (local.get $c4) (i64.rotl (local.get $c1) (i64.const 1))))
        (local.set $d1 (i64.xor (local.get $c0) (i64.rotl (local.get $c2) (i64.const 1))))
        (local.set $d2 (i64.xor (local.get $c1) (i64.rotl (local.get $c3) (i64.const 1))))
        (local.set $d3 (i64.xor (local.get $c2) (i64.rotl (local.get $c4) (i64.const 1))))
        (local.set $d4 (i64.xor (local.get $c3) (i64.rotl (local.get $c0) (i64.const 1))))
        ;; Rho, pi and chi for destination row 0.
        (local.set $b0
          (i64.xor (i64.load offset=0 (global.get $keccak_scalar_alt)) (local.get $d0)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=48 (global.get $keccak_scalar_alt)) (local.get $d1)) (i64.const 44)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=96 (global.get $keccak_scalar_alt)) (local.get $d2)) (i64.const 43)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=144 (global.get $keccak_scalar_alt)) (local.get $d3)) (i64.const 21)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=192 (global.get $keccak_scalar_alt)) (local.get $d4)) (i64.const 14)))
        (local.set $negated (i64.xor (local.get $b2) (i64.const -1)))
        (i64.store offset=0 (global.get $a)
          (i64.xor (i64.xor (local.get $b0) (i64.or (local.get $b1) (local.get $b2))) (i64.load offset=8 (i32.add (global.get $round_constants) (local.get $round_offset)))))
        (i64.store offset=8 (global.get $a)
          (i64.xor (local.get $b1) (i64.or (local.get $negated) (local.get $b3))))
        (i64.store offset=16 (global.get $a)
          (i64.xor (local.get $b2) (i64.and (local.get $b3) (local.get $b4))))
        (i64.store offset=24 (global.get $a)
          (i64.xor (local.get $b3) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=32 (global.get $a)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 1.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=24 (global.get $keccak_scalar_alt)) (local.get $d3)) (i64.const 28)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=72 (global.get $keccak_scalar_alt)) (local.get $d4)) (i64.const 20)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=80 (global.get $keccak_scalar_alt)) (local.get $d0)) (i64.const 3)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=128 (global.get $keccak_scalar_alt)) (local.get $d1)) (i64.const 45)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=176 (global.get $keccak_scalar_alt)) (local.get $d2)) (i64.const 61)))
        (local.set $negated (i64.xor (local.get $b4) (i64.const -1)))
        (i64.store offset=40 (global.get $a)
          (i64.xor (local.get $b0) (i64.or (local.get $b1) (local.get $b2))))
        (i64.store offset=48 (global.get $a)
          (i64.xor (local.get $b1) (i64.and (local.get $b2) (local.get $b3))))
        (i64.store offset=56 (global.get $a)
          (i64.xor (local.get $b2) (i64.or (local.get $b3) (local.get $negated))))
        (i64.store offset=64 (global.get $a)
          (i64.xor (local.get $b3) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=72 (global.get $a)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 2.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=8 (global.get $keccak_scalar_alt)) (local.get $d1)) (i64.const 1)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=56 (global.get $keccak_scalar_alt)) (local.get $d2)) (i64.const 6)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=104 (global.get $keccak_scalar_alt)) (local.get $d3)) (i64.const 25)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=152 (global.get $keccak_scalar_alt)) (local.get $d4)) (i64.const 8)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=160 (global.get $keccak_scalar_alt)) (local.get $d0)) (i64.const 18)))
        (local.set $negated (i64.xor (local.get $b3) (i64.const -1)))
        (i64.store offset=80 (global.get $a)
          (i64.xor (local.get $b0) (i64.or (local.get $b1) (local.get $b2))))
        (i64.store offset=88 (global.get $a)
          (i64.xor (local.get $b1) (i64.and (local.get $b2) (local.get $b3))))
        (i64.store offset=96 (global.get $a)
          (i64.xor (local.get $b2) (i64.and (local.get $negated) (local.get $b4))))
        (i64.store offset=104 (global.get $a)
          (i64.xor (local.get $negated) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=112 (global.get $a)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 3.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=32 (global.get $keccak_scalar_alt)) (local.get $d4)) (i64.const 27)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=40 (global.get $keccak_scalar_alt)) (local.get $d0)) (i64.const 36)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=88 (global.get $keccak_scalar_alt)) (local.get $d1)) (i64.const 10)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=136 (global.get $keccak_scalar_alt)) (local.get $d2)) (i64.const 15)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=184 (global.get $keccak_scalar_alt)) (local.get $d3)) (i64.const 56)))
        (local.set $negated (i64.xor (local.get $b3) (i64.const -1)))
        (i64.store offset=120 (global.get $a)
          (i64.xor (local.get $b0) (i64.and (local.get $b1) (local.get $b2))))
        (i64.store offset=128 (global.get $a)
          (i64.xor (local.get $b1) (i64.or (local.get $b2) (local.get $b3))))
        (i64.store offset=136 (global.get $a)
          (i64.xor (local.get $b2) (i64.or (local.get $negated) (local.get $b4))))
        (i64.store offset=144 (global.get $a)
          (i64.xor (local.get $negated) (i64.and (local.get $b4) (local.get $b0))))
        (i64.store offset=152 (global.get $a)
          (i64.xor (local.get $b4) (i64.or (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 4.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=16 (global.get $keccak_scalar_alt)) (local.get $d2)) (i64.const 62)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=64 (global.get $keccak_scalar_alt)) (local.get $d3)) (i64.const 55)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=112 (global.get $keccak_scalar_alt)) (local.get $d4)) (i64.const 39)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=120 (global.get $keccak_scalar_alt)) (local.get $d0)) (i64.const 41)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=168 (global.get $keccak_scalar_alt)) (local.get $d1)) (i64.const 2)))
        (local.set $negated (i64.xor (local.get $b1) (i64.const -1)))
        (i64.store offset=160 (global.get $a)
          (i64.xor (local.get $b0) (i64.and (local.get $negated) (local.get $b2))))
        (i64.store offset=168 (global.get $a)
          (i64.xor (local.get $negated) (i64.or (local.get $b2) (local.get $b3))))
        (i64.store offset=176 (global.get $a)
          (i64.xor (local.get $b2) (i64.and (local.get $b3) (local.get $b4))))
        (i64.store offset=184 (global.get $a)
          (i64.xor (local.get $b3) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=192 (global.get $a)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        ;; Round 3 of the group, $a to $keccak_scalar_alt.
        (local.set $c0
          (i64.xor (i64.xor (i64.load offset=0 (global.get $a)) (i64.load offset=40 (global.get $a)))
            (i64.xor (i64.load offset=80 (global.get $a)) (i64.xor (i64.load offset=120 (global.get $a)) (i64.load offset=160 (global.get $a))))))
        (local.set $c1
          (i64.xor (i64.xor (i64.load offset=8 (global.get $a)) (i64.load offset=48 (global.get $a)))
            (i64.xor (i64.load offset=88 (global.get $a)) (i64.xor (i64.load offset=128 (global.get $a)) (i64.load offset=168 (global.get $a))))))
        (local.set $c2
          (i64.xor (i64.xor (i64.load offset=16 (global.get $a)) (i64.load offset=56 (global.get $a)))
            (i64.xor (i64.load offset=96 (global.get $a)) (i64.xor (i64.load offset=136 (global.get $a)) (i64.load offset=176 (global.get $a))))))
        (local.set $c3
          (i64.xor (i64.xor (i64.load offset=24 (global.get $a)) (i64.load offset=64 (global.get $a)))
            (i64.xor (i64.load offset=104 (global.get $a)) (i64.xor (i64.load offset=144 (global.get $a)) (i64.load offset=184 (global.get $a))))))
        (local.set $c4
          (i64.xor (i64.xor (i64.load offset=32 (global.get $a)) (i64.load offset=72 (global.get $a)))
            (i64.xor (i64.load offset=112 (global.get $a)) (i64.xor (i64.load offset=152 (global.get $a)) (i64.load offset=192 (global.get $a))))))
        (local.set $d0 (i64.xor (local.get $c4) (i64.rotl (local.get $c1) (i64.const 1))))
        (local.set $d1 (i64.xor (local.get $c0) (i64.rotl (local.get $c2) (i64.const 1))))
        (local.set $d2 (i64.xor (local.get $c1) (i64.rotl (local.get $c3) (i64.const 1))))
        (local.set $d3 (i64.xor (local.get $c2) (i64.rotl (local.get $c4) (i64.const 1))))
        (local.set $d4 (i64.xor (local.get $c3) (i64.rotl (local.get $c0) (i64.const 1))))
        ;; Rho, pi and chi for destination row 0.
        (local.set $b0
          (i64.xor (i64.load offset=0 (global.get $a)) (local.get $d0)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=48 (global.get $a)) (local.get $d1)) (i64.const 44)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=96 (global.get $a)) (local.get $d2)) (i64.const 43)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=144 (global.get $a)) (local.get $d3)) (i64.const 21)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=192 (global.get $a)) (local.get $d4)) (i64.const 14)))
        (local.set $negated (i64.xor (local.get $b2) (i64.const -1)))
        (i64.store offset=0 (global.get $keccak_scalar_alt)
          (i64.xor (i64.xor (local.get $b0) (i64.or (local.get $b1) (local.get $b2))) (i64.load offset=16 (i32.add (global.get $round_constants) (local.get $round_offset)))))
        (i64.store offset=8 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b1) (i64.or (local.get $negated) (local.get $b3))))
        (i64.store offset=16 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b2) (i64.and (local.get $b3) (local.get $b4))))
        (i64.store offset=24 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b3) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=32 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 1.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=24 (global.get $a)) (local.get $d3)) (i64.const 28)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=72 (global.get $a)) (local.get $d4)) (i64.const 20)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=80 (global.get $a)) (local.get $d0)) (i64.const 3)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=128 (global.get $a)) (local.get $d1)) (i64.const 45)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=176 (global.get $a)) (local.get $d2)) (i64.const 61)))
        (local.set $negated (i64.xor (local.get $b4) (i64.const -1)))
        (i64.store offset=40 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b0) (i64.or (local.get $b1) (local.get $b2))))
        (i64.store offset=48 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b1) (i64.and (local.get $b2) (local.get $b3))))
        (i64.store offset=56 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b2) (i64.or (local.get $b3) (local.get $negated))))
        (i64.store offset=64 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b3) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=72 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 2.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=8 (global.get $a)) (local.get $d1)) (i64.const 1)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=56 (global.get $a)) (local.get $d2)) (i64.const 6)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=104 (global.get $a)) (local.get $d3)) (i64.const 25)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=152 (global.get $a)) (local.get $d4)) (i64.const 8)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=160 (global.get $a)) (local.get $d0)) (i64.const 18)))
        (local.set $negated (i64.xor (local.get $b3) (i64.const -1)))
        (i64.store offset=80 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b0) (i64.or (local.get $b1) (local.get $b2))))
        (i64.store offset=88 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b1) (i64.and (local.get $b2) (local.get $b3))))
        (i64.store offset=96 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b2) (i64.and (local.get $negated) (local.get $b4))))
        (i64.store offset=104 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $negated) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=112 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 3.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=32 (global.get $a)) (local.get $d4)) (i64.const 27)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=40 (global.get $a)) (local.get $d0)) (i64.const 36)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=88 (global.get $a)) (local.get $d1)) (i64.const 10)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=136 (global.get $a)) (local.get $d2)) (i64.const 15)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=184 (global.get $a)) (local.get $d3)) (i64.const 56)))
        (local.set $negated (i64.xor (local.get $b3) (i64.const -1)))
        (i64.store offset=120 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b0) (i64.and (local.get $b1) (local.get $b2))))
        (i64.store offset=128 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b1) (i64.or (local.get $b2) (local.get $b3))))
        (i64.store offset=136 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b2) (i64.or (local.get $negated) (local.get $b4))))
        (i64.store offset=144 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $negated) (i64.and (local.get $b4) (local.get $b0))))
        (i64.store offset=152 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b4) (i64.or (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 4.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=16 (global.get $a)) (local.get $d2)) (i64.const 62)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=64 (global.get $a)) (local.get $d3)) (i64.const 55)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=112 (global.get $a)) (local.get $d4)) (i64.const 39)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=120 (global.get $a)) (local.get $d0)) (i64.const 41)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=168 (global.get $a)) (local.get $d1)) (i64.const 2)))
        (local.set $negated (i64.xor (local.get $b1) (i64.const -1)))
        (i64.store offset=160 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b0) (i64.and (local.get $negated) (local.get $b2))))
        (i64.store offset=168 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $negated) (i64.or (local.get $b2) (local.get $b3))))
        (i64.store offset=176 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b2) (i64.and (local.get $b3) (local.get $b4))))
        (i64.store offset=184 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b3) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=192 (global.get $keccak_scalar_alt)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        ;; Round 4 of the group, $keccak_scalar_alt to $a.
        (local.set $c0
          (i64.xor (i64.xor (i64.load offset=0 (global.get $keccak_scalar_alt)) (i64.load offset=40 (global.get $keccak_scalar_alt)))
            (i64.xor (i64.load offset=80 (global.get $keccak_scalar_alt)) (i64.xor (i64.load offset=120 (global.get $keccak_scalar_alt)) (i64.load offset=160 (global.get $keccak_scalar_alt))))))
        (local.set $c1
          (i64.xor (i64.xor (i64.load offset=8 (global.get $keccak_scalar_alt)) (i64.load offset=48 (global.get $keccak_scalar_alt)))
            (i64.xor (i64.load offset=88 (global.get $keccak_scalar_alt)) (i64.xor (i64.load offset=128 (global.get $keccak_scalar_alt)) (i64.load offset=168 (global.get $keccak_scalar_alt))))))
        (local.set $c2
          (i64.xor (i64.xor (i64.load offset=16 (global.get $keccak_scalar_alt)) (i64.load offset=56 (global.get $keccak_scalar_alt)))
            (i64.xor (i64.load offset=96 (global.get $keccak_scalar_alt)) (i64.xor (i64.load offset=136 (global.get $keccak_scalar_alt)) (i64.load offset=176 (global.get $keccak_scalar_alt))))))
        (local.set $c3
          (i64.xor (i64.xor (i64.load offset=24 (global.get $keccak_scalar_alt)) (i64.load offset=64 (global.get $keccak_scalar_alt)))
            (i64.xor (i64.load offset=104 (global.get $keccak_scalar_alt)) (i64.xor (i64.load offset=144 (global.get $keccak_scalar_alt)) (i64.load offset=184 (global.get $keccak_scalar_alt))))))
        (local.set $c4
          (i64.xor (i64.xor (i64.load offset=32 (global.get $keccak_scalar_alt)) (i64.load offset=72 (global.get $keccak_scalar_alt)))
            (i64.xor (i64.load offset=112 (global.get $keccak_scalar_alt)) (i64.xor (i64.load offset=152 (global.get $keccak_scalar_alt)) (i64.load offset=192 (global.get $keccak_scalar_alt))))))
        (local.set $d0 (i64.xor (local.get $c4) (i64.rotl (local.get $c1) (i64.const 1))))
        (local.set $d1 (i64.xor (local.get $c0) (i64.rotl (local.get $c2) (i64.const 1))))
        (local.set $d2 (i64.xor (local.get $c1) (i64.rotl (local.get $c3) (i64.const 1))))
        (local.set $d3 (i64.xor (local.get $c2) (i64.rotl (local.get $c4) (i64.const 1))))
        (local.set $d4 (i64.xor (local.get $c3) (i64.rotl (local.get $c0) (i64.const 1))))
        ;; Rho, pi and chi for destination row 0.
        (local.set $b0
          (i64.xor (i64.load offset=0 (global.get $keccak_scalar_alt)) (local.get $d0)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=48 (global.get $keccak_scalar_alt)) (local.get $d1)) (i64.const 44)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=96 (global.get $keccak_scalar_alt)) (local.get $d2)) (i64.const 43)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=144 (global.get $keccak_scalar_alt)) (local.get $d3)) (i64.const 21)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=192 (global.get $keccak_scalar_alt)) (local.get $d4)) (i64.const 14)))
        (local.set $negated (i64.xor (local.get $b2) (i64.const -1)))
        (i64.store offset=0 (global.get $a)
          (i64.xor (i64.xor (local.get $b0) (i64.or (local.get $b1) (local.get $b2))) (i64.load offset=24 (i32.add (global.get $round_constants) (local.get $round_offset)))))
        (i64.store offset=8 (global.get $a)
          (i64.xor (local.get $b1) (i64.or (local.get $negated) (local.get $b3))))
        (i64.store offset=16 (global.get $a)
          (i64.xor (local.get $b2) (i64.and (local.get $b3) (local.get $b4))))
        (i64.store offset=24 (global.get $a)
          (i64.xor (local.get $b3) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=32 (global.get $a)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 1.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=24 (global.get $keccak_scalar_alt)) (local.get $d3)) (i64.const 28)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=72 (global.get $keccak_scalar_alt)) (local.get $d4)) (i64.const 20)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=80 (global.get $keccak_scalar_alt)) (local.get $d0)) (i64.const 3)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=128 (global.get $keccak_scalar_alt)) (local.get $d1)) (i64.const 45)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=176 (global.get $keccak_scalar_alt)) (local.get $d2)) (i64.const 61)))
        (local.set $negated (i64.xor (local.get $b4) (i64.const -1)))
        (i64.store offset=40 (global.get $a)
          (i64.xor (local.get $b0) (i64.or (local.get $b1) (local.get $b2))))
        (i64.store offset=48 (global.get $a)
          (i64.xor (local.get $b1) (i64.and (local.get $b2) (local.get $b3))))
        (i64.store offset=56 (global.get $a)
          (i64.xor (local.get $b2) (i64.or (local.get $b3) (local.get $negated))))
        (i64.store offset=64 (global.get $a)
          (i64.xor (local.get $b3) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=72 (global.get $a)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 2.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=8 (global.get $keccak_scalar_alt)) (local.get $d1)) (i64.const 1)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=56 (global.get $keccak_scalar_alt)) (local.get $d2)) (i64.const 6)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=104 (global.get $keccak_scalar_alt)) (local.get $d3)) (i64.const 25)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=152 (global.get $keccak_scalar_alt)) (local.get $d4)) (i64.const 8)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=160 (global.get $keccak_scalar_alt)) (local.get $d0)) (i64.const 18)))
        (local.set $negated (i64.xor (local.get $b3) (i64.const -1)))
        (i64.store offset=80 (global.get $a)
          (i64.xor (local.get $b0) (i64.or (local.get $b1) (local.get $b2))))
        (i64.store offset=88 (global.get $a)
          (i64.xor (local.get $b1) (i64.and (local.get $b2) (local.get $b3))))
        (i64.store offset=96 (global.get $a)
          (i64.xor (local.get $b2) (i64.and (local.get $negated) (local.get $b4))))
        (i64.store offset=104 (global.get $a)
          (i64.xor (local.get $negated) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=112 (global.get $a)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 3.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=32 (global.get $keccak_scalar_alt)) (local.get $d4)) (i64.const 27)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=40 (global.get $keccak_scalar_alt)) (local.get $d0)) (i64.const 36)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=88 (global.get $keccak_scalar_alt)) (local.get $d1)) (i64.const 10)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=136 (global.get $keccak_scalar_alt)) (local.get $d2)) (i64.const 15)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=184 (global.get $keccak_scalar_alt)) (local.get $d3)) (i64.const 56)))
        (local.set $negated (i64.xor (local.get $b3) (i64.const -1)))
        (i64.store offset=120 (global.get $a)
          (i64.xor (local.get $b0) (i64.and (local.get $b1) (local.get $b2))))
        (i64.store offset=128 (global.get $a)
          (i64.xor (local.get $b1) (i64.or (local.get $b2) (local.get $b3))))
        (i64.store offset=136 (global.get $a)
          (i64.xor (local.get $b2) (i64.or (local.get $negated) (local.get $b4))))
        (i64.store offset=144 (global.get $a)
          (i64.xor (local.get $negated) (i64.and (local.get $b4) (local.get $b0))))
        (i64.store offset=152 (global.get $a)
          (i64.xor (local.get $b4) (i64.or (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 4.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=16 (global.get $keccak_scalar_alt)) (local.get $d2)) (i64.const 62)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=64 (global.get $keccak_scalar_alt)) (local.get $d3)) (i64.const 55)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=112 (global.get $keccak_scalar_alt)) (local.get $d4)) (i64.const 39)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=120 (global.get $keccak_scalar_alt)) (local.get $d0)) (i64.const 41)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=168 (global.get $keccak_scalar_alt)) (local.get $d1)) (i64.const 2)))
        (local.set $negated (i64.xor (local.get $b1) (i64.const -1)))
        (i64.store offset=160 (global.get $a)
          (i64.xor (local.get $b0) (i64.and (local.get $negated) (local.get $b2))))
        (i64.store offset=168 (global.get $a)
          (i64.xor (local.get $negated) (i64.or (local.get $b2) (local.get $b3))))
        (i64.store offset=176 (global.get $a)
          (i64.xor (local.get $b2) (i64.and (local.get $b3) (local.get $b4))))
        (i64.store offset=184 (global.get $a)
          (i64.xor (local.get $b3) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=192 (global.get $a)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        (local.set $round_offset (i32.add (local.get $round_offset) (i32.const 32)))
        (br_if $rounds (i32.lt_u (local.get $round_offset) (i32.const 192))))
      (br_if $blocks (i32.and (i32.ne (local.get $rate) (i32.const 0))
        (i32.ge_u (local.get $left) (local.get $rate)))))
    (call $keccak_toggle_lanes)
    (i32.sub (local.get $len) (local.get $left)))

  (func $keccak_p1600_24
    (drop (call $keccak_absorb_blocks (i32.const 0) (i32.const 0) (i32.const 0))))
