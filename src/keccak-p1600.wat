  ;; Keccak-f[1600] in x + 5*y order. The complemented representation
  ;; uses XKCP's lanes 1, 2, 8, 12, 17 and 20. Chi shares one NOT per row.
  ;; https://keccak.team/files/Keccak-implementation-3.2.pdf, section 2.2.
  (global $keccak_scalar_alt i32 (i32.const 200))

  (func $keccak_toggle_lanes
    (i64.store offset=8 (i32.const 0)
      (i64.xor (i64.load offset=8 (i32.const 0)) (i64.const -1)))
    (i64.store offset=16 (i32.const 0)
      (i64.xor (i64.load offset=16 (i32.const 0)) (i64.const -1)))
    (i64.store offset=64 (i32.const 0)
      (i64.xor (i64.load offset=64 (i32.const 0)) (i64.const -1)))
    (i64.store offset=96 (i32.const 0)
      (i64.xor (i64.load offset=96 (i32.const 0)) (i64.const -1)))
    (i64.store offset=136 (i32.const 0)
      (i64.xor (i64.load offset=136 (i32.const 0)) (i64.const -1)))
    (i64.store offset=160 (i32.const 0)
      (i64.xor (i64.load offset=160 (i32.const 0)) (i64.const -1))))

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
    (local $iota i64)
    (local $left i32)
    (local.set $left (local.get $len))
    (if (i32.lt_u (local.get $left) (local.get $rate)) (then (return (i32.const 0))))
    (call $keccak_toggle_lanes)
    (loop $blocks
      (if (local.get $rate)
        (then
          (v128.store offset=0 (i32.const 0)
            (v128.xor (v128.load offset=0 (i32.const 0))
              (v128.load offset=0 align=1 (local.get $in))))
          (v128.store offset=16 (i32.const 0)
            (v128.xor (v128.load offset=16 (i32.const 0))
              (v128.load offset=16 align=1 (local.get $in))))
          (v128.store offset=32 (i32.const 0)
            (v128.xor (v128.load offset=32 (i32.const 0))
              (v128.load offset=32 align=1 (local.get $in))))
          (v128.store offset=48 (i32.const 0)
            (v128.xor (v128.load offset=48 (i32.const 0))
              (v128.load offset=48 align=1 (local.get $in))))
          (if (i32.eq (local.get $rate) (i32.const 72))
            (then
              (i64.store offset=64 (i32.const 0)
                (i64.xor (i64.load offset=64 (i32.const 0))
                  (i64.load offset=64 align=1 (local.get $in)))))
            (else
              (v128.store offset=64 (i32.const 0)
                (v128.xor (v128.load offset=64 (i32.const 0))
                  (v128.load offset=64 align=1 (local.get $in))))
              (v128.store offset=80 (i32.const 0)
                (v128.xor (v128.load offset=80 (i32.const 0))
                  (v128.load offset=80 align=1 (local.get $in))))
              (v128.store offset=96 (i32.const 0)
                (v128.xor (v128.load offset=96 (i32.const 0))
                  (v128.load offset=96 align=1 (local.get $in))))
              (v128.store offset=112 (i32.const 0)
                (v128.xor (v128.load offset=112 (i32.const 0))
                  (v128.load offset=112 align=1 (local.get $in))))
              (if (i32.eq (local.get $rate) (i32.const 136))
                (then
                  (i64.store offset=128 (i32.const 0)
                    (i64.xor (i64.load offset=128 (i32.const 0))
                      (i64.load offset=128 align=1 (local.get $in)))))
                (else
                  (v128.store offset=128 (i32.const 0)
                    (v128.xor (v128.load offset=128 (i32.const 0))
                      (v128.load offset=128 align=1 (local.get $in))))
                  (v128.store offset=144 (i32.const 0)
                    (v128.xor (v128.load offset=144 (i32.const 0))
                      (v128.load offset=144 align=1 (local.get $in))))
                  (i64.store offset=160 (i32.const 0)
                    (i64.xor (i64.load offset=160 (i32.const 0))
                      (i64.load offset=160 align=1 (local.get $in))))))))
          (local.set $in (i32.add (local.get $in) (local.get $rate)))
          (local.set $left (i32.sub (local.get $left) (local.get $rate)))))
      (local.set $round_offset (i32.const 0))
      (loop $rounds
        ;; Load each public round constant before theta.
        ;; Round 1 of the group, offset 0 to 200.
        (local.set $iota (i64.load offset=768 (local.get $round_offset)))
        (local.set $c0
          (i64.xor (i64.xor (i64.load offset=0 (i32.const 0)) (i64.load offset=40 (i32.const 0)))
            (i64.xor (i64.load offset=80 (i32.const 0)) (i64.xor (i64.load offset=120 (i32.const 0)) (i64.load offset=160 (i32.const 0))))))
        (local.set $c1
          (i64.xor (i64.xor (i64.load offset=8 (i32.const 0)) (i64.load offset=48 (i32.const 0)))
            (i64.xor (i64.load offset=88 (i32.const 0)) (i64.xor (i64.load offset=128 (i32.const 0)) (i64.load offset=168 (i32.const 0))))))
        (local.set $c2
          (i64.xor (i64.xor (i64.load offset=16 (i32.const 0)) (i64.load offset=56 (i32.const 0)))
            (i64.xor (i64.load offset=96 (i32.const 0)) (i64.xor (i64.load offset=136 (i32.const 0)) (i64.load offset=176 (i32.const 0))))))
        (local.set $c3
          (i64.xor (i64.xor (i64.load offset=24 (i32.const 0)) (i64.load offset=64 (i32.const 0)))
            (i64.xor (i64.load offset=104 (i32.const 0)) (i64.xor (i64.load offset=144 (i32.const 0)) (i64.load offset=184 (i32.const 0))))))
        (local.set $c4
          (i64.xor (i64.xor (i64.load offset=32 (i32.const 0)) (i64.load offset=72 (i32.const 0)))
            (i64.xor (i64.load offset=112 (i32.const 0)) (i64.xor (i64.load offset=152 (i32.const 0)) (i64.load offset=192 (i32.const 0))))))
        (local.set $d0 (i64.xor (local.get $c4) (i64.rotl (local.get $c1) (i64.const 1))))
        (local.set $d1 (i64.xor (local.get $c0) (i64.rotl (local.get $c2) (i64.const 1))))
        (local.set $d2 (i64.xor (local.get $c1) (i64.rotl (local.get $c3) (i64.const 1))))
        (local.set $d3 (i64.xor (local.get $c2) (i64.rotl (local.get $c4) (i64.const 1))))
        (local.set $d4 (i64.xor (local.get $c3) (i64.rotl (local.get $c0) (i64.const 1))))
        ;; Rho, pi and chi for destination row 0.
        (local.set $b0
          (i64.xor (i64.load offset=0 (i32.const 0)) (local.get $d0)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=48 (i32.const 0)) (local.get $d1)) (i64.const 44)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=96 (i32.const 0)) (local.get $d2)) (i64.const 43)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=144 (i32.const 0)) (local.get $d3)) (i64.const 21)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=192 (i32.const 0)) (local.get $d4)) (i64.const 14)))
        (local.set $negated (i64.xor (local.get $b2) (i64.const -1)))
        (i64.store offset=200 (i32.const 0)
          (i64.xor (i64.xor (local.get $b0) (i64.or (local.get $b1) (local.get $b2))) (local.get $iota)))
        (i64.store offset=208 (i32.const 0)
          (i64.xor (local.get $b1) (i64.or (local.get $negated) (local.get $b3))))
        (i64.store offset=216 (i32.const 0)
          (i64.xor (local.get $b2) (i64.and (local.get $b3) (local.get $b4))))
        (i64.store offset=224 (i32.const 0)
          (i64.xor (local.get $b3) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=232 (i32.const 0)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 1.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=24 (i32.const 0)) (local.get $d3)) (i64.const 28)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=72 (i32.const 0)) (local.get $d4)) (i64.const 20)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=80 (i32.const 0)) (local.get $d0)) (i64.const 3)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=128 (i32.const 0)) (local.get $d1)) (i64.const 45)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=176 (i32.const 0)) (local.get $d2)) (i64.const 61)))
        (local.set $negated (i64.xor (local.get $b4) (i64.const -1)))
        (i64.store offset=240 (i32.const 0)
          (i64.xor (local.get $b0) (i64.or (local.get $b1) (local.get $b2))))
        (i64.store offset=248 (i32.const 0)
          (i64.xor (local.get $b1) (i64.and (local.get $b2) (local.get $b3))))
        (i64.store offset=256 (i32.const 0)
          (i64.xor (local.get $b2) (i64.or (local.get $b3) (local.get $negated))))
        (i64.store offset=264 (i32.const 0)
          (i64.xor (local.get $b3) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=272 (i32.const 0)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 2.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=8 (i32.const 0)) (local.get $d1)) (i64.const 1)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=56 (i32.const 0)) (local.get $d2)) (i64.const 6)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=104 (i32.const 0)) (local.get $d3)) (i64.const 25)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=152 (i32.const 0)) (local.get $d4)) (i64.const 8)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=160 (i32.const 0)) (local.get $d0)) (i64.const 18)))
        (local.set $negated (i64.xor (local.get $b3) (i64.const -1)))
        (i64.store offset=280 (i32.const 0)
          (i64.xor (local.get $b0) (i64.or (local.get $b1) (local.get $b2))))
        (i64.store offset=288 (i32.const 0)
          (i64.xor (local.get $b1) (i64.and (local.get $b2) (local.get $b3))))
        (i64.store offset=296 (i32.const 0)
          (i64.xor (local.get $b2) (i64.and (local.get $negated) (local.get $b4))))
        (i64.store offset=304 (i32.const 0)
          (i64.xor (local.get $negated) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=312 (i32.const 0)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 3.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=32 (i32.const 0)) (local.get $d4)) (i64.const 27)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=40 (i32.const 0)) (local.get $d0)) (i64.const 36)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=88 (i32.const 0)) (local.get $d1)) (i64.const 10)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=136 (i32.const 0)) (local.get $d2)) (i64.const 15)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=184 (i32.const 0)) (local.get $d3)) (i64.const 56)))
        (local.set $negated (i64.xor (local.get $b3) (i64.const -1)))
        (i64.store offset=320 (i32.const 0)
          (i64.xor (local.get $b0) (i64.and (local.get $b1) (local.get $b2))))
        (i64.store offset=328 (i32.const 0)
          (i64.xor (local.get $b1) (i64.or (local.get $b2) (local.get $b3))))
        (i64.store offset=336 (i32.const 0)
          (i64.xor (local.get $b2) (i64.or (local.get $negated) (local.get $b4))))
        (i64.store offset=344 (i32.const 0)
          (i64.xor (local.get $negated) (i64.and (local.get $b4) (local.get $b0))))
        (i64.store offset=352 (i32.const 0)
          (i64.xor (local.get $b4) (i64.or (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 4.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=16 (i32.const 0)) (local.get $d2)) (i64.const 62)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=64 (i32.const 0)) (local.get $d3)) (i64.const 55)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=112 (i32.const 0)) (local.get $d4)) (i64.const 39)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=120 (i32.const 0)) (local.get $d0)) (i64.const 41)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=168 (i32.const 0)) (local.get $d1)) (i64.const 2)))
        (local.set $negated (i64.xor (local.get $b1) (i64.const -1)))
        (i64.store offset=360 (i32.const 0)
          (i64.xor (local.get $b0) (i64.and (local.get $negated) (local.get $b2))))
        (i64.store offset=368 (i32.const 0)
          (i64.xor (local.get $negated) (i64.or (local.get $b2) (local.get $b3))))
        (i64.store offset=376 (i32.const 0)
          (i64.xor (local.get $b2) (i64.and (local.get $b3) (local.get $b4))))
        (i64.store offset=384 (i32.const 0)
          (i64.xor (local.get $b3) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=392 (i32.const 0)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        ;; Round 2 of the group, offset 200 to 0.
        (local.set $iota (i64.load offset=776 (local.get $round_offset)))
        (local.set $c0
          (i64.xor (i64.xor (i64.load offset=200 (i32.const 0)) (i64.load offset=240 (i32.const 0)))
            (i64.xor (i64.load offset=280 (i32.const 0)) (i64.xor (i64.load offset=320 (i32.const 0)) (i64.load offset=360 (i32.const 0))))))
        (local.set $c1
          (i64.xor (i64.xor (i64.load offset=208 (i32.const 0)) (i64.load offset=248 (i32.const 0)))
            (i64.xor (i64.load offset=288 (i32.const 0)) (i64.xor (i64.load offset=328 (i32.const 0)) (i64.load offset=368 (i32.const 0))))))
        (local.set $c2
          (i64.xor (i64.xor (i64.load offset=216 (i32.const 0)) (i64.load offset=256 (i32.const 0)))
            (i64.xor (i64.load offset=296 (i32.const 0)) (i64.xor (i64.load offset=336 (i32.const 0)) (i64.load offset=376 (i32.const 0))))))
        (local.set $c3
          (i64.xor (i64.xor (i64.load offset=224 (i32.const 0)) (i64.load offset=264 (i32.const 0)))
            (i64.xor (i64.load offset=304 (i32.const 0)) (i64.xor (i64.load offset=344 (i32.const 0)) (i64.load offset=384 (i32.const 0))))))
        (local.set $c4
          (i64.xor (i64.xor (i64.load offset=232 (i32.const 0)) (i64.load offset=272 (i32.const 0)))
            (i64.xor (i64.load offset=312 (i32.const 0)) (i64.xor (i64.load offset=352 (i32.const 0)) (i64.load offset=392 (i32.const 0))))))
        (local.set $d0 (i64.xor (local.get $c4) (i64.rotl (local.get $c1) (i64.const 1))))
        (local.set $d1 (i64.xor (local.get $c0) (i64.rotl (local.get $c2) (i64.const 1))))
        (local.set $d2 (i64.xor (local.get $c1) (i64.rotl (local.get $c3) (i64.const 1))))
        (local.set $d3 (i64.xor (local.get $c2) (i64.rotl (local.get $c4) (i64.const 1))))
        (local.set $d4 (i64.xor (local.get $c3) (i64.rotl (local.get $c0) (i64.const 1))))
        ;; Rho, pi and chi for destination row 0.
        (local.set $b0
          (i64.xor (i64.load offset=200 (i32.const 0)) (local.get $d0)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=248 (i32.const 0)) (local.get $d1)) (i64.const 44)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=296 (i32.const 0)) (local.get $d2)) (i64.const 43)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=344 (i32.const 0)) (local.get $d3)) (i64.const 21)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=392 (i32.const 0)) (local.get $d4)) (i64.const 14)))
        (local.set $negated (i64.xor (local.get $b2) (i64.const -1)))
        (i64.store offset=0 (i32.const 0)
          (i64.xor (i64.xor (local.get $b0) (i64.or (local.get $b1) (local.get $b2))) (local.get $iota)))
        (i64.store offset=8 (i32.const 0)
          (i64.xor (local.get $b1) (i64.or (local.get $negated) (local.get $b3))))
        (i64.store offset=16 (i32.const 0)
          (i64.xor (local.get $b2) (i64.and (local.get $b3) (local.get $b4))))
        (i64.store offset=24 (i32.const 0)
          (i64.xor (local.get $b3) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=32 (i32.const 0)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 1.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=224 (i32.const 0)) (local.get $d3)) (i64.const 28)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=272 (i32.const 0)) (local.get $d4)) (i64.const 20)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=280 (i32.const 0)) (local.get $d0)) (i64.const 3)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=328 (i32.const 0)) (local.get $d1)) (i64.const 45)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=376 (i32.const 0)) (local.get $d2)) (i64.const 61)))
        (local.set $negated (i64.xor (local.get $b4) (i64.const -1)))
        (i64.store offset=40 (i32.const 0)
          (i64.xor (local.get $b0) (i64.or (local.get $b1) (local.get $b2))))
        (i64.store offset=48 (i32.const 0)
          (i64.xor (local.get $b1) (i64.and (local.get $b2) (local.get $b3))))
        (i64.store offset=56 (i32.const 0)
          (i64.xor (local.get $b2) (i64.or (local.get $b3) (local.get $negated))))
        (i64.store offset=64 (i32.const 0)
          (i64.xor (local.get $b3) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=72 (i32.const 0)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 2.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=208 (i32.const 0)) (local.get $d1)) (i64.const 1)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=256 (i32.const 0)) (local.get $d2)) (i64.const 6)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=304 (i32.const 0)) (local.get $d3)) (i64.const 25)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=352 (i32.const 0)) (local.get $d4)) (i64.const 8)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=360 (i32.const 0)) (local.get $d0)) (i64.const 18)))
        (local.set $negated (i64.xor (local.get $b3) (i64.const -1)))
        (i64.store offset=80 (i32.const 0)
          (i64.xor (local.get $b0) (i64.or (local.get $b1) (local.get $b2))))
        (i64.store offset=88 (i32.const 0)
          (i64.xor (local.get $b1) (i64.and (local.get $b2) (local.get $b3))))
        (i64.store offset=96 (i32.const 0)
          (i64.xor (local.get $b2) (i64.and (local.get $negated) (local.get $b4))))
        (i64.store offset=104 (i32.const 0)
          (i64.xor (local.get $negated) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=112 (i32.const 0)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 3.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=232 (i32.const 0)) (local.get $d4)) (i64.const 27)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=240 (i32.const 0)) (local.get $d0)) (i64.const 36)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=288 (i32.const 0)) (local.get $d1)) (i64.const 10)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=336 (i32.const 0)) (local.get $d2)) (i64.const 15)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=384 (i32.const 0)) (local.get $d3)) (i64.const 56)))
        (local.set $negated (i64.xor (local.get $b3) (i64.const -1)))
        (i64.store offset=120 (i32.const 0)
          (i64.xor (local.get $b0) (i64.and (local.get $b1) (local.get $b2))))
        (i64.store offset=128 (i32.const 0)
          (i64.xor (local.get $b1) (i64.or (local.get $b2) (local.get $b3))))
        (i64.store offset=136 (i32.const 0)
          (i64.xor (local.get $b2) (i64.or (local.get $negated) (local.get $b4))))
        (i64.store offset=144 (i32.const 0)
          (i64.xor (local.get $negated) (i64.and (local.get $b4) (local.get $b0))))
        (i64.store offset=152 (i32.const 0)
          (i64.xor (local.get $b4) (i64.or (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 4.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=216 (i32.const 0)) (local.get $d2)) (i64.const 62)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=264 (i32.const 0)) (local.get $d3)) (i64.const 55)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=312 (i32.const 0)) (local.get $d4)) (i64.const 39)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=320 (i32.const 0)) (local.get $d0)) (i64.const 41)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=368 (i32.const 0)) (local.get $d1)) (i64.const 2)))
        (local.set $negated (i64.xor (local.get $b1) (i64.const -1)))
        (i64.store offset=160 (i32.const 0)
          (i64.xor (local.get $b0) (i64.and (local.get $negated) (local.get $b2))))
        (i64.store offset=168 (i32.const 0)
          (i64.xor (local.get $negated) (i64.or (local.get $b2) (local.get $b3))))
        (i64.store offset=176 (i32.const 0)
          (i64.xor (local.get $b2) (i64.and (local.get $b3) (local.get $b4))))
        (i64.store offset=184 (i32.const 0)
          (i64.xor (local.get $b3) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=192 (i32.const 0)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        ;; Round 3 of the group, offset 0 to 200.
        (local.set $iota (i64.load offset=784 (local.get $round_offset)))
        (local.set $c0
          (i64.xor (i64.xor (i64.load offset=0 (i32.const 0)) (i64.load offset=40 (i32.const 0)))
            (i64.xor (i64.load offset=80 (i32.const 0)) (i64.xor (i64.load offset=120 (i32.const 0)) (i64.load offset=160 (i32.const 0))))))
        (local.set $c1
          (i64.xor (i64.xor (i64.load offset=8 (i32.const 0)) (i64.load offset=48 (i32.const 0)))
            (i64.xor (i64.load offset=88 (i32.const 0)) (i64.xor (i64.load offset=128 (i32.const 0)) (i64.load offset=168 (i32.const 0))))))
        (local.set $c2
          (i64.xor (i64.xor (i64.load offset=16 (i32.const 0)) (i64.load offset=56 (i32.const 0)))
            (i64.xor (i64.load offset=96 (i32.const 0)) (i64.xor (i64.load offset=136 (i32.const 0)) (i64.load offset=176 (i32.const 0))))))
        (local.set $c3
          (i64.xor (i64.xor (i64.load offset=24 (i32.const 0)) (i64.load offset=64 (i32.const 0)))
            (i64.xor (i64.load offset=104 (i32.const 0)) (i64.xor (i64.load offset=144 (i32.const 0)) (i64.load offset=184 (i32.const 0))))))
        (local.set $c4
          (i64.xor (i64.xor (i64.load offset=32 (i32.const 0)) (i64.load offset=72 (i32.const 0)))
            (i64.xor (i64.load offset=112 (i32.const 0)) (i64.xor (i64.load offset=152 (i32.const 0)) (i64.load offset=192 (i32.const 0))))))
        (local.set $d0 (i64.xor (local.get $c4) (i64.rotl (local.get $c1) (i64.const 1))))
        (local.set $d1 (i64.xor (local.get $c0) (i64.rotl (local.get $c2) (i64.const 1))))
        (local.set $d2 (i64.xor (local.get $c1) (i64.rotl (local.get $c3) (i64.const 1))))
        (local.set $d3 (i64.xor (local.get $c2) (i64.rotl (local.get $c4) (i64.const 1))))
        (local.set $d4 (i64.xor (local.get $c3) (i64.rotl (local.get $c0) (i64.const 1))))
        ;; Rho, pi and chi for destination row 0.
        (local.set $b0
          (i64.xor (i64.load offset=0 (i32.const 0)) (local.get $d0)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=48 (i32.const 0)) (local.get $d1)) (i64.const 44)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=96 (i32.const 0)) (local.get $d2)) (i64.const 43)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=144 (i32.const 0)) (local.get $d3)) (i64.const 21)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=192 (i32.const 0)) (local.get $d4)) (i64.const 14)))
        (local.set $negated (i64.xor (local.get $b2) (i64.const -1)))
        (i64.store offset=200 (i32.const 0)
          (i64.xor (i64.xor (local.get $b0) (i64.or (local.get $b1) (local.get $b2))) (local.get $iota)))
        (i64.store offset=208 (i32.const 0)
          (i64.xor (local.get $b1) (i64.or (local.get $negated) (local.get $b3))))
        (i64.store offset=216 (i32.const 0)
          (i64.xor (local.get $b2) (i64.and (local.get $b3) (local.get $b4))))
        (i64.store offset=224 (i32.const 0)
          (i64.xor (local.get $b3) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=232 (i32.const 0)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 1.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=24 (i32.const 0)) (local.get $d3)) (i64.const 28)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=72 (i32.const 0)) (local.get $d4)) (i64.const 20)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=80 (i32.const 0)) (local.get $d0)) (i64.const 3)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=128 (i32.const 0)) (local.get $d1)) (i64.const 45)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=176 (i32.const 0)) (local.get $d2)) (i64.const 61)))
        (local.set $negated (i64.xor (local.get $b4) (i64.const -1)))
        (i64.store offset=240 (i32.const 0)
          (i64.xor (local.get $b0) (i64.or (local.get $b1) (local.get $b2))))
        (i64.store offset=248 (i32.const 0)
          (i64.xor (local.get $b1) (i64.and (local.get $b2) (local.get $b3))))
        (i64.store offset=256 (i32.const 0)
          (i64.xor (local.get $b2) (i64.or (local.get $b3) (local.get $negated))))
        (i64.store offset=264 (i32.const 0)
          (i64.xor (local.get $b3) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=272 (i32.const 0)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 2.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=8 (i32.const 0)) (local.get $d1)) (i64.const 1)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=56 (i32.const 0)) (local.get $d2)) (i64.const 6)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=104 (i32.const 0)) (local.get $d3)) (i64.const 25)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=152 (i32.const 0)) (local.get $d4)) (i64.const 8)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=160 (i32.const 0)) (local.get $d0)) (i64.const 18)))
        (local.set $negated (i64.xor (local.get $b3) (i64.const -1)))
        (i64.store offset=280 (i32.const 0)
          (i64.xor (local.get $b0) (i64.or (local.get $b1) (local.get $b2))))
        (i64.store offset=288 (i32.const 0)
          (i64.xor (local.get $b1) (i64.and (local.get $b2) (local.get $b3))))
        (i64.store offset=296 (i32.const 0)
          (i64.xor (local.get $b2) (i64.and (local.get $negated) (local.get $b4))))
        (i64.store offset=304 (i32.const 0)
          (i64.xor (local.get $negated) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=312 (i32.const 0)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 3.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=32 (i32.const 0)) (local.get $d4)) (i64.const 27)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=40 (i32.const 0)) (local.get $d0)) (i64.const 36)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=88 (i32.const 0)) (local.get $d1)) (i64.const 10)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=136 (i32.const 0)) (local.get $d2)) (i64.const 15)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=184 (i32.const 0)) (local.get $d3)) (i64.const 56)))
        (local.set $negated (i64.xor (local.get $b3) (i64.const -1)))
        (i64.store offset=320 (i32.const 0)
          (i64.xor (local.get $b0) (i64.and (local.get $b1) (local.get $b2))))
        (i64.store offset=328 (i32.const 0)
          (i64.xor (local.get $b1) (i64.or (local.get $b2) (local.get $b3))))
        (i64.store offset=336 (i32.const 0)
          (i64.xor (local.get $b2) (i64.or (local.get $negated) (local.get $b4))))
        (i64.store offset=344 (i32.const 0)
          (i64.xor (local.get $negated) (i64.and (local.get $b4) (local.get $b0))))
        (i64.store offset=352 (i32.const 0)
          (i64.xor (local.get $b4) (i64.or (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 4.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=16 (i32.const 0)) (local.get $d2)) (i64.const 62)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=64 (i32.const 0)) (local.get $d3)) (i64.const 55)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=112 (i32.const 0)) (local.get $d4)) (i64.const 39)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=120 (i32.const 0)) (local.get $d0)) (i64.const 41)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=168 (i32.const 0)) (local.get $d1)) (i64.const 2)))
        (local.set $negated (i64.xor (local.get $b1) (i64.const -1)))
        (i64.store offset=360 (i32.const 0)
          (i64.xor (local.get $b0) (i64.and (local.get $negated) (local.get $b2))))
        (i64.store offset=368 (i32.const 0)
          (i64.xor (local.get $negated) (i64.or (local.get $b2) (local.get $b3))))
        (i64.store offset=376 (i32.const 0)
          (i64.xor (local.get $b2) (i64.and (local.get $b3) (local.get $b4))))
        (i64.store offset=384 (i32.const 0)
          (i64.xor (local.get $b3) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=392 (i32.const 0)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        ;; Round 4 of the group, offset 200 to 0.
        (local.set $iota (i64.load offset=792 (local.get $round_offset)))
        (local.set $c0
          (i64.xor (i64.xor (i64.load offset=200 (i32.const 0)) (i64.load offset=240 (i32.const 0)))
            (i64.xor (i64.load offset=280 (i32.const 0)) (i64.xor (i64.load offset=320 (i32.const 0)) (i64.load offset=360 (i32.const 0))))))
        (local.set $c1
          (i64.xor (i64.xor (i64.load offset=208 (i32.const 0)) (i64.load offset=248 (i32.const 0)))
            (i64.xor (i64.load offset=288 (i32.const 0)) (i64.xor (i64.load offset=328 (i32.const 0)) (i64.load offset=368 (i32.const 0))))))
        (local.set $c2
          (i64.xor (i64.xor (i64.load offset=216 (i32.const 0)) (i64.load offset=256 (i32.const 0)))
            (i64.xor (i64.load offset=296 (i32.const 0)) (i64.xor (i64.load offset=336 (i32.const 0)) (i64.load offset=376 (i32.const 0))))))
        (local.set $c3
          (i64.xor (i64.xor (i64.load offset=224 (i32.const 0)) (i64.load offset=264 (i32.const 0)))
            (i64.xor (i64.load offset=304 (i32.const 0)) (i64.xor (i64.load offset=344 (i32.const 0)) (i64.load offset=384 (i32.const 0))))))
        (local.set $c4
          (i64.xor (i64.xor (i64.load offset=232 (i32.const 0)) (i64.load offset=272 (i32.const 0)))
            (i64.xor (i64.load offset=312 (i32.const 0)) (i64.xor (i64.load offset=352 (i32.const 0)) (i64.load offset=392 (i32.const 0))))))
        (local.set $d0 (i64.xor (local.get $c4) (i64.rotl (local.get $c1) (i64.const 1))))
        (local.set $d1 (i64.xor (local.get $c0) (i64.rotl (local.get $c2) (i64.const 1))))
        (local.set $d2 (i64.xor (local.get $c1) (i64.rotl (local.get $c3) (i64.const 1))))
        (local.set $d3 (i64.xor (local.get $c2) (i64.rotl (local.get $c4) (i64.const 1))))
        (local.set $d4 (i64.xor (local.get $c3) (i64.rotl (local.get $c0) (i64.const 1))))
        ;; Rho, pi and chi for destination row 0.
        (local.set $b0
          (i64.xor (i64.load offset=200 (i32.const 0)) (local.get $d0)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=248 (i32.const 0)) (local.get $d1)) (i64.const 44)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=296 (i32.const 0)) (local.get $d2)) (i64.const 43)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=344 (i32.const 0)) (local.get $d3)) (i64.const 21)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=392 (i32.const 0)) (local.get $d4)) (i64.const 14)))
        (local.set $negated (i64.xor (local.get $b2) (i64.const -1)))
        (i64.store offset=0 (i32.const 0)
          (i64.xor (i64.xor (local.get $b0) (i64.or (local.get $b1) (local.get $b2))) (local.get $iota)))
        (i64.store offset=8 (i32.const 0)
          (i64.xor (local.get $b1) (i64.or (local.get $negated) (local.get $b3))))
        (i64.store offset=16 (i32.const 0)
          (i64.xor (local.get $b2) (i64.and (local.get $b3) (local.get $b4))))
        (i64.store offset=24 (i32.const 0)
          (i64.xor (local.get $b3) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=32 (i32.const 0)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 1.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=224 (i32.const 0)) (local.get $d3)) (i64.const 28)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=272 (i32.const 0)) (local.get $d4)) (i64.const 20)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=280 (i32.const 0)) (local.get $d0)) (i64.const 3)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=328 (i32.const 0)) (local.get $d1)) (i64.const 45)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=376 (i32.const 0)) (local.get $d2)) (i64.const 61)))
        (local.set $negated (i64.xor (local.get $b4) (i64.const -1)))
        (i64.store offset=40 (i32.const 0)
          (i64.xor (local.get $b0) (i64.or (local.get $b1) (local.get $b2))))
        (i64.store offset=48 (i32.const 0)
          (i64.xor (local.get $b1) (i64.and (local.get $b2) (local.get $b3))))
        (i64.store offset=56 (i32.const 0)
          (i64.xor (local.get $b2) (i64.or (local.get $b3) (local.get $negated))))
        (i64.store offset=64 (i32.const 0)
          (i64.xor (local.get $b3) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=72 (i32.const 0)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 2.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=208 (i32.const 0)) (local.get $d1)) (i64.const 1)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=256 (i32.const 0)) (local.get $d2)) (i64.const 6)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=304 (i32.const 0)) (local.get $d3)) (i64.const 25)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=352 (i32.const 0)) (local.get $d4)) (i64.const 8)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=360 (i32.const 0)) (local.get $d0)) (i64.const 18)))
        (local.set $negated (i64.xor (local.get $b3) (i64.const -1)))
        (i64.store offset=80 (i32.const 0)
          (i64.xor (local.get $b0) (i64.or (local.get $b1) (local.get $b2))))
        (i64.store offset=88 (i32.const 0)
          (i64.xor (local.get $b1) (i64.and (local.get $b2) (local.get $b3))))
        (i64.store offset=96 (i32.const 0)
          (i64.xor (local.get $b2) (i64.and (local.get $negated) (local.get $b4))))
        (i64.store offset=104 (i32.const 0)
          (i64.xor (local.get $negated) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=112 (i32.const 0)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 3.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=232 (i32.const 0)) (local.get $d4)) (i64.const 27)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=240 (i32.const 0)) (local.get $d0)) (i64.const 36)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=288 (i32.const 0)) (local.get $d1)) (i64.const 10)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=336 (i32.const 0)) (local.get $d2)) (i64.const 15)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=384 (i32.const 0)) (local.get $d3)) (i64.const 56)))
        (local.set $negated (i64.xor (local.get $b3) (i64.const -1)))
        (i64.store offset=120 (i32.const 0)
          (i64.xor (local.get $b0) (i64.and (local.get $b1) (local.get $b2))))
        (i64.store offset=128 (i32.const 0)
          (i64.xor (local.get $b1) (i64.or (local.get $b2) (local.get $b3))))
        (i64.store offset=136 (i32.const 0)
          (i64.xor (local.get $b2) (i64.or (local.get $negated) (local.get $b4))))
        (i64.store offset=144 (i32.const 0)
          (i64.xor (local.get $negated) (i64.and (local.get $b4) (local.get $b0))))
        (i64.store offset=152 (i32.const 0)
          (i64.xor (local.get $b4) (i64.or (local.get $b0) (local.get $b1))))
        ;; Rho, pi and chi for destination row 4.
        (local.set $b0
          (i64.rotl (i64.xor (i64.load offset=216 (i32.const 0)) (local.get $d2)) (i64.const 62)))
        (local.set $b1
          (i64.rotl (i64.xor (i64.load offset=264 (i32.const 0)) (local.get $d3)) (i64.const 55)))
        (local.set $b2
          (i64.rotl (i64.xor (i64.load offset=312 (i32.const 0)) (local.get $d4)) (i64.const 39)))
        (local.set $b3
          (i64.rotl (i64.xor (i64.load offset=320 (i32.const 0)) (local.get $d0)) (i64.const 41)))
        (local.set $b4
          (i64.rotl (i64.xor (i64.load offset=368 (i32.const 0)) (local.get $d1)) (i64.const 2)))
        (local.set $negated (i64.xor (local.get $b1) (i64.const -1)))
        (i64.store offset=160 (i32.const 0)
          (i64.xor (local.get $b0) (i64.and (local.get $negated) (local.get $b2))))
        (i64.store offset=168 (i32.const 0)
          (i64.xor (local.get $negated) (i64.or (local.get $b2) (local.get $b3))))
        (i64.store offset=176 (i32.const 0)
          (i64.xor (local.get $b2) (i64.and (local.get $b3) (local.get $b4))))
        (i64.store offset=184 (i32.const 0)
          (i64.xor (local.get $b3) (i64.or (local.get $b4) (local.get $b0))))
        (i64.store offset=192 (i32.const 0)
          (i64.xor (local.get $b4) (i64.and (local.get $b0) (local.get $b1))))
        (local.set $round_offset (i32.add (local.get $round_offset) (i32.const 32)))
        (br_if $rounds (i32.lt_u (local.get $round_offset) (i32.const 192))))
      (br_if $blocks (i32.and (i32.ne (local.get $rate) (i32.const 0))
        (i32.ge_u (local.get $left) (local.get $rate)))))
    (call $keccak_toggle_lanes)
    (i32.sub (local.get $len) (local.get $left)))

  (func $keccak_p1600_24
    (drop (call $keccak_absorb_blocks (i32.const 0) (i32.const 0) (i32.const 0))))
