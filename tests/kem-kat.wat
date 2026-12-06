  ;; Expose the release HQC arithmetic leaf to the independent test oracle.
  (func (export "hqc_test_clmul128") (param $out i32) (param $a i32) (param $b i32)
    (call $hqc_clmul128 (local.get $out)
      (v128.load (local.get $a)) (v128.load (local.get $b))))
