; benchmark generated from python API
(set-info :status unknown)
(declare-fun q () Int)
(assert
 (let (($x16 (<= q 8)))
 (let (($x14 (> q 0)))
 (and $x14 $x16 (> q 2) (> (* 2 q) 10) (<= (+ q 2) 8)))))
(assert
 (let (($x14 (> q 0)))
(let (($x16 (<= q 8)))
(and $x14 $x16 $x14 (> (* 2 q) 8) (<= (+ q 3) 8)))))
(check-sat)
