; benchmark generated from python API
(set-info :status unknown)
(declare-fun L () Int)
(declare-fun C () Int)
(declare-fun n () Int)
(declare-fun q () Int)
(assert
 (let (($x12 (>= L 0)))
 (let (($x11 (>= C 0)))
 (let (($x10 (>= n 0)))
 (and $x10 $x11 $x12)))))
(assert
 (and (> q 0) (<= q n) (< C q) (< (+ n C) (* 2 q)) (<= (+ q L) n)))
(assert
 (>= (+ C (* 2 L)) n))
(check-sat)
