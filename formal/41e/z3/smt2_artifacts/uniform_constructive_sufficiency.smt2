; benchmark generated from python API
(set-info :status unknown)
(declare-fun L () Int)
(declare-fun C () Int)
(declare-fun n () Int)
(assert
 (let (($x12 (>= L 0)))
 (let (($x11 (>= C 0)))
 (let (($x10 (>= n 0)))
 (and $x10 $x11 $x12)))))
(assert
 (let ((?x25 (+ C (* 2 L))))
 (< ?x25 n)))
(assert
 (let (($x27 (and (> (- n L) 0) (<= (- n L) n) (< C (- n L)) (< (+ n C) (* 2 (- n L))) (<= (+ (- n L) L) n))))
(not $x27)))
(check-sat)
