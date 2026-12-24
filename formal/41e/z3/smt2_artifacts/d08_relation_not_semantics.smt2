; benchmark generated from python API
(set-info :status unknown)
(declare-fun x () Int)
(declare-fun y () Int)
(declare-fun w () Int)
(assert
 (>= x 0))
(assert
 (< x 4))
(assert
 (>= y 0))
(assert
 (< y 4))
(assert
 (= w (+ (* 4 x) y)))
(assert
 (and (distinct y (mod (+ x 1) 4)) true))
(check-sat)
