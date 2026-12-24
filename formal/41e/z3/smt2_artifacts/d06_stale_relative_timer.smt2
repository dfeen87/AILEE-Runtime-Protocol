; benchmark generated from python API
(set-info :status unknown)
(declare-fun t0 () Int)
(declare-fun d () Int)
(declare-fun t1 () Int)
(declare-fun t () Int)
(assert
 (>= t0 0))
(assert
 (< t0 d))
(assert
 (> t1 t0))
(assert
 (>= t d))
(assert
 (< t (+ t1 (- d t0))))
(check-sat)
