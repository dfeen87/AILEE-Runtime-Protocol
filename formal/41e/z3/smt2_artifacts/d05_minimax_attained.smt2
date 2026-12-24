; benchmark generated from python API
(set-info :status unknown)
(declare-fun p_accept_common_observation () Real)
(assert
 (= (/ 1.0 2.0) p_accept_common_observation))
(assert
 (= p_accept_common_observation (- 1.0 p_accept_common_observation)))
(check-sat)
