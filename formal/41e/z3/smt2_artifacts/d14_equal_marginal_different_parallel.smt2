; benchmark generated from python API
(set-info :status unknown)
(declare-fun ja_3 () Bool)
(declare-fun ja_2 () Bool)
(declare-fun ja_1 () Bool)
(declare-fun ja_0 () Bool)
(declare-fun jb_3 () Bool)
(declare-fun jb_2 () Bool)
(declare-fun jb_1 () Bool)
(declare-fun jb_0 () Bool)
(assert
 (or ja_0 ja_1 ja_2 ja_3))
(assert
 (or jb_0 jb_1 jb_2 jb_3))
(assert
 (= (or ja_0 ja_1) (or jb_0 jb_1)))
(assert
 (= (or ja_2 ja_3) (or jb_2 jb_3)))
(assert
 (= (or ja_0 ja_2) (or jb_0 jb_2)))
(assert
 (= (or ja_1 ja_3) (or jb_1 jb_3)))
(assert
 (not ja_0))
(assert
 jb_0)
(check-sat)
