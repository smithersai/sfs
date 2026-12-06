; 0 absent, 1 merging mkdir, 2 clean mkdir, 3 put, 4 tombstone
(declare-const ops (Array Int Int))
(declare-const depth Int)
(declare-const k Int)
(assert (and (<= 0 k) (< k depth) (<= 2 (select ops k) 4)))
(check-sat)
; Reaching lower lookup requires passing every ancestor.
(assert (forall ((i Int)) (=> (and (<= 0 i) (< i depth)) (or (= (select ops i) 0) (= (select ops i) 1)))))
(check-sat)
