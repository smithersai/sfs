namespace SfsPath

def safe (s : String) : Bool :=
  s != "" && s != "." && s != ".." && !s.contains '\x00'

def valid (p : String) : Bool :=
  p.utf8ByteSize <= 65535 && (p.splitOn "/").all safe

theorem confined (p : String) (h : valid p = true) :
    ".." ∉ p.splitOn "/" := by
  simp only [valid, Bool.and_eq_true, List.all_eq_true] at h
  intro mem
  have bad := h.2 ".." mem
  simp [safe] at bad

theorem ordinary : safe "src" = true := by native_decide

end SfsPath
