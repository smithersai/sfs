/-
  SfsFormal.Overlay — Machine-checked Lean 4 reference model for `sfs` Layers 2 & 3.

  Models:
  - Immutable Layer 2 base tree (`BaseTree`)
  - Mutable Layer 3 CitC Copy-on-Write overlay (`Overlay`) with whiteout tombstones,
    ancestor shadowing, scratch-path isolation, read-only ACLs, `advanceBase`, and WAL recovery.

  Every theorem below is proven without placeholders and checked by `lake build`.
-/

namespace SfsFormal

abbrev Path := List String

inductive EntryKind where
  | file
  | dir
  | symlink
  deriving DecidableEq, Repr

structure Entry where
  kind : EntryKind
  mode : Nat
  payloadHash : String
  deriving DecidableEq, Repr

inductive UpperOp where
  | put (entry : Entry)
  | tombstone
  deriving DecidableEq, Repr

/-- Exact match to `overlay.zig:isScratchPath`. -/
def isScratchSeg (s : String) : Bool :=
  s == "node_modules" || s == ".git" || s == ".jj" ||
  s == ".zig-cache" || s == "zig-out" || s == "target" ||
  s == "dist" || s == ".next" || s == ".flows"

def isScratchPath (p : Path) : Bool :=
  p.any isScratchSeg

/-- All strict prefixes (ancestors) of a path, excluding empty root. -/
def strictAncestors : Path → List Path
  | [] => []
  | [_] => []
  | seg :: rest => [seg] :: (strictAncestors rest).map (seg :: ·)

structure UpperEntry where
  op : UpperOp
  isScratch : Bool
  deriving DecidableEq, Repr

/-- Layer 2 immutable base tree: total map `Path → Option Entry`. -/
abbrev BaseTree := Path → Option Entry

/-- Layer 3 CitC overlay state machine. -/
structure Overlay where
  base : BaseTree
  upper : Path → Option UpperEntry
  writable : Bool

def isTombstone (ov : Overlay) (p : Path) : Bool :=
  match ov.upper p with
  | some ⟨UpperOp.tombstone, _⟩ => true
  | _ => false

/-- Exact match to `overlay.zig:isLowerShadowed` (`u.op != .mkdir`):
    any tombstone, file, or symlink in upper shadows lower descendants under `p`. -/
def isNonDirUpper (ov : Overlay) (p : Path) : Bool :=
  match ov.upper p with
  | some ⟨UpperOp.tombstone, _⟩ => true
  | some ⟨UpperOp.put e, _⟩ => e.kind != EntryKind.dir
  | none => false

/-- True iff some strict ancestor of `p` carries a non-directory entry (tombstone, file, or symlink) in upper. -/
def isLowerShadowed (ov : Overlay) (p : Path) : Bool :=
  (strictAncestors p).any (isNonDirUpper ov)

/-- Exact lookup semantics of `RepoOverlay.getattr` / `readFile`. -/
def lookup (ov : Overlay) (p : Path) : Option Entry :=
  match ov.upper p with
  | some ⟨UpperOp.put e, _⟩ => some e
  | some ⟨UpperOp.tombstone, _⟩ => none
  | none =>
    if isLowerShadowed ov p then none
    else ov.base p

def setUpper (ov : Overlay) (p : Path) (u : Option UpperEntry) : Overlay :=
  { ov with upper := fun q => if q == p then u else ov.upper q }

def canWrite (ov : Overlay) (p : Path) : Bool :=
  ov.writable || isScratchPath p

/-- `createFile` / `writeAt` CoW transition. -/
def createFile (ov : Overlay) (p : Path) (e : Entry) : Option Overlay :=
  if canWrite ov p then
    some (setUpper ov p (some ⟨UpperOp.put e, isScratchPath p⟩))
  else
    none

/-- `unlink` transition: tombstones if present in base, otherwise removes from upper. -/
def unlink (ov : Overlay) (p : Path) : Option Overlay :=
  if canWrite ov p then
    match ov.base p with
    | some _ => some (setUpper ov p (some ⟨UpperOp.tombstone, isScratchPath p⟩))
    | none => some (setUpper ov p none)
  else
    none

/-- `mkdir` over a previously deleted lower directory tombstones all lower descendants. -/
def isStrictPrefix (dir p : Path) : Bool :=
  dir.length < p.length && dir == p.take dir.length

def mkdirClean (ov : Overlay) (dir : Path) (dirEntry : Entry) : Option Overlay :=
  if canWrite ov dir then
    some {
      ov with
      upper := fun q =>
        if q == dir then
          some ⟨UpperOp.put dirEntry, isScratchPath dir⟩
        else if isStrictPrefix dir q && (ov.upper q).isNone then
          match ov.base q with
          | some _ => some ⟨UpperOp.tombstone, isScratchPath q⟩
          | none => none
        else
          ov.upper q
    }
  else
    none

/-- `advanceBase`: swap base tree and drop all non-scratch upper entries (keeping scratch). -/
def advanceBase (ov : Overlay) (newBase : BaseTree) : Overlay :=
  {
    base := newBase
    writable := ov.writable
    upper := fun q =>
      match ov.upper q with
      | some u => if u.isScratch then some u else none
      | none => none
  }

/-- Tracked-only projection of the upper map (what `exportDirtyDelta` and `encodeWal` emit). -/
def exportTrackedUpper (ov : Overlay) : Path → Option UpperEntry :=
  fun q =>
    match ov.upper q with
    | some u => if u.isScratch then none else some u
    | none => none

/-- Replaying a WAL onto a fresh overlay with the same base tree. -/
def replayWal (base : BaseTree) (writable : Bool) (wal : Path → Option UpperEntry) : Overlay :=
  { base := base, upper := wal, writable := writable }

/-! ## Helper Lemma -/

private theorem list_any_ext {α : Type} (l : List α) (f g : α → Bool)
    (h : ∀ x ∈ l, f x = g x) : l.any f = l.any g := by
  induction l with
  | nil => rfl
  | cons x xs ih =>
    simp only [List.any_cons]
    rw [h x List.mem_cons_self]
    rw [ih (fun y hy => h y (List.mem_cons_of_mem x hy))]

/-! ## Machine-Checked Correctness Theorems -/

/-- Theorem 1: A tombstone at `p` always hides `p`, regardless of `base`. -/
theorem tombstone_shadows_lower (ov : Overlay) (p : Path)
    (ht : ov.upper p = some ⟨UpperOp.tombstone, isScratchPath p⟩) :
    lookup ov p = none := by
  unfold lookup
  rw [ht]

/-- Theorem 2: A tombstone at any strict ancestor shadows untouched lower descendants. -/
theorem ancestor_tombstone_shadows_lower (ov : Overlay) (p a : Path)
    (hnone : ov.upper p = none)
    (hanc : a ∈ strictAncestors p)
    (ht : isTombstone ov a = true) :
    lookup ov p = none := by
  unfold lookup
  rw [hnone]
  have hnd : isNonDirUpper ov a = true := by
    unfold isTombstone at ht
    unfold isNonDirUpper
    cases hua : ov.upper a with
    | none => rw [hua] at ht; cases ht
    | some u =>
      rw [hua] at ht
      cases u with
      | mk op _ =>
        cases op with
        | put _ => cases ht
        | tombstone => rfl
  have hshad : isLowerShadowed ov p = true := by
    unfold isLowerShadowed
    exact List.any_eq_true.mpr ⟨a, hanc, hnd⟩
  rw [hshad]
  rfl

/-- Theorem 3: Write-then-read (`createFile`) returns the exact written entry. -/
theorem createFile_read_your_writes (ov ov' : Overlay) (p : Path) (e : Entry)
    (h : createFile ov p e = some ov') :
    lookup ov' p = some e := by
  unfold createFile at h
  split at h
  · injection h with h_eq
    subst h_eq
    unfold lookup setUpper
    simp
  · cases h

/-- Theorem 4: `createFile` at `p` preserves `lookup` at every unrelated path `q ≠ p`
    (when `p` is not a strict ancestor of `q`). -/
theorem createFile_preserves_other (ov ov' : Overlay) (p q : Path) (e : Entry)
    (h : createFile ov p e = some ov')
    (hne : q ≠ p)
    (hnot_anc : p ∉ strictAncestors q) :
    lookup ov' q = lookup ov q := by
  unfold createFile at h
  split at h
  · injection h with h_eq
    subst h_eq
    unfold lookup setUpper
    have hqp : (q == p) = false := beq_false_of_ne hne
    simp only [hqp, Bool.false_eq_true, ↓reduceIte]
    cases hu : ov.upper q with
    | some u =>
      cases u with
      | mk op _ => cases op <;> rfl
    | none =>
      have hshad : isLowerShadowed { base := ov.base, upper := fun x => if x == p then some ⟨UpperOp.put e, isScratchPath p⟩ else ov.upper x, writable := ov.writable } q = isLowerShadowed ov q := by
        unfold isLowerShadowed
        apply list_any_ext
        intro a ha
        have hap : a ≠ p := fun heq => hnot_anc (heq ▸ ha)
        unfold isNonDirUpper
        simp [beq_false_of_ne hap]
      rw [hshad]
  · cases h

/-- Theorem 5: `unlink` at `p` always makes `lookup ov' p = none`. -/
theorem unlink_hides_path (ov ov' : Overlay) (p : Path)
    (h : unlink ov p = some ov') :
    lookup ov' p = none := by
  unfold unlink at h
  split at h
  · cases hbase : ov.base p with
    | some e =>
      rw [hbase] at h
      injection h with h_eq
      subst h_eq
      unfold lookup setUpper
      simp
    | none =>
      rw [hbase] at h
      injection h with h_eq
      subst h_eq
      unfold lookup setUpper
      simp [hbase]
  · cases h

/-- Theorem 6: Recreating a directory with `mkdirClean` never resurrects untouched lower descendants. -/
theorem mkdirClean_never_resurrects_lower_descendants (ov ov' : Overlay) (dir child : Path) (de : Entry)
    (h : mkdirClean ov dir de = some ov')
    (hpref : isStrictPrefix dir child = true)
    (hnone : ov.upper child = none) :
    lookup ov' child = none := by
  unfold mkdirClean at h
  split at h
  · injection h with h_eq
    subst h_eq
    have hne : (child == dir) = false := by
      unfold isStrictPrefix at hpref
      have hlt : dir.length < child.length := of_decide_eq_true ((Bool.and_eq_true _ _).mp hpref).1
      exact beq_false_of_ne (fun heq => Nat.lt_irrefl _ (heq ▸ hlt))
    unfold lookup
    simp only [hne, Bool.false_eq_true, ↓reduceIte, hpref, hnone, Option.isNone_none, Bool.and_self]
    cases hbase : ov.base child with
    | some _ => rfl
    | none => simp
  · cases h

/-- Theorem 7: Read-only ACL (`writable = false`) blocks ALL tracked mutations. -/
theorem readonly_acl_blocks_tracked_create (ov : Overlay) (p : Path) (e : Entry)
    (hro : ov.writable = false)
    (htracked : isScratchPath p = false) :
    createFile ov p e = none := by
  unfold createFile canWrite
  rw [hro, htracked]
  rfl

theorem readonly_acl_blocks_tracked_unlink (ov : Overlay) (p : Path)
    (hro : ov.writable = false)
    (htracked : isScratchPath p = false) :
    unlink ov p = none := by
  unfold unlink canWrite
  rw [hro, htracked]
  rfl

/-- Theorem 8: Scratch paths NEVER appear in `exportTrackedUpper`. -/
theorem scratch_excluded_from_export (ov : Overlay) (p : Path)
    (hinv : ∀ q u, ov.upper q = some u → u.isScratch = isScratchPath q)
    (hscratch : isScratchPath p = true) :
    exportTrackedUpper ov p = none := by
  unfold exportTrackedUpper
  cases hu : ov.upper p with
  | none => rfl
  | some u =>
    have hs : u.isScratch = true := by rw [hinv p u hu, hscratch]
    simp [hs]

/-- Theorem 9: `advanceBase` clears every tracked upper entry while preserving every scratch entry. -/
theorem advanceBase_clears_tracked (ov : Overlay) (newBase : BaseTree) (p : Path)
    (hinv : ∀ q u, ov.upper q = some u → u.isScratch = isScratchPath q)
    (htracked : isScratchPath p = false) :
    (advanceBase ov newBase).upper p = none := by
  unfold advanceBase
  dsimp only
  cases hu : ov.upper p with
  | none => rfl
  | some u =>
    have hs : u.isScratch = false := by rw [hinv p u hu, htracked]
    simp [hs]

theorem advanceBase_preserves_scratch (ov : Overlay) (newBase : BaseTree) (p : Path) (u : UpperEntry)
    (hu : ov.upper p = some u)
    (hscratch : u.isScratch = true) :
    (advanceBase ov newBase).upper p = some u := by
  unfold advanceBase
  simp [hu, hscratch]

/-- Theorem 10: WAL encode + replay round-trip preserves exact `lookup` semantics on every
    tracked path (proving Cloudflare Container sleep/eviction recovery!). -/
theorem wal_roundtrip_tracked_exact (ov : Overlay) (p : Path)
    (hinv : ∀ q u, ov.upper q = some u → u.isScratch = isScratchPath q)
    (htracked : isScratchPath p = false)
    (hanc_tracked : ∀ a ∈ strictAncestors p, isScratchPath a = false) :
    lookup (replayWal ov.base ov.writable (exportTrackedUpper ov)) p = lookup ov p := by
  unfold lookup replayWal
  dsimp only
  cases hu : ov.upper p with
  | some u =>
    have hs : u.isScratch = false := by rw [hinv p u hu, htracked]
    have hexp : exportTrackedUpper ov p = some u := by
      unfold exportTrackedUpper
      simp [hu, hs]
    rw [hexp]
    cases u with
    | mk op _ => cases op <;> rfl
  | none =>
    have hexp : exportTrackedUpper ov p = none := by
      unfold exportTrackedUpper
      simp [hu]
    rw [hexp]
    have hshad : isLowerShadowed { base := ov.base, upper := exportTrackedUpper ov, writable := ov.writable } p = isLowerShadowed ov p := by
      unfold isLowerShadowed
      apply list_any_ext
      intro a ha
      unfold isNonDirUpper exportTrackedUpper
      dsimp only
      cases hau : ov.upper a with
      | none => simp
      | some ua =>
        have hsa : ua.isScratch = false := by rw [hinv a ua hau, hanc_tracked a ha]
        simp [hsa]
    rw [hshad]

/-- Theorem 11: Replacing a lower directory `a` with a file or symlink in upper ALWAYS shadows
    every untouched lower descendant `p` (proves zero ghost lower files under replaced dirs!). -/
theorem replaced_ancestor_shadows_lower (ov : Overlay) (p a : Path) (e : Entry) (scr : Bool)
    (hnone : ov.upper p = none)
    (hanc : a ∈ strictAncestors p)
    (hrep : ov.upper a = some ⟨UpperOp.put e, scr⟩)
    (hnotdir : e.kind ≠ EntryKind.dir) :
    lookup ov p = none := by
  unfold lookup
  rw [hnone]
  have hnd : isNonDirUpper ov a = true := by
    unfold isNonDirUpper
    rw [hrep]
    cases hk : e.kind with
    | dir => exact absurd hk hnotdir
    | file => simp [hk]
    | symlink => simp [hk]
  have hshad : isLowerShadowed ov p = true := by
    unfold isLowerShadowed
    exact List.any_eq_true.mpr ⟨a, hanc, hnd⟩
  rw [hshad]
  rfl

/-- Theorem 12: Read-only ACL (`writable = false`) blocks tracked `mkdirClean` mutations. -/
theorem readonly_acl_blocks_tracked_mkdir (ov : Overlay) (dir : Path) (de : Entry)
    (hro : ov.writable = false)
    (htracked : isScratchPath dir = false) :
    mkdirClean ov dir de = none := by
  unfold mkdirClean canWrite
  rw [hro, htracked]
  rfl

/-- Theorem 13: After `advanceBase ov newBase` (commit/rebind), every tracked path with tracked
    ancestors resolves directly to `newBase p`. -/
theorem advanceBase_lookup_tracked (ov : Overlay) (newBase : BaseTree) (p : Path)
    (hinv : ∀ q u, ov.upper q = some u → u.isScratch = isScratchPath q)
    (htracked : isScratchPath p = false)
    (hanc_tracked : ∀ a ∈ strictAncestors p, isScratchPath a = false) :
    lookup (advanceBase ov newBase) p = newBase p := by
  unfold lookup
  rw [advanceBase_clears_tracked ov newBase p hinv htracked]
  have hshad : isLowerShadowed (advanceBase ov newBase) p = false := by
    unfold isLowerShadowed
    have hall : ∀ a ∈ strictAncestors p, isNonDirUpper (advanceBase ov newBase) a = false := by
      intro a ha
      unfold isNonDirUpper
      rw [advanceBase_clears_tracked ov newBase a hinv (hanc_tracked a ha)]
    cases h : (strictAncestors p).any (isNonDirUpper (advanceBase ov newBase)) with
    | false => rfl
    | true =>
      obtain ⟨a, ha_mem, ha_true⟩ := List.any_eq_true.mp h
      rw [hall a ha_mem] at ha_true
      cases ha_true
  rw [hshad]
  rfl

end SfsFormal
