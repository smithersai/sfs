/-!
# Moving a branch folder's base

The `~/s` workspace (`src/ws/fs.zig`) shows a Git tree, the base, under local entries. It replaces
the base under an open folder and removes local copies that the base already has. These theorems
state when that cannot be seen from the folder.

Boundary: one map from paths to entries. Local names that hide a folder together with everything
below it are the subject of `SfsFormal.Overlay`; the Zig engine is compared with a model by
`zig build fuzz`, not proved.
-/

namespace SfsFormal.Workspace

variable {Path Entry : Type}

/-- What the branch folder keeps of its own at a path. -/
inductive Local (Entry : Type) where
  | file (e : Entry)
  | white
deriving DecidableEq

abbrev Tree (Path Entry : Type) := Path → Option Entry
abbrev Upper (Path Entry : Type) := Path → Option (Local Entry)

/-- What a program sees at a path. -/
def view (base : Tree Path Entry) (up : Upper Path Entry) (p : Path) : Option Entry :=
  match up p with
  | some (.file e) => some e
  | some .white => none
  | none => base p

/-- The local entry that shows exactly `o`, whatever the base has. -/
def pin : Option Entry → Local Entry
  | some e => .file e
  | none => .white

/-- `Fs.adoptBase`: before the base becomes `new`, write down each path it would change. -/
def adopt [DecidableEq Entry] (old new : Tree Path Entry) (up : Upper Path Entry) : Upper Path Entry := fun p =>
  match up p with
  | some u => some u
  | none => if new p = old p then none else some (pin (old p))

/-- Moving the base of a folder in use changes nothing a program can see. -/
theorem adopt_invisible [DecidableEq Entry] (old new : Tree Path Entry) (up : Upper Path Entry) (p : Path) :
    view new (adopt old new up) p = view old up p := by
  unfold view adopt
  cases h : up p with
  | some u => cases u <;> simp
  | none =>
    by_cases e : new p = old p
    · simp [e]
    · simp only [e, ite_false]
      cases o : old p <;> simp [pin]

/-- `Fs.dropCopy` and `Fs.dropWhite`: forget a local entry that says what the base says. -/
def drop [DecidableEq Path] (up : Upper Path Entry) (q : Path) : Upper Path Entry := fun p =>
  if p = q then none else up p

/-- Dropping a local entry is invisible when the base shows the same at that path. -/
theorem drop_invisible [DecidableEq Path] (base : Tree Path Entry) (up : Upper Path Entry) (q p : Path)
    (same : base q = view base up q) : view base (drop up q) p = view base up p := by
  by_cases h : p = q
  · subst h
    simpa [view, drop] using same
  · simp [view, drop, h]

/-- The condition is needed: dropping an entry that differs from the base is always visible. -/
theorem drop_visible_of_edit [DecidableEq Path] (base : Tree Path Entry) (up : Upper Path Entry) (q : Path)
    (edit : base q ≠ view base up q) : view base (drop up q) q ≠ view base up q := by
  simpa [view, drop] using edit

/-- `Fs.moveBase` as `main/` uses it: with no local entry on a changed path, the folder then shows
the new commit there, and what it showed before everywhere else. -/
theorem fast_forward [DecidableEq Entry] (old new : Tree Path Entry) (up : Upper Path Entry)
    (clean : ∀ p, new p ≠ old p → up p = none) (p : Path) :
    view new up p = if new p = old p then view old up p else new p := by
  by_cases h : new p = old p
  · simp only [h, ite_true, view]
  · simp [view, clean p h, h]

/-- After a commit the base moves to it and every copy goes: the folder shows the commit itself. -/
theorem settled_shows_commit (commit : Tree Path Entry) (p : Path) :
    view commit (fun _ => none) p = commit p := rfl

end SfsFormal.Workspace
