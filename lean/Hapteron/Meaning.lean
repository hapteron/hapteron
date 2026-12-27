import Hapteron.Verify

/-!
# What acceptance means

`Means` says what really happened: the holder of a key authorised a message, an entry really was in a list.
`verify` only sees bytes. The main theorem connects the two without assuming that any algorithm is secure:

  if a proof is accepted, then the authorisation is real, **or** one of the finitely many steps that the
  verifier went through is a break: a signature that its holder never made, or two inputs with one hash.

`visits` computes those steps from the proof, so a break is not merely claimed to exist, it is handed over.
-/

namespace Hapteron

/-- The facts behind the bytes. -/
structure Truth where
  /-- The holder of this key authorised this message. -/
  acts : Ref → (params message : Bytes) → Prop
  /-- The list behind a root, where it is known. -/
  lists : Ref → (root : Bytes) → Option Tree
  /-- The statements behind the root of a signed list, where they are known. -/
  batches : (root : Bytes) → Option Tree

/-- The leaf is in the list behind the root. Where the list is not known this claims nothing. -/
def Truth.listed (tr : Truth) (r : Ref) (root : Bytes) (a : Authority) : Prop :=
  ∀ t, tr.lists r root = some t → a.encode ∈ t.leaves

/-- The statement is in the signed list behind the root. -/
def Truth.batched (tr : Truth) (root m : Bytes) : Prop := ∀ t, tr.batches root = some t → m ∈ t.leaves

inductive Means (w : World) (tr : Truth) : (direct : Bool) → Authority → Bytes → Prop
  | key {d : Bool} {r : Ref} {k m : Bytes} : tr.acts r k m → Means w tr d (.key r k) m
  | restrict {d : Bool} {r : Ref} {k m x : Bytes} {a : Authority} :
      w.mods.allow r k m x = true → Means w tr d a m → Means w tr d (.restrict r k a) m
  | threshold {d : Bool} {t : Nat} {as : List Authority} {m : Bytes} (chosen : List Authority) :
      chosen.Sublist as → 1 ≤ t → t ≤ chosen.length → (∀ a ∈ chosen, Means w tr d a m) →
      Means w tr d (.threshold t as) m
  | tree {d : Bool} {r : Ref} {root m : Bytes} {leaf : Authority} :
      tr.listed r root leaf → Means w tr d leaf m → Means w tr d (.tree r root) m
  | given {a c : Authority} {s u : Nat} {m : Bytes} :
      w.within s u = true → w.status (w.grant a c s u) ≠ .revoked →
      Means w tr true a (w.grant a c s u) → Means w tr false c m → Means w tr false a m
  | recorded {a c : Authority} {s u : Nat} {m : Bytes} :
      w.within s u = true → w.status (w.grant a c s u) = .recorded →
      Means w tr false c m → Means w tr false a m
  | batch {d : Bool} {a : Authority} {root m : Bytes} :
      tr.batched root m → Means w tr d a (w.domain.list root) → Means w tr d a m

/-- A step at which a verifier relies on an algorithm. -/
inductive Event
  | key (ref : Ref) (params message witness : Bytes)
  | hash (ref : Ref) (inputs : Bytes × Bytes)
  /-- A hash of the domain itself. -/
  | list (inputs : Bytes × Bytes)

/-- The module that a step relies on. A signed list relies only on the hash function of the domain. -/
def Event.ref : Event → Option Ref
  | .key r .. => some r
  | .hash r _ => some r
  | .list _ => none

/-- The algorithm failed at this step. -/
def Break (w : World) (tr : Truth) : Event → Prop
  | .key r k m x => w.mods.check r k m x = true ∧ ¬ tr.acts r k m
  | .hash r xy => ∃ h, w.mods.hash r = some h ∧ Clash h xy
  | .list xy => Clash w.domain.digest xy

/-- All steps of one verification, in order. -/
def visits (w : World) (tr : Truth) : Nat → Authority → Bytes → Proof → List Event
  | 0, _, _, _ => []
  | n + 1, a, m, p =>
    match p with
    | .key x =>
      match a with
      | .key r k => [.key r k m x]
      | _ => []
    | .restrict _ p =>
      match a with
      | .restrict _ _ a => visits w tr n a m p
      | _ => []
    | .threshold ps =>
      match a with
      | .threshold _ as =>
        (as.zip ps).flatMap fun x =>
          match x.2 with
          | none => []
          | some p => visits w tr n x.1 m p
      | _ => []
    | .tree path leaf p =>
      match a with
      | .tree r root =>
        (match w.mods.hash r, tr.lists r root with
          | some h, some t => [.hash r (clash h leaf.encode t path)]
          | _, _ => []) ++ visits w tr n leaf m p
      | _ => []
    | .given c s u e p =>
      visits w tr n a (w.grant a c s u) e ++ visits w tr n c m p
    | .recorded c _ _ p => visits w tr n c m p
    | .batch path p =>
      (match tr.batches (climb w.domain.digest m path) with
        | some t => [.list (clash w.domain.digest m t path)]
        | none => []) ++ visits w tr n a (w.domain.list (climb w.domain.digest m path)) p

/-- The lists that are known really have these roots. -/
def Truth.Fits (tr : Truth) (w : World) : Prop :=
  (∀ r root t h, tr.lists r root = some t → w.mods.hash r = some h → t.root h = root) ∧
    ∀ root t, tr.batches root = some t → t.root w.domain.digest = root

/-! ## The members that took part in a threshold -/

theorem chosen_sublist {as : List Authority} {ps : List (Option Proof)} (h : ps.length = as.length) :
    (((as.zip ps).filter fun x => x.2.isSome).map (·.1)).Sublist as := by
  have := (List.filter_sublist (p := fun x : Authority × Option Proof => x.2.isSome) (l := as.zip ps)).map (·.1)
  rwa [List.map_fst_zip (by omega)] at this

theorem chosen_length {as : List Authority} {ps : List (Option Proof)} (h : ps.length = as.length) :
    (((as.zip ps).filter fun x => x.2.isSome).map (·.1)).length = (ps.filter (·.isSome)).length := by
  have e : ps = (as.zip ps).map (·.2) := (List.map_snd_zip (by omega)).symm
  conv => rhs; rw [e, List.filter_map]
  simp only [List.length_map]
  rfl

/-! ## The main theorem -/

theorem means_of_verify {w : World} {tr : Truth} (hf : tr.Fits w) (n : Nat) :
    ∀ d a m p, verify w n d a m p = true → (∀ e ∈ visits w tr n a m p, ¬ Break w tr e) → Means w tr d a m := by
  induction n with
  | zero => intro d a m p h; simp [verify] at h
  | succ n ih =>
    intro d a m p h hb
    cases p with
    | key x =>
      cases a <;> simp only [verify, Bool.false_eq_true] at h
      rename_i r k
      refine .key (Classical.byContradiction fun hn => ?_)
      exact hb (.key r k m x) (by simp [visits]) ⟨h, hn⟩
    | restrict x p =>
      cases a <;> simp only [verify, Bool.false_eq_true, Bool.and_eq_true] at h
      exact .restrict h.1 (ih _ _ _ _ h.2 (by simpa [visits] using hb))
    | threshold ps =>
      cases a <;> simp only [verify, Bool.false_eq_true, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at h
      rename_i t as
      obtain ⟨h1, h2, h3, h4⟩ := h
      refine .threshold _ (chosen_sublist h2) h1 (by rw [chosen_length h2]; exact h3) ?_
      intro a ha
      simp only [List.mem_map, List.mem_filter] at ha
      obtain ⟨⟨a', q⟩, ⟨hm, hq⟩, rfl⟩ := ha
      cases q with
      | none => simp at hq
      | some p =>
        refine ih _ _ _ _ (by simpa using h4 _ hm) (fun e he => hb e ?_)
        simp only [visits, List.mem_flatMap]
        exact ⟨_, hm, he⟩
    | tree path leaf p =>
      cases a <;> simp only [verify, Bool.false_eq_true, Bool.and_eq_true] at h
      rename_i r root
      refine .tree ?_ (ih _ _ _ _ h.2 (fun e he => hb e (by simp only [visits, List.mem_append]; exact .inr he)))
      intro t ht
      cases hh : w.mods.hash r with
      | none => simp [hh] at h
      | some hfn =>
        have ho := h.1
        simp only [hh] at ho
        rw [← hf.1 r root t hfn ht hh] at ho
        rcases opens_sound hfn _ t path ho with hm | hc
        · exact hm
        · exact absurd ⟨hfn, hh, hc⟩ (hb (.hash r (clash hfn leaf.encode t path)) (by simp [visits, hh, ht]))
    | given c s u e p =>
      simp only [verify, Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq] at h
      obtain ⟨rfl, h2, h3, h4, h5⟩ := h
      refine .given h2 h3 (ih _ _ _ _ h4 fun x hx => hb x ?_) (ih _ _ _ _ h5 fun x hx => hb x ?_)
      · simp only [visits, List.mem_append]; exact .inl hx
      · simp only [visits, List.mem_append]; exact .inr hx
    | recorded c s u p =>
      simp only [verify, Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq] at h
      obtain ⟨rfl, h2, h3, h4⟩ := h
      exact .recorded h2 h3 (ih _ _ _ _ h4 (by simpa [visits] using hb))
    | batch path p =>
      simp only [verify, Bool.and_eq_true, List.all_eq_true, beq_iff_eq] at h
      refine .batch (root := climb w.domain.digest m path) ?_
        (ih _ _ _ _ h.2 (fun e he => hb e (by simp only [visits, List.mem_append]; exact .inr he)))
      intro t ht
      rcases climb_sound w.domain.digest m t path h.1 (hf.2 _ t ht).symm with hm | hc
      · exact hm
      · exact absurd hc (hb (.list (clash w.domain.digest m t path)) (by simp [visits, ht]))

/-- **An accepted proof is real, or one of its own steps is a break.** -/
theorem sound {w : World} {tr : Truth} (hf : tr.Fits w) {n : Nat} {d : Bool} {a : Authority} {m : Bytes} {p : Proof}
    (h : verify w n d a m p = true) : Means w tr d a m ∨ ∃ e ∈ visits w tr n a m p, Break w tr e := by
  by_cases hb : ∃ e ∈ visits w tr n a m p, Break w tr e
  · exact .inr hb
  · exact .inl (means_of_verify hf n d a m p h fun e he hbr => hb ⟨e, he, hbr⟩)

end Hapteron
