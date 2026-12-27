import Hapteron.Meaning

/-!
# Adding and retiring algorithms

Modules do not know of each other, and the rules do not know the modules. So a new algorithm changes no
answer about authorities that do not name it, and a retired one takes with it exactly the proofs that
relied on it.
-/

namespace Hapteron

mutual
/-- The modules an authority names. -/
def Authority.refs : Authority → List Ref
  | .key r _ => [r]
  | .restrict r _ a => r :: a.refs
  | .threshold _ as => refsAll as
  | .tree r _ => [r]
  | .other _ => []
def refsAll : List Authority → List Ref
  | [] => []
  | a :: as => a.refs ++ refsAll as
end

mutual
def Proof.refs : Proof → List Ref
  | .key _ => []
  | .restrict _ p => p.refs
  | .threshold ps => partsRefs ps
  | .tree _ leaf p => leaf.refs ++ p.refs
  | .given c _ _ e p => c.refs ++ (e.refs ++ p.refs)
  | .recorded c _ _ p => c.refs ++ p.refs
  | .batch _ p => p.refs
def partsRefs : List (Option Proof) → List Ref
  | [] => []
  | none :: ps => partsRefs ps
  | some p :: ps => p.refs ++ partsRefs ps
end

theorem mem_refsAll {as : List Authority} {a : Authority} {r : Ref} (ha : a ∈ as) (hr : r ∈ a.refs) :
    r ∈ refsAll as := by
  induction as with
  | nil => cases ha
  | cons b as ih =>
    simp only [refsAll, List.mem_append]
    rcases List.mem_cons.mp ha with rfl | ha
    · exact .inl hr
    · exact .inr (ih ha)

theorem mem_partsRefs {ps : List (Option Proof)} {p : Proof} {r : Ref} (hp : some p ∈ ps) (hr : r ∈ p.refs) :
    r ∈ partsRefs ps := by
  induction ps with
  | nil => cases hp
  | cons q ps ih =>
    rcases List.mem_cons.mp hp with rfl | hp'
    · simp only [partsRefs, List.mem_append]; exact .inl hr
    · cases q with
      | none => simpa only [partsRefs] using ih hp'
      | some q => simp only [partsRefs, List.mem_append]; exact .inr (ih hp')

/-- The two sets of modules do the same for `r`. -/
def Modules.Agree (a b : Modules) (r : Ref) : Prop :=
  a.hash r = b.hash r ∧ a.check r = b.check r ∧ a.allow r = b.allow r

/-- **Only the modules that are named matter.** -/
theorem verify_agree {w : World} {mods : Modules} (n : Nat) :
    ∀ d a m p, (∀ r ∈ a.refs ++ p.refs, w.mods.Agree mods r) →
      verify { w with mods } n d a m p = verify w n d a m p := by
  induction n with
  | zero => intros; rfl
  | succ n ih =>
    intro d a m p h
    have hg : ∀ a c s u, ({ w with mods } : World).grant a c s u = w.grant a c s u := fun _ _ _ _ => rfl
    cases p with
    | key x =>
      cases a <;> try rfl
      rename_i r k
      have := h r (by simp [Authority.refs])
      simp only [verify, this.2.1]
    | restrict x p =>
      cases a <;> try rfl
      rename_i r k a
      have hr := h r (by simp [Authority.refs])
      have := ih d a m p (fun r' hr' => h r' (by
        simp only [Authority.refs, Proof.refs, List.mem_append, List.mem_cons] at hr' ⊢
        rcases hr' with hr' | hr' <;> simp [hr']))
      simp only [verify, hr.2.2, this]
    | threshold ps =>
      cases a <;> try rfl
      rename_i t as
      simp only [verify]
      congr 3
      rw [Bool.eq_iff_iff, List.all_eq_true, List.all_eq_true]
      have key : ∀ x ∈ as.zip ps, (match x.2 with
            | none => true
            | some p => verify { w with mods } n d x.1 m p) = (match x.2 with
            | none => true
            | some p => verify w n d x.1 m p) := by
        intro ⟨a, q⟩ hx
        cases q with
        | none => rfl
        | some p =>
          have hm := List.of_mem_zip hx
          refine ih d a m p (fun r hr => h r ?_)
          simp only [Authority.refs, Proof.refs, List.mem_append] at hr ⊢
          exact hr.imp (mem_refsAll hm.1) (mem_partsRefs hm.2)
      exact ⟨fun hh x hx => (key x hx).symm.trans (hh x hx), fun hh x hx => (key x hx).trans (hh x hx)⟩
    | tree path leaf p =>
      cases a <;> try rfl
      rename_i r root
      have hr := h r (by simp [Authority.refs])
      have := ih d leaf m p (fun r' hr' => h r' (by
        simp only [Authority.refs, Proof.refs, List.mem_append] at hr' ⊢; exact .inr hr'))
      simp only [verify, hr.1, this]
    | given c s u e p =>
      have h1 := ih true a (w.grant a c s u) e (fun r hr => h r (by
        simp only [Proof.refs, List.mem_append] at hr ⊢; rcases hr with hr | hr <;> simp [hr]))
      have h2 := ih false c m p (fun r hr => h r (by
        simp only [Proof.refs, List.mem_append] at hr ⊢; rcases hr with hr | hr <;> simp [hr]))
      simp only [verify, hg, h1, h2]; rfl
    | recorded c s u p =>
      have h2 := ih false c m p (fun r hr => h r (by
        simp only [Proof.refs, List.mem_append] at hr ⊢; rcases hr with hr | hr <;> simp [hr]))
      simp only [verify, hg, h2]; rfl
    | batch path p => simp only [verify]; rw [ih _ _ _ p (by simpa only [Proof.refs] using h)]

/-- What one module does. -/
structure Module where
  hash : Option HashFn := none
  check : (params message witness : Bytes) → Bool := fun _ _ _ => false
  allow : (params message witness : Bytes) → Bool := fun _ _ _ => false

/-- Put a module under the name `r`. -/
def Modules.set (mods : Modules) (r : Ref) (x : Module) : Modules where
  hash r' := if r' = r then x.hash else mods.hash r'
  check r' := if r' = r then x.check else mods.check r'
  allow r' := if r' = r then x.allow else mods.allow r'

/-- **A new algorithm changes no answer about authorities and proofs that do not name it.** -/
theorem verify_set {w : World} {n : Nat} {d : Bool} {a : Authority} {m : Bytes} {p : Proof} {r : Ref} (x : Module)
    (h : r ∉ a.refs ++ p.refs) : verify { w with mods := w.mods.set r x } n d a m p = verify w n d a m p := by
  refine verify_agree n d a m p fun r' hr' => ?_
  have hne : r' ≠ r := fun e => h (e ▸ hr')
  simp [Modules.Agree, Modules.set, hne]

/-- Everything that `a` accepts, `b` accepts too. -/
structure Modules.Le (a b : Modules) : Prop where
  hash : ∀ r h, a.hash r = some h → b.hash r = some h
  check : ∀ r k m x, a.check r k m x = true → b.check r k m x = true
  allow : ∀ r k m x, a.allow r k m x = true → b.allow r k m x = true

theorem verify_mono {w : World} {mods : Modules} (hle : mods.Le w.mods) (n : Nat) :
    ∀ d a m p, verify { w with mods } n d a m p = true → verify w n d a m p = true := by
  induction n with
  | zero => intro d a m p h; simp [verify] at h
  | succ n ih =>
    intro d a m p h
    cases p with
    | key x =>
      cases a <;> simp only [verify, Bool.false_eq_true] at h ⊢
      exact hle.check _ _ _ _ h
    | restrict x p =>
      cases a <;> simp only [verify, Bool.false_eq_true, Bool.and_eq_true] at h ⊢
      exact ⟨hle.allow _ _ _ _ h.1, ih _ _ _ _ h.2⟩
    | threshold ps =>
      cases a <;> simp only [verify, Bool.false_eq_true, Bool.and_eq_true, List.all_eq_true] at h ⊢
      refine ⟨h.1, h.2.1, h.2.2.1, fun x hx => ?_⟩
      have := h.2.2.2 x hx
      obtain ⟨a, q⟩ := x
      cases q with
      | none => rfl
      | some p => exact ih _ _ _ _ this
    | tree path leaf p =>
      cases a <;> simp only [verify, Bool.false_eq_true, Bool.and_eq_true] at h ⊢
      rename_i r root
      refine ⟨?_, ih _ _ _ _ h.2⟩
      cases hh : mods.hash r with
      | none => simp [hh] at h
      | some hfn => rw [hle.hash r hfn hh]; simpa [hh] using h.1
    | given c s u e p =>
      simp only [verify, Bool.and_eq_true] at h ⊢
      exact ⟨h.1, h.2.1, h.2.2.1, ih _ _ _ _ h.2.2.2.1, ih _ _ _ _ h.2.2.2.2⟩
    | recorded c s u p =>
      simp only [verify, Bool.and_eq_true] at h ⊢
      exact ⟨h.1, h.2.1, h.2.2.1, ih _ _ _ _ h.2.2.2⟩
    | batch path p =>
      simp only [verify, Bool.and_eq_true] at h ⊢
      exact ⟨h.1, ih _ _ _ _ h.2⟩

def Modules.without (mods : Modules) (r : Ref) : Modules := mods.set r {}

theorem Modules.without_le (mods : Modules) (r : Ref) : (mods.without r).Le mods where
  hash r' h e := by
    simp only [Modules.without, Modules.set] at e
    split at e
    · cases e
    · exact e
  check r' k m x e := by
    simp only [Modules.without, Modules.set] at e
    split at e
    · cases e
    · exact e
  allow r' k m x e := by
    simp only [Modules.without, Modules.set] at e
    split at e
    · cases e
    · exact e

/-- **Retiring an algorithm** never makes a proof acceptable, and no proof that is still accepted relies on it. -/
theorem retired {w : World} {r : Ref} (tr : Truth) (n : Nat) :
    ∀ d a m p, verify { w with mods := w.mods.without r } n d a m p = true →
      verify w n d a m p = true ∧ ∀ e ∈ visits w tr n a m p, e.ref ≠ some r := by
  intro d a m p h
  refine ⟨verify_mono (w.mods.without_le r) n d a m p h, ?_⟩
  induction n generalizing d a m p with
  | zero => simp [visits]
  | succ n ih =>
    cases p with
    | key x =>
      cases a <;> simp only [verify, Bool.false_eq_true] at h
      rename_i r' k
      intro e he
      simp only [visits, List.mem_singleton] at he
      subst he
      intro hr
      simp only [Event.ref, Option.some.injEq] at hr
      simp [Modules.without, Modules.set, hr] at h
    | restrict x p =>
      cases a <;> simp only [verify, Bool.false_eq_true, Bool.and_eq_true] at h
      simpa only [visits] using ih _ _ _ _ h.2
    | threshold ps =>
      cases a <;> simp only [verify, Bool.false_eq_true, Bool.and_eq_true, List.all_eq_true] at h
      intro e he
      simp only [visits, List.mem_flatMap] at he
      obtain ⟨⟨a, q⟩, hx, he⟩ := he
      cases q with
      | none => simp at he
      | some p => exact ih _ _ _ _ (h.2.2.2 _ hx) e he
    | tree path leaf p =>
      cases a <;> simp only [verify, Bool.false_eq_true, Bool.and_eq_true] at h
      rename_i r' root
      intro e he
      simp only [visits, List.mem_append] at he
      rcases he with he | he
      · have hne : r' ≠ r := by
          intro hr
          simp [Modules.without, Modules.set, hr] at h
        split at he
        · simp only [List.mem_singleton] at he; subst he; simpa [Event.ref] using hne
        · simp at he
      · exact ih _ _ _ _ h.2 e he
    | given c s u e' p =>
      simp only [verify, Bool.and_eq_true] at h
      intro e he
      simp only [visits, List.mem_append] at he
      rcases he with he | he
      · exact ih _ _ _ _ h.2.2.2.1 e he
      · exact ih _ _ _ _ h.2.2.2.2 e he
    | recorded c s u p =>
      simp only [verify, Bool.and_eq_true] at h
      simpa only [visits] using ih _ _ _ _ h.2.2.2
    | batch path p =>
      simp only [verify, Bool.and_eq_true] at h
      intro e he
      simp only [visits, List.mem_append] at he
      rcases he with he | he
      · split at he
        · simp only [List.mem_singleton] at he; subst he; simp [Event.ref]
        · simp at he
      · exact ih _ _ _ _ h.2 e he

end Hapteron
