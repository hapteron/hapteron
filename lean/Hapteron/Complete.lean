import Hapteron.Meaning

/-!
# Whatever was authorised can be shown

Soundness alone would hold for a verifier that refuses everything. Here is the other direction: if an
authorisation is real, and signatures and lists are at hand, there is a proof that is accepted.
-/

namespace Hapteron

theorem verify_deeper {w : World} (n : Nat) :
    ∀ n', n ≤ n' → ∀ d a m p, verify w n d a m p = true → verify w n' d a m p = true := by
  induction n with
  | zero => intro n' _ d a m p h; simp [verify] at h
  | succ n ih =>
    intro n' hn d a m p h
    cases n' with
    | zero => omega
    | succ n' =>
      have ih := ih n' (by omega)
      cases p with
      | key x => cases a <;> simpa only [verify] using h
      | restrict x p =>
        cases a <;> simp only [verify, Bool.false_eq_true, Bool.and_eq_true] at h ⊢
        exact ⟨h.1, ih _ _ _ _ h.2⟩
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
        exact ⟨h.1, ih _ _ _ _ h.2⟩
      | given c s u e p =>
        simp only [verify, Bool.and_eq_true] at h ⊢
        exact ⟨h.1, h.2.1, h.2.2.1, ih _ _ _ _ h.2.2.2.1, ih _ _ _ _ h.2.2.2.2⟩
      | recorded c s u p =>
        simp only [verify, Bool.and_eq_true] at h ⊢
        exact ⟨h.1, h.2.1, h.2.2.1, ih _ _ _ _ h.2.2.2⟩
      | batch path p =>
        simp only [verify, Bool.and_eq_true] at h ⊢
        exact ⟨h.1, ih _ _ _ _ h.2⟩

/-- Signatures and lists are at hand. -/
structure Able (w : World) (tr : Truth) : Prop where
  key : ∀ r k m, tr.acts r k m → ∃ x, w.mods.check r k m x = true
  tree : ∀ r root (leaf : Authority), tr.listed r root leaf → ∃ t h, tr.lists r root = some t ∧ w.mods.hash r = some h
  batch : ∀ root m, tr.batched root m → ∃ t, tr.batches root = some t

theorem parts {w : World} {d : Bool} {m : Bytes} {chosen as : List Authority} (hs : chosen.Sublist as)
    (h : ∀ a ∈ chosen, ∃ n p, verify w n d a m p = true) :
    ∃ n, ∃ ps : List (Option Proof), ps.length = as.length ∧ (ps.filter (·.isSome)).length = chosen.length ∧
      ∀ x ∈ as.zip ps, (match x.2 with
        | none => true
        | some p => verify w n d x.1 m p) = true := by
  induction hs with
  | slnil => exact ⟨0, [], rfl, rfl, by simp⟩
  | cons a _ ih =>
    obtain ⟨n, ps, h1, h2, h3⟩ := ih h
    refine ⟨n, none :: ps, by simp [h1], by simpa using h2, ?_⟩
    intro x hx
    rcases List.mem_cons.mp hx with rfl | hx
    · rfl
    · exact h3 x hx
  | cons_cons a _ ih =>
    obtain ⟨n, ps, h1, h2, h3⟩ := ih fun a ha => h a (List.mem_cons_of_mem _ ha)
    obtain ⟨n', p, hp⟩ := h a (List.mem_cons_self ..)
    refine ⟨max n n', some p :: ps, by simp [h1], by simpa using h2, ?_⟩
    intro x hx
    rcases List.mem_cons.mp hx with rfl | hx
    · exact verify_deeper n' _ (Nat.le_max_right ..) _ _ _ _ hp
    · have := h3 x hx
      obtain ⟨b, q⟩ := x
      cases q with
      | none => rfl
      | some q => exact verify_deeper n _ (Nat.le_max_left ..) _ _ _ _ this

/-- **Every real authorisation has a proof.** -/
theorem complete {w : World} {tr : Truth} (hf : tr.Fits w) (ha : Able w tr) {d : Bool} {a : Authority} {m : Bytes}
    (h : Means w tr d a m) : ∃ n p, verify w n d a m p = true := by
  induction h with
  | key h =>
    obtain ⟨x, hx⟩ := ha.key _ _ _ h
    exact ⟨1, .key x, by simpa only [verify] using hx⟩
  | @restrict d r k m x a hx _ ih =>
    obtain ⟨n, p, hp⟩ := ih
    exact ⟨n + 1, .restrict x p, by simp only [verify, hx, hp, Bool.and_self]⟩
  | threshold chosen hs h1 h2 _ ih =>
    obtain ⟨n, ps, e1, e2, e3⟩ := parts hs ih
    refine ⟨n + 1, .threshold ps, ?_⟩
    simp only [verify, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true]
    exact ⟨h1, e1, by omega, e3⟩
  | @tree d r root m leaf hl _ ih =>
    obtain ⟨n, p, hp⟩ := ih
    obtain ⟨t, h, ht, hh⟩ := ha.tree _ _ _ hl
    obtain ⟨path, hpath⟩ := opens_complete h t (hl t ht)
    rw [hf.1 r root t h ht hh] at hpath
    exact ⟨n + 1, .tree path leaf p, by simp only [verify, hh, hpath, hp, Bool.and_self]⟩
  | @given a c s u m h2 h3 _ _ ih1 ih2 =>
    obtain ⟨n1, e, he⟩ := ih1
    obtain ⟨n2, p, hp⟩ := ih2
    refine ⟨max n1 n2 + 1, .given c s u e p, ?_⟩
    simp only [verify, h2, decide_eq_true h3, verify_deeper n1 _ (Nat.le_max_left ..) _ _ _ _ he,
      verify_deeper n2 _ (Nat.le_max_right ..) _ _ _ _ hp, Bool.not_false, Bool.and_self]
  | @recorded a c s u m h2 h3 _ ih =>
    obtain ⟨n, p, hp⟩ := ih
    refine ⟨n + 1, .recorded c s u p, ?_⟩
    simp only [verify, h2, decide_eq_true h3, hp, Bool.not_false, Bool.and_self]
  | @batch d a root m hb _ ih =>
    obtain ⟨n, p, hp⟩ := ih
    obtain ⟨t, ht⟩ := ha.batch _ _ hb
    obtain ⟨path, hpath⟩ := opens_complete w.domain.digest t (hb t ht)
    simp only [opens, Bool.and_eq_true, beq_iff_eq] at hpath
    refine ⟨n + 1, .batch path p, ?_⟩
    rw [hf.2 root t ht] at hpath
    simp only [verify, hpath.1, hpath.2, hp, Bool.and_self]

end Hapteron
