import Hapteron.Isolation

/-!
# Who signed

Often more than one proof would be accepted for an authority: from other members, or from somebody who got a grant from
it. `verify` only says yes. `signers` says whose signatures there are, for example for a log.
-/

namespace Hapteron

/-- The keys that signed the message, by itself or in a list, in the order of the proof. If a grant was used, these are
the keys of the one that got it. What the one that gave it has signed is not the message. -/
def signers : Nat → Authority → Proof → List Authority
  | 0, _, _ => []
  | n + 1, a, p =>
    match p with
    | .key _ => [a]
    | .restrict _ p =>
      match a with
      | .restrict _ _ a => signers n a p
      | _ => []
    | .threshold ps =>
      match a with
      | .threshold _ as =>
        (as.zip ps).flatMap fun x =>
          match x.2 with
          | none => []
          | some p => signers n x.1 p
      | _ => []
    | .tree _ leaf p => signers n leaf p
    | .given c _ _ _ p => signers n c p
    | .recorded c _ _ p => signers n c p
    | .batch _ p => signers n a p

theorem signers_aux {w : World} {tr : Truth} (hf : tr.Fits w) (n : Nat) :
    ∀ d a m p, verify w n d a m p = true → ∀ s ∈ signers n a p,
      ∃ r k y x, s = .key r k ∧ .key r k y x ∈ visits w tr n a m p ∧ w.mods.check r k y x = true ∧
        ((∀ e ∈ visits w tr n a m p, ¬ Break w tr e) → Covers w tr y m) := by
  induction n with
  | zero => intro d a m p h; simp [verify] at h
  | succ n ih =>
    intro d a m p h s hs
    cases p with
    | key x =>
      cases a <;> simp only [verify, Bool.false_eq_true] at h
      rename_i r k
      simp only [signers, List.mem_singleton] at hs
      exact ⟨r, k, m, x, hs, by simp [visits], h, fun _ => .self⟩
    | restrict x p =>
      cases a <;> simp only [verify, Bool.false_eq_true, Bool.and_eq_true] at h
      simpa only [visits] using ih _ _ _ _ h.2 s hs
    | threshold ps =>
      cases a <;> simp only [verify, Bool.false_eq_true, Bool.and_eq_true, List.all_eq_true] at h
      rename_i t as
      simp only [signers, List.mem_flatMap] at hs
      obtain ⟨⟨a, q⟩, hx, hs⟩ := hs
      cases q with
      | none => simp at hs
      | some p =>
        obtain ⟨r, k, y, x, h1, h2, h3, h4⟩ := ih _ _ _ _ (h.2.2.2 _ hx) s hs
        have up : ∀ e ∈ visits w tr n a m p, e ∈ visits w tr (n + 1) (.threshold t as) m (.threshold ps) := by
          intro e he
          simp only [visits, List.mem_flatMap]; exact ⟨_, hx, he⟩
        exact ⟨r, k, y, x, h1, up _ h2, h3, fun hb => h4 fun e he => hb e (up e he)⟩
    | tree path leaf p =>
      cases a <;> simp only [verify, Bool.false_eq_true, Bool.and_eq_true] at h
      obtain ⟨r, k, y, x, h1, h2, h3, h4⟩ := ih _ _ _ _ h.2 s hs
      simp only [visits, List.mem_append]
      exact ⟨r, k, y, x, h1, .inr h2, h3, fun hb => h4 fun e he => hb e (.inr he)⟩
    | given c s' u e p =>
      simp only [verify, Bool.and_eq_true] at h
      obtain ⟨r, k, y, x, h1, h2, h3, h4⟩ := ih _ _ _ _ h.2.2.2.2 s hs
      simp only [visits, List.mem_append]
      exact ⟨r, k, y, x, h1, .inr h2, h3, fun hb => h4 fun e he => hb e (.inr he)⟩
    | recorded c s' u p =>
      simp only [verify, Bool.and_eq_true] at h
      simpa only [visits] using ih _ _ _ _ h.2.2.2 s hs
    | batch path p =>
      simp only [verify, Bool.and_eq_true, List.all_eq_true, beq_iff_eq] at h
      obtain ⟨r, k, y, x, h1, h2, h3, h4⟩ := ih _ _ _ _ h.2 s hs
      simp only [visits, List.mem_append]
      refine ⟨r, k, y, x, h1, .inr h2, h3, fun hb => .list (root := climb w.domain.digest m path) (fun t ht => ?_) ?_⟩
      · rcases climb_sound w.domain.digest m t path h.1 (hf.2 _ t ht).symm with hm | hc
        · exact hm
        · exact absurd hc (hb (.list (clash w.domain.digest m t path)) (.inl (by simp [ht])))
      · exact h4 fun e he => hb e (.inr he)

/-- **Whoever is named has signed.** In an accepted proof, each of them is a key, and there is a valid signature of this
key. Its holder authorised the message, by itself or in a list, or one of the steps of the proof is a break. -/
theorem signers_signed {w : World} {tr : Truth} (hf : tr.Fits w) {n : Nat} {d : Bool} {a s : Authority} {m : Bytes}
    {p : Proof} (h : verify w n d a m p = true) (hs : s ∈ signers n a p) :
    ∃ r k y x, s = .key r k ∧ .key r k y x ∈ visits w tr n a m p ∧ w.mods.check r k y x = true ∧
      (tr.acts r k y ∧ Covers w tr y m ∨ ∃ e ∈ visits w tr n a m p, Break w tr e) := by
  obtain ⟨r, k, y, x, h1, h2, h3, h4⟩ := signers_aux hf n d a m p h s hs
  refine ⟨r, k, y, x, h1, h2, h3, ?_⟩
  by_cases hb : ∃ e ∈ visits w tr n a m p, Break w tr e
  · exact .inr hb
  · refine .inl ⟨Classical.byContradiction fun hn => hb ⟨_, h2, h3, hn⟩, h4 fun e he hbr => hb ⟨e, he, hbr⟩⟩

/-- **Somebody has signed.** No proof is accepted without a signature for the message. -/
theorem somebody_signed {w : World} (n : Nat) : ∀ d a m p, verify w n d a m p = true → signers n a p ≠ [] := by
  induction n with
  | zero => intro d a m p h; simp [verify] at h
  | succ n ih =>
    intro d a m p h
    cases p with
    | key x => simp [signers]
    | restrict x p =>
      cases a <;> simp only [verify, Bool.false_eq_true, Bool.and_eq_true] at h
      exact ih _ _ _ _ h.2
    | threshold ps =>
      cases a <;> simp only [verify, Bool.false_eq_true, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at h
      rename_i t as
      obtain ⟨h1, h2, h3, h4⟩ := h
      obtain ⟨q, hq⟩ := List.exists_mem_of_length_pos (l := ps.filter (·.isSome)) (by omega)
      obtain ⟨hq, hs⟩ := List.mem_filter.mp hq
      obtain ⟨p, rfl⟩ := Option.isSome_iff_exists.mp hs
      rw [← List.map_snd_zip (l₁ := as) (l₂ := ps) (by omega), List.mem_map] at hq
      obtain ⟨⟨a, q⟩, hx, rfl⟩ := hq
      obtain ⟨s, hs⟩ := List.exists_mem_of_ne_nil _ (ih _ _ _ _ (h4 _ hx))
      exact List.ne_nil_of_mem (List.mem_flatMap.mpr ⟨_, hx, hs⟩)
    | tree path leaf p =>
      cases a <;> simp only [verify, Bool.false_eq_true, Bool.and_eq_true] at h
      exact ih _ _ _ _ h.2
    | given c s u e p =>
      simp only [verify, Bool.and_eq_true] at h
      exact ih _ _ _ _ h.2.2.2.2
    | recorded c s u p =>
      simp only [verify, Bool.and_eq_true] at h
      exact ih _ _ _ _ h.2.2.2
    | batch path p =>
      simp only [verify, Bool.and_eq_true] at h
      exact ih _ _ _ _ h.2

end Hapteron
