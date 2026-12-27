import Hapteron.Meaning

/-!
# When an algorithm breaks

Suppose only the algorithms in `S` are still sound, and an attacker can forge everything else. An authority
stays safe as long as it *needs* a key from `S`. For two keys that both have to sign, one sound algorithm is
enough. For two keys of which one suffices, both have to be sound. `Needs` works this out for any form.
-/

namespace Hapteron

/-- Forget every claim that rests on an algorithm outside `S`. -/
def Truth.limit (S : Ref → Bool) (tr : Truth) : Truth where
  acts r k m := S r = true → tr.acts r k m
  lists r root := if S r then tr.lists r root else none
  batches := tr.batches

/-- `b` is `a` or lies inside it. Trees are looked into as far as their lists are known. -/
inductive Part (tr : Truth) : Authority → Authority → Prop
  | self {a : Authority} : Part tr a a
  | restrict {r : Ref} {k : Bytes} {a b : Authority} : Part tr a b → Part tr (.restrict r k a) b
  | threshold {t : Nat} {as : List Authority} {a b : Authority} : a ∈ as → Part tr a b → Part tr (.threshold t as) b
  | tree {r : Ref} {root : Bytes} {leaf b : Authority} :
      tr.listed r root leaf → Part tr leaf b → Part tr (.tree r root) b

/-- Cannot be satisfied without a key whose algorithm is in `S`. -/
inductive Needs (S : Ref → Bool) (tr : Truth) : Authority → Prop
  /-- Nobody can satisfy bytes that are no authority. -/
  | other {b : Bytes} : Needs S tr (.other b)
  | key {r : Ref} {k : Bytes} : S r = true → Needs S tr (.key r k)
  | restrict {r : Ref} {k : Bytes} {a : Authority} : Needs S tr a → Needs S tr (.restrict r k a)
  /-- Fewer than `t` members can do without. -/
  | threshold {t : Nat} {as : List Authority} (strong : List Authority) :
      strong.Sublist as → as.length < t + strong.length → (∀ a ∈ strong, Needs S tr a) → Needs S tr (.threshold t as)
  | tree {r : Ref} {root : Bytes} {t : Tree} :
      S r = true → tr.lists r root = some t → (∀ leaf : Authority, leaf.encode ∈ t.leaves → Needs S tr leaf) →
      Needs S tr (.tree r root)

/-- What was signed is this statement, or a list that contains it. -/
inductive Covers (w : World) (tr : Truth) (signed : Bytes) : Bytes → Prop
  | self : Covers w tr signed signed
  | list {root m : Bytes} : tr.batched root m → Covers w tr signed (w.domain.list root) → Covers w tr signed m

/-- The holder of one of `a`'s own keys, with an algorithm in `S`, authorised `x`, by itself or in a list. -/
def Acted (S : Ref → Bool) (tr : Truth) (w : World) (a : Authority) (x : Bytes) : Prop :=
  ∃ r k y, Part tr a (.key r k) ∧ S r = true ∧ tr.acts r k y ∧ Covers w tr y x

/-- Two selections from one list that are together longer than the list share a member. -/
theorem common {α : Type} {xs ys l : List α} (hx : xs.Sublist l) (hy : ys.Sublist l)
    (h : l.length < xs.length + ys.length) : ∃ a, a ∈ xs ∧ a ∈ ys := by
  induction l generalizing xs ys with
  | nil =>
    have := hx.length_le; have := hy.length_le
    simp only [List.length_nil] at *; omega
  | cons b l ih =>
    cases hx with
    | cons _ hx =>
      cases hy with
      | cons _ hy => exact ih hx hy (by simp only [List.length_cons] at h; omega)
      | cons_cons _ hy =>
        obtain ⟨a, h1, h2⟩ := ih hx hy (by simp only [List.length_cons] at h; omega)
        exact ⟨a, h1, List.mem_cons_of_mem _ h2⟩
    | cons_cons _ hx =>
      cases hy with
      | cons _ hy =>
        obtain ⟨a, h1, h2⟩ := ih hx hy (by simp only [List.length_cons] at h; omega)
        exact ⟨a, List.mem_cons_of_mem _ h1, h2⟩
      | cons_cons _ hy => exact ⟨b, List.mem_cons_self .., List.mem_cons_self ..⟩

theorem Acted.lift {S : Ref → Bool} {tr : Truth} {w : World} {a b : Authority} {x : Bytes}
    (hp : ∀ c, Part tr a c → Part tr b c) (h : Acted S tr w a x) : Acted S tr w b x := by
  obtain ⟨r, k, y, h1, h2⟩ := h
  exact ⟨r, k, y, hp _ h1, h2⟩

/-- A grant in force that some part of `a` gave: signed by its own sound key, or recorded earlier. -/
def Granted (S : Ref → Bool) (tr : Truth) (w : World) (a : Authority) : Prop :=
  ∃ b c s u, Part tr a b ∧ w.within s u = true ∧
    (Acted S tr w b (w.grant b c s u) ∨ w.status (w.grant b c s u) = .recorded)

theorem Granted.lift {S : Ref → Bool} {tr : Truth} {w : World} {a b : Authority}
    (hp : ∀ c, Part tr a c → Part tr b c) (h : Granted S tr w a) : Granted S tr w b := by
  obtain ⟨b', c, s, u, h1, h2⟩ := h
  exact ⟨b', c, s, u, hp _ h1, h2⟩

theorem listed_of_limit {S : Ref → Bool} {tr : Truth} {r : Ref} {root : Bytes} {leaf : Authority} {t : Tree}
    (hs : S r = true) (ht : tr.lists r root = some t) (h : (tr.limit S).listed r root leaf) :
    leaf.encode ∈ t.leaves ∧ tr.listed r root leaf := by
  have hm : leaf.encode ∈ t.leaves := h t (by simp [Truth.limit, hs, ht])
  refine ⟨hm, fun t' ht' => ?_⟩
  rw [ht] at ht'; cases ht'; exact hm

theorem acted_of_means {S : Ref → Bool} {tr : Truth} {w : World} {d : Bool} {a : Authority} {m : Bytes}
    (h : Means w (tr.limit S) d a m) : Needs S tr a → Acted S tr w a m ∨ d = false ∧ Granted S tr w a := by
  induction h with
  | key h => intro hn; cases hn with | key hs => exact .inl ⟨_, _, _, .self, hs, h hs, .self⟩
  | restrict _ _ ih =>
    intro hn
    cases hn with
    | restrict hn => exact (ih hn).imp (.lift fun _ => .restrict) (.imp_right (.lift fun _ => .restrict))
  | threshold chosen hc h1 h2 _ ih =>
    intro hn
    cases hn with
    | threshold strong hsub hlen hn =>
      obtain ⟨a, ha, hb⟩ := common hsub hc (by omega)
      have hm := hsub.subset ha
      exact (ih a hb (hn a ha)).imp (.lift fun _ => .threshold hm) (.imp_right (.lift fun _ => .threshold hm))
  | tree hl _ ih =>
    intro hn
    cases hn with
    | tree hs ht hn =>
      obtain ⟨hm, hl⟩ := listed_of_limit hs ht hl
      exact (ih (hn _ hm)).imp (.lift fun _ => .tree hl) (.imp_right (.lift fun _ => .tree hl))
  | given h2 _ _ _ ih _ =>
    intro hn
    rcases ih hn with h | h
    · exact .inr ⟨rfl, _, _, _, _, .self, h2, .inl h⟩
    · exact absurd h.1 (by simp)
  | recorded h2 h3 _ _ => intro _; exact .inr ⟨rfl, _, _, _, _, .self, h2, .inr h3⟩
  | batch hb _ ih =>
    intro hn
    refine (ih hn).imp_left fun ⟨r, k, y, h1, h2, h3, h4⟩ => ⟨r, k, y, h1, h2, h3, .list hb h4⟩

/-- With fewer claims there are fewer steps to check, and only steps of algorithms in `S`. -/
theorem visits_limit {S : Ref → Bool} {tr : Truth} {w : World} (n : Nat) :
    ∀ a m p, ∀ e ∈ visits w (tr.limit S) n a m p,
      e ∈ visits w tr n a m p ∧ (∀ r xy, e = .hash r xy → S r = true) := by
  induction n with
  | zero => intro a m p e he; simp [visits] at he
  | succ n ih =>
    intro a m p e he
    cases p with
    | key x =>
      cases a <;> simp only [visits, List.not_mem_nil, List.mem_singleton] at he
      subst he; exact ⟨by simp [visits], by simp⟩
    | restrict x p =>
      cases a <;> simp only [visits, List.not_mem_nil] at he
      simpa only [visits] using ih _ _ _ _ he
    | threshold ps =>
      cases a <;> simp only [visits, List.not_mem_nil, List.mem_flatMap] at he
      obtain ⟨x, hx, he⟩ := he
      obtain ⟨a, q⟩ := x
      cases q with
      | none => simp at he
      | some p =>
        have := ih _ _ _ _ he
        exact ⟨by simp only [visits, List.mem_flatMap]; exact ⟨_, hx, this.1⟩, this.2⟩
    | tree path leaf p =>
      cases a <;> simp only [visits, List.not_mem_nil, List.mem_append] at he
      rename_i r root
      rcases he with he | he
      · cases hh : w.mods.hash r with
        | none => simp [hh] at he
        | some h =>
          cases hs : S r with
          | false => simp [hh, Truth.limit, hs] at he
          | true =>
            cases ht : tr.lists r root with
            | none => simp [hh, Truth.limit, hs, ht] at he
            | some t =>
              simp [hh, Truth.limit, hs, ht] at he
              subst he
              exact ⟨by simp [visits, hh, ht], by intro r' xy h'; cases h'; exact hs⟩
      · have := ih _ _ _ _ he
        exact ⟨by simp only [visits, List.mem_append]; exact .inr this.1, this.2⟩
    | given c s u e' p =>
      simp only [visits, List.mem_append] at he ⊢
      rcases he with he | he
      · exact ⟨.inl (ih _ _ _ _ he).1, (ih _ _ _ _ he).2⟩
      · exact ⟨.inr (ih _ _ _ _ he).1, (ih _ _ _ _ he).2⟩
    | recorded c s u p =>
      simp only [visits] at he ⊢
      exact ih _ _ _ _ he
    | batch path p =>
      simp only [visits, List.mem_append] at he ⊢
      rcases he with he | he
      · refine ⟨.inl he, fun r xy e' => ?_⟩
        subst e'
        split at he <;> simp at he
      · exact ⟨.inr (ih _ _ _ _ he).1, (ih _ _ _ _ he).2⟩

/-- **Nobody else can speak for an authority that needs a sound key.** Whatever happened to the algorithms
outside `S`, an accepted proof means that the holder of one of its own keys, with an algorithm in `S`, made
it: by authorising this message, by itself or in a list, or by a grant that is still in force. The hash function of the
domain has to be sound in any case. -/
theorem no_impersonation {S : Ref → Bool} {tr : Truth} {w : World} (hf : tr.Fits w) {n : Nat} {d : Bool}
    {a : Authority} {m : Bytes} {p : Proof} (hn : Needs S tr a) (h : verify w n d a m p = true)
    (hb : ∀ e ∈ visits w tr n a m p, (∀ r, e.ref = some r → S r = true) → ¬ Break w tr e) :
    Acted S tr w a m ∨ Granted S tr w a := by
  refine (acted_of_means (means_of_verify (tr := tr.limit S) ⟨?_, hf.2⟩ n d a m p h ?_) hn).imp_right (·.2)
  · intro r root t hfn ht hh
    simp only [Truth.limit] at ht
    split at ht
    · exact hf.1 r root t hfn ht hh
    · cases ht
  · intro e he hbr
    obtain ⟨he, hs⟩ := visits_limit n a m p e he
    cases e with
    | key r k m x =>
      obtain ⟨h1, h2⟩ := hbr
      have hS : S r = true := Classical.byContradiction fun hc => h2 fun hs => absurd hs hc
      exact hb _ he (by intro r' e; cases e; exact hS) ⟨h1, fun hact => h2 fun _ => hact⟩
    | hash r xy => exact hb _ he (by intro r' e; cases e; exact hs r xy rfl) hbr
    | list xy => exact hb _ he (by intro r' e; cases e) hbr

/-- Both have to sign: one sound algorithm is enough. -/
theorem both_need_one {S : Ref → Bool} {tr : Truth} {a b : Authority} (h : Needs S tr a ∨ Needs S tr b) :
    Needs S tr (.threshold 2 [a, b]) := by
  rcases h with h | h
  · exact .threshold [a] (by simp) (by simp) (by simpa using h)
  · exact .threshold [b] (by simp) (by simp) (by simpa using h)

/-- Either may sign: both algorithms have to be sound. -/
theorem either_needs_both {S : Ref → Bool} {tr : Truth} {a b : Authority} (ha : Needs S tr a) (hb : Needs S tr b) :
    Needs S tr (.threshold 1 [a, b]) :=
  .threshold [a, b] (List.Sublist.refl _) (by simp) (by
    intro x hx
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
    rcases hx with rfl | rfl <;> assumption)

end Hapteron
