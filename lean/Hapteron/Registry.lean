import Hapteron.Statements

/-!
# Remembering grants

A verifier can check the evidence for a grant once and remember the grant. From then on the evidence, which may
be a signature of several thousand bytes, need not be shown again. The rules do not say where grants are kept: in
memory, in a file, in a database.

Only the authority itself can change what is remembered in its name. Nobody to whom it gave its word can.
-/

namespace Hapteron

/-- What modules do at one moment. Some of them look at the clock. -/
structure Moment where
  mods : Modules
  now : Nat

structure Registry where
  epoch : Bytes → Nat
  status : Bytes → Status

namespace Registry

def empty : Registry := ⟨fun _ => 0, fun _ => .unknown⟩

def world (g : Registry) (z : Domain) (t : Moment) : World := ⟨t.mods, z, t.now, g.epoch, g.status⟩

/-- The grant with these fields, in the current epoch of its grantor. -/
def grant (g : Registry) (z : Domain) (a : Authority) (grantee : Bytes) (since till : Nat) : Bytes :=
  z.grant (z.id a) grantee since till (g.epoch (z.id a))

end Registry

inductive Op
  | record (a : Authority) (grantee : Bytes) (since till : Nat) (evidence : Proof)
  /-- Any statement that begins with the authority's own hash: a grant (kind 1) or the opening of a stream (kind 6). -/
  | revoke (a : Authority) (kind : UInt8) (rest : Bytes) (evidence : Proof)
  | revokeAll (a : Authority) (evidence : Proof)

def Op.by : Op → Authority
  | .record a .. => a
  | .revoke a .. => a
  | .revokeAll a _ => a

def put {β : Type} (f : Bytes → β) (x : Bytes) (y : β) : Bytes → β := fun x' => if x' = x then y else f x'

theorem put_same {β : Type} (f : Bytes → β) (x : Bytes) (y : β) : put f x y x = y := by simp [put]
theorem put_other {β : Type} (f : Bytes → β) {x x' : Bytes} (y : β) (h : x' ≠ x) : put f x y x' = f x' := by simp [put, h]

/-- What a request must show, and what it changes. -/
def step (z : Domain) (t : Moment) (g : Registry) : Op → Option Registry
  | .record a c s u e =>
    if g.status (g.grant z a c s u) ≠ .revoked ∧
        verify (g.world z t) depth true a (g.grant z a c s u) e = true then
      some { g with status := put g.status (g.grant z a c s u) .recorded }
    else none
  | .revoke a k f e =>
    if verify (g.world z t) depth true a (z.revoke (z.statement k (z.id a ++ f))) e = true then
      some { g with status := put g.status (z.statement k (z.id a ++ f)) .revoked }
    else none
  | .revokeAll a e =>
    if verify (g.world z t) depth true a (z.revokeAll (z.id a) (g.epoch (z.id a))) e = true then
      some { g with epoch := put g.epoch (z.id a) (g.epoch (z.id a) + 1) }
    else none

/-- Everything that was accepted, latest first, each with the moment and the state it was checked against. -/
inductive History (z : Domain) : List (Moment × Registry × Op) → Registry → Prop
  | start : History z [] Registry.empty
  | next {past : List (Moment × Registry × Op)} {g g' : Registry} {t : Moment} {op : Op} :
      History z past g → step z t g op = some g' → History z ((t, g, op) :: past) g'

/-! ## Only the authority itself -/

mutual
/-- No grant is used anywhere in the proof. -/
def Proof.plain : Proof → Bool
  | .key _ => true
  | .restrict _ p => p.plain
  | .threshold ps => plainAll ps
  | .tree _ _ p => p.plain
  | .given .. => false
  | .recorded .. => false
  | .batch _ p => p.plain
def plainAll : List (Option Proof) → Bool
  | [] => true
  | none :: ps => plainAll ps
  | some p :: ps => p.plain && plainAll ps
end

theorem plainAll_of {ps : List (Option Proof)} (h : ∀ p, some p ∈ ps → p.plain = true) : plainAll ps = true := by
  induction ps with
  | nil => rfl
  | cons q ps ih =>
    have := ih fun p hp => h p (List.mem_cons_of_mem _ hp)
    cases q with
    | none => simpa only [plainAll] using this
    | some q => simp only [plainAll, Bool.and_eq_true]; exact ⟨h q (List.mem_cons_self ..), this⟩

/-- **A direct proof uses no grant.** -/
theorem direct_is_plain {w : World} (n : Nat) : ∀ a m p, verify w n true a m p = true → p.plain = true := by
  induction n with
  | zero => intro a m p h; simp [verify] at h
  | succ n ih =>
    intro a m p h
    cases p with
    | key x => rfl
    | restrict x p =>
      cases a <;> simp only [verify, Bool.false_eq_true, Bool.and_eq_true] at h
      simpa only [Proof.plain] using ih _ _ _ h.2
    | threshold ps =>
      cases a <;> simp only [verify, Bool.false_eq_true, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at h
      rename_i t as
      simp only [Proof.plain]
      refine plainAll_of fun p hp => ?_
      have e : ps = (as.zip ps).map (·.2) := (List.map_snd_zip (by omega)).symm
      rw [e, List.mem_map] at hp
      obtain ⟨⟨a, q⟩, hx, hq⟩ := hp
      simp only at hq
      subst hq
      exact ih _ _ _ (h.2.2.2 _ hx)
    | tree path leaf p =>
      cases a <;> simp only [verify, Bool.false_eq_true, Bool.and_eq_true] at h
      simpa only [Proof.plain] using ih _ _ _ h.2
    | given c s u e p => simp [verify] at h
    | recorded c s u p => simp [verify] at h
    | batch path p =>
      simp only [verify, Bool.and_eq_true] at h
      simpa only [Proof.plain] using ih _ _ _ h.2

def Op.evidence : Op → Proof
  | .record _ _ _ _ e => e
  | .revoke _ _ _ e => e
  | .revokeAll _ e => e

/-- **Delegates cannot govern.** Whatever changes in the name of an authority was shown without any grant. -/
theorem step_is_direct {z : Domain} {t : Moment} {g g' : Registry} {op : Op} (h : step z t g op = some g') :
    op.evidence.plain = true := by
  cases op with
  | record a c s u e =>
    simp only [step] at h
    split at h
    · rename_i hc; exact direct_is_plain _ _ _ _ hc.2
    · cases h
  | revoke a k f e =>
    simp only [step] at h
    split at h
    · rename_i hc; exact direct_is_plain _ _ _ _ hc
    · cases h
  | revokeAll a e =>
    simp only [step] at h
    split at h
    · rename_i hc; exact direct_is_plain _ _ _ _ hc
    · cases h

/-! ## What is remembered is true -/

/-- **Every recorded grant was given.** The history contains the request, with evidence that was checked. -/
theorem recorded_was_given {z : Domain} {past : List (Moment × Registry × Op)} {g : Registry} (h : History z past g)
    {x : Bytes} (hx : g.status x = .recorded) :
    ∃ t g₀ a c s u e, (t, g₀, Op.record a c s u e) ∈ past ∧ x = g₀.grant z a c s u ∧
      verify (g₀.world z t) depth true a x e = true := by
  induction h with
  | start => simp [Registry.empty] at hx
  | @next past g g' t op hpast hstep ih =>
    have older : g.status x = .recorded → ∃ t' g₀ a c s u e, (t', g₀, Op.record a c s u e) ∈ (t, g, op) :: past ∧
        x = g₀.grant z a c s u ∧ verify (g₀.world z t') depth true a x e = true := by
      intro hg
      obtain ⟨t', g₀, a, c, s, u, e, h1, h2⟩ := ih hg
      exact ⟨t', g₀, a, c, s, u, e, List.mem_cons_of_mem _ h1, h2⟩
    cases op with
    | record a c s u e =>
      simp only [step] at hstep
      split at hstep
      · rename_i hc
        cases hstep
        by_cases hid : x = g.grant z a c s u
        · exact ⟨t, g, a, c, s, u, e, List.mem_cons_self .., hid, hid ▸ hc.2⟩
        · exact older (by simpa [put_other _ _ hid] using hx)
      · cases hstep
    | revoke a k f e =>
      simp only [step] at hstep
      split at hstep
      · cases hstep
        by_cases hid : x = z.statement k (z.id a ++ f)
        · subst hid; simp [put_same] at hx
        · exact older (by simpa [put_other _ _ hid] using hx)
      · cases hstep
    | revokeAll a e =>
      simp only [step] at hstep
      split at hstep
      · cases hstep; exact older hx
      · cases hstep

/-! ## Revocation is final -/

theorem revoked_step {z : Domain} {t : Moment} {g g' : Registry} {op : Op} (h : step z t g op = some g') {x : Bytes}
    (hx : g.status x = .revoked) : g'.status x = .revoked := by
  cases op with
  | record a c s u e =>
    simp only [step] at h
    split at h
    · rename_i hc
      cases h
      have hne : x ≠ g.grant z a c s u := fun e => hc.1 (e ▸ hx)
      simpa [put_other _ _ hne] using hx
    · cases h
  | revoke a k f e =>
    simp only [step] at h
    split at h
    · cases h
      by_cases hid : x = z.statement k (z.id a ++ f)
      · subst hid; simp [put_same]
      · simpa [put_other _ _ hid] using hx
    · cases h
  | revokeAll a e =>
    simp only [step] at h
    split at h
    · cases h; exact hx
    · cases h

theorem epoch_step {z : Domain} {t : Moment} {g g' : Registry} {op : Op} (h : step z t g op = some g') (x : Bytes) :
    g.epoch x ≤ g'.epoch x := by
  cases op with
  | record a c s u e =>
    simp only [step] at h
    split at h
    · cases h; exact Nat.le_refl _
    · cases h
  | revoke a k f e =>
    simp only [step] at h
    split at h
    · cases h; exact Nat.le_refl _
    · cases h
  | revokeAll a e =>
    simp only [step] at h
    split at h
    · cases h
      by_cases hid : x = z.id a
      · subst hid; simp [put_same]
      · simp [put_other _ _ hid]
    · cases h

/-- One state after another. -/
inductive Later (z : Domain) : Registry → Registry → Prop
  | same {g : Registry} : Later z g g
  | step {g g' g'' : Registry} {t : Moment} {op : Op} : Later z g g' → step z t g' op = some g'' → Later z g g''

theorem revoked_forever {z : Domain} {g g' : Registry} (h : Later z g g') {x : Bytes} (hx : g.status x = .revoked) :
    g'.status x = .revoked := by
  induction h with
  | same => exact hx
  | step _ hs ih => exact revoked_step hs ih

theorem epoch_never_falls {z : Domain} {g g' : Registry} (h : Later z g g') (x : Bytes) : g.epoch x ≤ g'.epoch x := by
  induction h with
  | same => exact Nat.le_refl _
  | step _ hs ih => exact Nat.le_trans ih (epoch_step hs x)

/-- **After a revocation the grant is refused, with or without its signature, now and later.** -/
theorem refused_after_revoke {z : Domain} {g g' : Registry} (h : Later z g g') {a c : Authority} {s u : Nat}
    (hr : g.status (g'.grant z a (z.id c) s u) = .revoked) (t : Moment) (n : Nat) (d : Bool) (m : Bytes) (e p : Proof) :
    verify (g'.world z t) n d a m (.recorded c s u p) = false ∧
      verify (g'.world z t) n d a m (.given c s u e p) = false := by
  have hs : g'.status (g'.grant z a (z.id c) s u) = .revoked := revoked_forever h hr
  have hw : (g'.world z t).status ((g'.world z t).grant a c s u) = .revoked := hs
  cases n with
  | zero => exact ⟨rfl, rfl⟩
  | succ n => constructor <;> simp [verify, hw]

/-! ## A short proof is as good as the signature -/

/-- **Remembering changes nothing about who authorised what.** Behind every proof that relies on a recorded
grant there is evidence for that same grant, checked when it was recorded. -/
theorem recorded_has_evidence {z : Domain} {past : List (Moment × Registry × Op)} {g : Registry} (h : History z past g)
    {t : Moment} {n : Nat} {d : Bool} {a c : Authority} {s u : Nat} {m : Bytes} {p : Proof}
    (hv : verify (g.world z t) n d a m (.recorded c s u p) = true) :
    ∃ t₀ g₀ a₀ c₀ s₀ u₀ e, (t₀, g₀, Op.record a₀ c₀ s₀ u₀ e) ∈ past ∧
      g.grant z a (z.id c) s u = g₀.grant z a₀ c₀ s₀ u₀ ∧
      verify (g₀.world z t₀) depth true a₀ (g.grant z a (z.id c) s u) e = true := by
  cases n with
  | zero => simp [verify] at hv
  | succ n =>
    simp only [verify, Bool.and_eq_true, decide_eq_true_eq] at hv
    exact recorded_was_given h hv.2.2.1

/-! ## Authorities do not touch each other -/

/-- **A request changes nothing in the name of another authority**, or two authorities have the same hash, or here is a
collision. This holds for whatever another authority signed about itself: its grants and its streams. -/
theorem others_untouched {z : Domain} {t : Moment} {g g' : Registry} {op : Op} (h : step z t g op = some g')
    {b : Authority} (hb : z.id b ≠ z.id op.by) :
    g'.epoch (z.id b) = g.epoch (z.id b) ∧
      ∀ k f, g'.status (z.statement k (z.id b ++ f)) = g.status (z.statement k (z.id b ++ f)) ∨
        ∃ k' f', Clash z.digest (z.content k (z.id b ++ f), z.content k' (z.id op.by ++ f')) := by
  have apart : ∀ {a : Authority} {k k' : UInt8} {f f' : Bytes}, z.id b ≠ z.id a →
      z.statement k (z.id b ++ f) = z.statement k' (z.id a ++ f') →
      Clash z.digest (z.content k (z.id b ++ f), z.content k' (z.id a ++ f')) := by
    intro a k k' f f' hne heq
    refine (Domain.statement_inj heq).resolve_left fun ⟨_, h⟩ => hne ?_
    exact (List.append_inj h (by rw [Domain.id_length, Domain.id_length])).1
  cases op with
  | record a c' s' u' e' =>
    simp only [step] at h
    split at h
    · cases h
      refine ⟨rfl, fun k f => ?_⟩
      by_cases hid : z.statement k (z.id b ++ f) = g.grant z a c' s' u'
      · exact .inr ⟨_, _, apart hb hid⟩
      · exact .inl (put_other _ _ hid)
    · cases h
  | revoke a k' f' e' =>
    simp only [step] at h
    split at h
    · cases h
      refine ⟨rfl, fun k f => ?_⟩
      by_cases hid : z.statement k (z.id b ++ f) = z.statement k' (z.id a ++ f')
      · exact .inr ⟨_, _, apart hb hid⟩
      · exact .inl (put_other _ _ hid)
    · cases h
  | revokeAll a e' =>
    simp only [step] at h
    split at h
    · cases h
      exact ⟨put_other _ _ hb, fun k f => .inl rfl⟩
    · cases h

end Hapteron
