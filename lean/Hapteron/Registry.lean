import Hapteron.Statements

/-!
# Remembering grants

A verifier can check the evidence for a grant once and remember the grant. From then on the evidence, which may
be a signature of several thousand bytes, need not be shown again. The rules do not say where grants are kept: in
memory, in a file, in a database.

Only the authority itself can change what is remembered in its name. Nobody who got a grant from it can.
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
  /-- Every grant and every stream of epoch `n` and of those before it. -/
  | revokeAll (a : Authority) (n : Nat) (evidence : Proof)

def Op.by : Op → Authority
  | .record a .. => a
  | .revoke a .. => a
  | .revokeAll a .. => a

def put {β : Type} (f : Bytes → β) (x : Bytes) (y : β) : Bytes → β := fun x' => if x' = x then y else f x'

theorem put_same {β : Type} (f : Bytes → β) (x : Bytes) (y : β) : put f x y x = y := by simp [put]
theorem put_other {β : Type} (f : Bytes → β) {x x' : Bytes} (y : β) (h : x' ≠ x) : put f x y x' = f x' := by simp [put, h]

/-- What a request must show, and what it changes. A grant that has ended is not recorded any more. One that has not
begun yet can be. A request to end everything names the last epoch that is over. So it may arrive twice, late, or
without those before it. But if it names one that is far ahead, it is refused, or else a single request could use up all
epochs that are left. An epoch is written with 8 bytes: after the last one there is no other, or else the first would
count again. -/
def step (z : Domain) (t : Moment) (g : Registry) : Op → Option Registry
  | .record a c s u e =>
    if t.now ≤ u ∧ g.status (g.grant z a c s u) ≠ .revoked ∧
        verify (g.world z t) depth true a (g.grant z a c s u) e = true then
      some { g with status := put g.status (g.grant z a c s u) .recorded }
    else none
  | .revoke a k f e =>
    if verify (g.world z t) depth true a (z.revoke (z.statement k (z.id a ++ f))) e = true then
      some { g with status := put g.status (z.statement k (z.id a ++ f)) .revoked }
    else none
  | .revokeAll a n e =>
    if n < g.epoch (z.id a) + 2 ^ 32 ∧ n + 1 < 256 ^ 8 ∧
        verify (g.world z t) depth true a (z.revokeAll (z.id a) n) e = true then
      some { g with epoch := put g.epoch (z.id a) (max (g.epoch (z.id a)) (n + 1)) }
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
  | .revokeAll _ _ e => e

/-- **Delegates cannot govern.** Whatever changes in the name of an authority was shown without any grant. -/
theorem step_is_direct {z : Domain} {t : Moment} {g g' : Registry} {op : Op} (h : step z t g op = some g') :
    op.evidence.plain = true := by
  cases op with
  | record a c s u e =>
    simp only [step] at h
    split at h
    · rename_i hc; exact direct_is_plain _ _ _ _ hc.2.2
    · cases h
  | revoke a k f e =>
    simp only [step] at h
    split at h
    · rename_i hc; exact direct_is_plain _ _ _ _ hc
    · cases h
  | revokeAll a n e =>
    simp only [step] at h
    split at h
    · rename_i hc; exact direct_is_plain _ _ _ _ hc.2.2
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
        · exact ⟨t, g, a, c, s, u, e, List.mem_cons_self .., hid, hid ▸ hc.2.2⟩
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
    | revokeAll a n e =>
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
      have hne : x ≠ g.grant z a c s u := fun e => hc.2.1 (e ▸ hx)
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
  | revokeAll a n e =>
    simp only [step] at h
    split at h
    · cases h; exact hx
    · cases h

theorem epoch_step {z : Domain} {t : Moment} {g g' : Registry} {op : Op} (h : step z t g op = some g') (x : Bytes) :
    g.epoch x ≤ g'.epoch x ∧ g'.epoch x ≤ g.epoch x + 2 ^ 32 ∧ (g.epoch x < 256 ^ 8 → g'.epoch x < 256 ^ 8) := by
  cases op with
  | record a c s u e =>
    simp only [step] at h
    split at h
    · cases h; exact ⟨Nat.le_refl _, Nat.le_add_right .., id⟩
    · cases h
  | revoke a k f e =>
    simp only [step] at h
    split at h
    · cases h; exact ⟨Nat.le_refl _, Nat.le_add_right .., id⟩
    · cases h
  | revokeAll a n e =>
    simp only [step] at h
    split at h
    · rename_i hc
      cases h
      by_cases hid : x = z.id a
      · subst hid; have := hc.1; have := hc.2.1; simp only [put_same]; omega
      · simp [put_other _ _ hid]
    · cases h

/-- **What a request to end everything does:** the epochs that are over afterwards are those that were over before, and
all up to the one that it names. So the order of such requests makes no difference, and neither does a second copy. -/
theorem revokeAll_ends {z : Domain} {t : Moment} {g g' : Registry} {a : Authority} {n : Nat} {e : Proof}
    (h : step z t g (.revokeAll a n e) = some g') (k : Nat) :
    k < g'.epoch (z.id a) ↔ k < g.epoch (z.id a) ∨ k ≤ n := by
  simp only [step] at h
  split at h
  · cases h; simp only [put_same]; omega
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
  | step _ hs ih => exact Nat.le_trans ih (epoch_step hs x).1

/-- After a request to end everything the epoch that it names is over, now and later. -/
theorem epoch_over {z : Domain} {t : Moment} {g g' g'' : Registry} {a : Authority} {k : Nat} {e : Proof}
    (h : step z t g (.revokeAll a k e) = some g') (hl : Later z g' g'') : k < g''.epoch (z.id a) :=
  Nat.lt_of_lt_of_le ((revokeAll_ends h k).mpr (.inr (Nat.le_refl _))) (epoch_never_falls hl _)

/-- An epoch always fits into its 8 bytes. So `Domain.one_grant` holds for every epoch that is ever reached: a grant
that was given for another one has another digest. -/
theorem epoch_fits {z : Domain} {g g' : Registry} (h : Later z g g') {x : Bytes} (hx : g.epoch x < 256 ^ 8) :
    g'.epoch x < 256 ^ 8 := by
  induction h with
  | same => exact hx
  | step _ hs ih => exact (epoch_step hs x).2.2 ih

/-- **One request ends at most 2^32 epochs.** Whoever can get a key to sign a single one cannot use up all 2^64, so its
owner can go on to end everything once more. -/
theorem epoch_rises_slowly {z : Domain} {t : Moment} {g g' : Registry} {op : Op} (h : step z t g op = some g')
    (x : Bytes) : g'.epoch x ≤ g.epoch x + 2 ^ 32 := (epoch_step h x).2.1

/-- The proof `p` for `b` relies on the grant of `a` to `c`, from `s` to `u`: at its beginning, or somewhere inside. -/
inductive Uses (a c : Authority) (s u : Nat) : (b : Authority) → (p : Proof) → Prop
  | given {e p : Proof} : Uses a c s u a (.given c s u e p)
  | recorded {p : Proof} : Uses a c s u a (.recorded c s u p)
  | restrict {r : Ref} {k x : Bytes} {b : Authority} {p : Proof} :
      Uses a c s u b p → Uses a c s u (.restrict r k b) (.restrict x p)
  | threshold {t : Nat} {as : List Authority} {ps : List (Option Proof)} {b : Authority} {p : Proof} :
      (b, some p) ∈ as.zip ps → Uses a c s u b p → Uses a c s u (.threshold t as) (.threshold ps)
  | tree {r : Ref} {root : Bytes} {path : Path} {b : Authority} {p : Proof} :
      Uses a c s u b p → Uses a c s u (.tree r root) (.tree path b p)
  | insideGiven {a' b : Authority} {s' u' : Nat} {e p : Proof} : Uses a c s u b p → Uses a c s u a' (.given b s' u' e p)
  | insideRecorded {a' b : Authority} {s' u' : Nat} {p : Proof} :
      Uses a c s u b p → Uses a c s u a' (.recorded b s' u' p)
  | batch {path : Path} {b : Authority} {p : Proof} : Uses a c s u b p → Uses a c s u b (.batch path p)

/-- The grant `x` was given by `a`: it is recorded, or there is evidence for it. -/
def World.given (w : World) (a : Authority) (x : Bytes) : Prop :=
  w.status x = .recorded ∨ ∃ n e, verify w n true a x e = true

/-- An accepted proof relies only on grants that were given and are in force. -/
theorem uses_in_force {w : World} {a c b : Authority} {s u : Nat} {p : Proof} (hu : Uses a c s u b p) :
    ∀ {n : Nat} {d : Bool} {m : Bytes}, verify w n d b m p = true →
      w.within s u = true ∧ w.status (w.grant a c s u) ≠ .revoked ∧ w.given a (w.grant a c s u) := by
  induction hu with
  | given =>
    intro n d m h
    cases n <;> simp only [verify, Bool.false_eq_true, Bool.and_eq_true, decide_eq_true_eq] at h
    exact ⟨h.2.1, h.2.2.1, .inr ⟨_, _, h.2.2.2.1⟩⟩
  | recorded =>
    intro n d m h
    cases n <;> simp only [verify, Bool.false_eq_true, Bool.and_eq_true, decide_eq_true_eq] at h
    exact ⟨h.2.1, by rw [h.2.2.1]; decide, .inl h.2.2.1⟩
  | threshold hm _ ih =>
    intro n d m h
    cases n <;> simp only [verify, Bool.false_eq_true, Bool.and_eq_true, List.all_eq_true] at h
    exact ih (h.2.2.2 _ hm)
  | restrict _ ih | tree _ ih | batch _ ih =>
    intro n d m h
    cases n <;> simp only [verify, Bool.false_eq_true, Bool.and_eq_true] at h
    exact ih h.2
  | insideGiven _ ih =>
    intro n d m h
    cases n <;> simp only [verify, Bool.false_eq_true, Bool.and_eq_true] at h
    exact ih h.2.2.2.2
  | insideRecorded _ ih =>
    intro n d m h
    cases n <;> simp only [verify, Bool.false_eq_true, Bool.and_eq_true] at h
    exact ih h.2.2.2

/-- **After a revocation every proof that relies on the grant is refused**, with or without the signature of the
grantor, now and later. -/
theorem refused_after_revoke {z : Domain} {g g' : Registry} (h : Later z g g') {a c b : Authority} {s u : Nat}
    (hr : g.status (g'.grant z a (z.id c) s u) = .revoked) (t : Moment) (n : Nat) (d : Bool) (m : Bytes) {p : Proof}
    (hu : Uses a c s u b p) : verify (g'.world z t) n d b m p = false :=
  Bool.eq_false_iff.mpr fun hv => (uses_in_force hu hv).2.1 (revoked_forever h hr)

/-- **After a request to end everything every proof that relies on a grant of the author is refused**, now and later,
unless the author has given the same grant for a later epoch. -/
theorem refused_after_revokeAll {z : Domain} {t t' : Moment} {g g' g'' : Registry} {a b c : Authority} {k s u : Nat}
    {e p : Proof} (h : step z t g (.revokeAll a k e) = some g') (hl : Later z g' g'') (hu : Uses a c s u b p)
    (hn : ∀ i > k, ¬ (g''.world z t').given a (z.grant (z.id a) (z.id c) s u i)) (n : Nat) (d : Bool) (m : Bytes) :
    verify (g''.world z t') n d b m p = false :=
  Bool.eq_false_iff.mpr fun hv => hn _ (epoch_over h hl) (uses_in_force hu hv).2.2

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
  | revokeAll a n e' =>
    simp only [step] at h
    split at h
    · cases h
      exact ⟨put_other _ _ hb, fun k f => .inl rfl⟩
    · cases h

end Hapteron
