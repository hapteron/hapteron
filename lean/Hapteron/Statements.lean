import Hapteron.Verify

/-!
# What is signed cannot be read as something else

Two statements with the same digest have the same kind, the same domain and the same content, or the two inputs
named here are a collision.
-/

namespace Hapteron

theorem same_or_clash {h : HashFn} {x y : Bytes} (e : h.run x = h.run y) : x = y ∨ Clash h (x, y) := by
  by_cases he : x = y
  · exact .inl he
  · exact .inr ⟨he, e⟩

namespace Domain

variable {z : Domain}

theorem id_length (a : Authority) : (z.id a).length = z.digest.width := z.digest.run_length _

theorem statement_length (k : UInt8) (f : Bytes) : (z.statement k f).length = z.digest.width := z.digest.run_length _

theorem id_inj {a b : Authority} (ha : a.WF) (hb : b.WF) (h : z.id a = z.id b) :
    a = b ∨ Clash z.digest (0 :: a.encode, 0 :: b.encode) :=
  (same_or_clash h).imp_left fun e => Authority.encode_inj ha hb (List.cons.inj e).2

theorem content_inj {k k' : UInt8} {f f' : Bytes} (h : z.content k f = z.content k' f') : k = k' ∧ f = f' :=
  List.cons.inj (List.append_cancel_left (List.append_cancel_left h))

theorem statement_inj {k k' : UInt8} {f f' : Bytes} (h : z.statement k f = z.statement k' f') :
    (k = k' ∧ f = f') ∨ Clash z.digest (z.content k f, z.content k' f') :=
  (same_or_clash (x := z.content k f) (y := z.content k' f') h).imp_left content_inj

/-- **Statements of different kinds never coincide.** -/
theorem kinds_apart {k k' : UInt8} {f f' : Bytes} (hne : k ≠ k') (h : z.statement k f = z.statement k' f') :
    Clash z.digest (z.content k f, z.content k' f') :=
  (statement_inj h).resolve_left fun e => hne e.1

/-- **What is signed in one domain never counts in another.** -/
theorem domains_apart {z z' : Domain} (hd : z.digest = z'.digest) (hl : z.name.length < 2 ^ 24)
    (hl' : z'.name.length < 2 ^ 24) (hne : z.name ≠ z'.name) {k k' : UInt8} {f f' : Bytes}
    (h : z.statement k f = z'.statement k' f') : Clash z.digest (z.content k f, z'.content k' f') := by
  have h' : z.digest.run (z.content k f) = z.digest.run (z'.content k' f') := by
    rw [show z.digest.run (z.content k f) = z.statement k f from rfl, h, hd]; rfl
  refine (same_or_clash h').resolve_left fun e => hne ?_
  have e := congrArg readSized (List.append_cancel_left e)
  rw [readSized_sized hl, readSized_sized hl'] at e
  exact (Prod.mk.inj (Option.some.inj e)).1

theorem grant_inj {a a' c c' : Bytes} {s s' u u' e e' : Nat} (ha : a.length = a'.length) (hc : c.length = c'.length)
    (hs : s < 256 ^ 8) (hs' : s' < 256 ^ 8) (hu : u < 256 ^ 8) (hu' : u' < 256 ^ 8)
    (he : e < 256 ^ 8) (he' : e' < 256 ^ 8) (h : z.grant a c s u e = z.grant a' c' s' u' e') :
    (a = a' ∧ c = c' ∧ s = s' ∧ u = u' ∧ e = e') ∨
      Clash z.digest (z.content 1 (grantFields a c s u e), z.content 1 (grantFields a' c' s' u' e')) := by
  refine (statement_inj h).imp_left fun ⟨_, h⟩ => ?_
  obtain ⟨h1, h⟩ := List.append_inj h ha
  obtain ⟨h2, h⟩ := List.append_inj h hc
  obtain ⟨h3, h⟩ := List.append_inj h (by simp)
  obtain ⟨h4, h5⟩ := List.append_inj h (by simp)
  exact ⟨h1, h2, be_inj hs hs' h3, be_inj hu hu' h4, be_inj he he' h5⟩

/-- **The digest of a grant names one grant.** -/
theorem one_grant {a a' c c' : Authority} {s s' u u' e e' : Nat} (ha : a.WF) (ha' : a'.WF) (hc : c.WF) (hc' : c'.WF)
    (hs : s < 256 ^ 8) (hs' : s' < 256 ^ 8) (hu : u < 256 ^ 8) (hu' : u' < 256 ^ 8)
    (he : e < 256 ^ 8) (he' : e' < 256 ^ 8) (h : z.grant (z.id a) (z.id c) s u e = z.grant (z.id a') (z.id c') s' u' e') :
    (a = a' ∧ c = c' ∧ s = s' ∧ u = u' ∧ e = e') ∨
      ∃ xy ∈ [(z.content 1 (grantFields (z.id a) (z.id c) s u e), z.content 1 (grantFields (z.id a') (z.id c') s' u' e')),
        (0 :: a.encode, 0 :: a'.encode), (0 :: c.encode, 0 :: c'.encode)], Clash z.digest xy := by
  rcases grant_inj (by rw [id_length, id_length]) (by rw [id_length, id_length]) hs hs' hu hu' he he' h with h | h
  · obtain ⟨h1, h2, h3⟩ := h
    rcases id_inj ha ha' h1 with h1 | h1
    · rcases id_inj hc hc' h2 with h2 | h2
      · exact .inl ⟨h1, h2, h3⟩
      · exact .inr ⟨_, by simp, h2⟩
    · exact .inr ⟨_, by simp, h1⟩
  · exact .inr ⟨_, by simp, h⟩

end Domain

end Hapteron
