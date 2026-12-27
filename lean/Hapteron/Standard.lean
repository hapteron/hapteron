import Hapteron.Modules
import Hapteron.Statements

/-!
# Modules that come with the rules

Numbers for the usual algorithms, two restrictions, and lists of messages. The rules need none of these. They are
ordinary modules, here because every implementation shares them and because each has something to prove.
-/

namespace Hapteron

/-- A number from the IANA registry for COSE, which is a signed one, in the 32 bits that are written. -/
def code (n : Int) : Ref := .std (n % 2 ^ 32).toNat

namespace Code
/-! Registered numbers. -/
def sha256 := code (-16)
def p256 := code (-9)
def ed25519 := code (-19)
def mlDsa44 := code (-48)
def mlDsa65 := code (-49)
def mlDsa87 := code (-50)
/-! From the range that the registry leaves for private use, below -65536. -/
def slhDsaSha2_128s := code (-70101)
def beginsWith := code (-70130)
def window := code (-70131)
end Code

/-! ## Restrictions -/

/-- Messages that are the hash of something with a fixed beginning. -/
def beginsWith (hash : Ref → Option HashFn) : Module where
  allow k m x :=
    match Ref.read k with
    | none => false
    | some (r, start) =>
      match hash r with
      | none => false
      | some h => h.run (start ++ x) == m

/-- **What passes really begins that way**: any other content with the same hash is a collision. -/
theorem beginsWith_sound {hash : Ref → Option HashFn} {r : Ref} {h : HashFn} (hr : r.WF) (hh : hash r = some h)
    {start m x content : Bytes} (hm : m = h.run content)
    (ha : (beginsWith hash).allow (r.encode ++ start) m x = true) :
    start <+: content ∨ Clash h (start ++ x, content) := by
  simp only [beginsWith, Ref.read_encode hr, hh, beq_iff_eq] at ha
  by_cases e : start ++ x = content
  · exact .inl ⟨x, e⟩
  · exact .inr ⟨e, ha.trans hm⟩

/-- **A key can be limited to one kind of statement**, for example to the checkpoints of streams. -/
theorem only_kind {hash : Ref → Option HashFn} {r : Ref} {z : Domain} (hr : r.WF) (hh : hash r = some z.digest)
    {k k' : UInt8} {f x : Bytes} (ha : (beginsWith hash).allow (r.encode ++ z.content k []) (z.statement k' f) x = true) :
    k' = k ∨ Clash z.digest (z.content k [] ++ x, z.content k' f) := by
  refine (beginsWith_sound (content := z.content k' f) hr hh rfl ha).imp_left fun ⟨t, e⟩ => ?_
  have e : z.content k t = z.content k' f := by
    rw [← e]; simp [Domain.content, List.append_assoc]
  exact (Domain.content_inj e).1.symm

/-- Only from one time to another, both included. -/
def window (now : Nat) : Module where
  allow k _ x :=
    match split 8 k with
    | none => false
    | some (from_, till) => x == [] && (decide (till.length = 8) && (decide (value from_ ≤ now) && decide (now ≤ value till)))

/-! ## A list of statements

This is how one signature serves everything that is waiting to be signed at that moment. -/

/-- The tree of a list of statements. -/
def listOf (ms : List Bytes) : Tree := Tree.ofList ms []

/-- **One signature on a list authorises every statement in it …** -/
theorem every_listed {w : World} {n : Nat} {d : Bool} {a : Authority} {p : Proof} {ms : List Bytes} {m : Bytes}
    (hm : m ∈ ms) (h : verify w n d a (w.domain.list ((listOf ms).root w.domain.digest)) p = true) :
    ∃ path, verify w (n + 1) d a m (.batch path p) = true := by
  have hne : ms ≠ [] := List.ne_nil_of_mem hm
  obtain ⟨path, hp⟩ := opens_complete w.domain.digest (listOf ms) (leaf := m)
    (by rw [listOf, Tree.leaves_ofList _ _ hne]; exact hm)
  simp only [opens, Bool.and_eq_true, beq_iff_eq] at hp
  exact ⟨path, by simp only [verify, hp.1, hp.2, h, Bool.and_self]⟩

/-- **… and no other.** If the way from a statement leads to the list that was signed, the statement is in the list. -/
theorem only_listed {z : Domain} {ms : List Bytes} (hne : ms ≠ []) {m : Bytes} {path : Path}
    (hw : ∀ s ∈ path, s.2.length = z.digest.width)
    (h : z.list (climb z.digest m path) = z.list ((listOf ms).root z.digest)) :
    m ∈ ms ∨ Clash z.digest (clash z.digest m (listOf ms) path) ∨
      Clash z.digest (z.content 8 (climb z.digest m path), z.content 8 ((listOf ms).root z.digest)) := by
  rcases Domain.statement_inj h with ⟨_, e⟩ | c
  · refine (climb_sound z.digest _ _ path hw e).imp (fun hm => ?_) .inl
    rwa [listOf, Tree.leaves_ofList _ _ hne] at hm
  · exact .inr (.inr c)

end Hapteron
