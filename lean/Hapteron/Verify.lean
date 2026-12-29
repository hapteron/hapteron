import Hapteron.Authority
import Hapteron.Tree

/-!
# The one question

`verify` answers a single question: did this authority authorise this message? Everything that depends on an
algorithm, on the clock or on stored state comes in through `World`.

A proof follows the form of the authority. Two more things can happen at any point, and both make one expensive
signature serve many messages. An authority may have authorised a *list* of statements at once: then the proof shows
the way from the statement to the root of the list. And it may have signed a *grant*, which lets another authority sign
for it for a period of time: then whatever the other one authorises counts as authorised by the first.
-/

namespace Hapteron

/-- What modules do. Each is a plain function, so nothing about a particular algorithm is built in. -/
structure Modules where
  hash : Ref → Option HashFn
  /-- Does the witness show that the key with these parameters authorised the message? -/
  check : Ref → (params message witness : Bytes) → Bool
  /-- Does the message stay within the restriction? -/
  allow : Ref → (params message witness : Bytes) → Bool

/-- One place where statements count and grants are remembered: a system, an organisation, a network. Its name is
part of everything that is signed there, so that nothing signed in one place counts in another. -/
structure Domain where
  digest : HashFn
  name : Bytes

/-! ## Statements

What an authority signs is never a bare message. It is a statement: of which kind, in which domain, with what
content. Kinds 1 to 3 are about grants, 4 is a message of the application, 5 to 7 belong to streams, 8 is a list. -/

def text (s : String) : Bytes := s.toUTF8.data.toList

/-- The beginning of everything that is signed, so that a signature made for another protocol never counts. -/
def mark : Bytes := text "Hapteron/1"

namespace Domain

/-- An authority by its hash. This is also the root of the tree whose only leaf is that authority. -/
def id (z : Domain) (a : Authority) : Bytes := z.digest.run (0 :: a.encode)

def content (z : Domain) (kind : UInt8) (fields : Bytes) : Bytes := mark ++ (sized z.name ++ (kind :: fields))

/-- The digest that is signed. -/
def statement (z : Domain) (kind : UInt8) (fields : Bytes) : Bytes := z.digest.run (z.content kind fields)

def grantFields (grantor grantee : Bytes) (since till epoch : Nat) : Bytes :=
  grantor ++ (grantee ++ (be 8 since ++ (be 8 till ++ be 8 epoch)))

/-- "This one may sign for me, from then to then." -/
def grant (z : Domain) (grantor grantee : Bytes) (since till epoch : Nat) : Bytes :=
  z.statement 1 (grantFields grantor grantee since till epoch)

/-- "This grant is over." -/
def revoke (z : Domain) (grant : Bytes) : Bytes := z.statement 2 grant

/-- "All my grants and streams up to this epoch are over." -/
def revokeAll (z : Domain) (grantor : Bytes) (epoch : Nat) : Bytes := z.statement 3 (grantor ++ be 8 epoch)

/-- "Every statement in this list." The list is known by the root of its tree. -/
def list (z : Domain) (root : Bytes) : Bytes := z.statement 8 root

/-- A message of the application. What it says is none of our business. -/
def message (z : Domain) (content : Bytes) : Bytes := z.statement 4 content

end Domain

inductive Status
  | unknown | recorded | revoked
  deriving DecidableEq, Repr

/-- All that a verifier relies on. -/
structure World where
  mods : Modules
  domain : Domain
  now : Nat
  /-- Grants name the epoch of their grantor. Raising it ends all of them. -/
  epoch : Bytes → Nat
  status : Bytes → Status

namespace World

def within (w : World) (since till : Nat) : Bool := decide (since ≤ w.now) && decide (w.now ≤ till)

def grant (w : World) (a c : Authority) (since till : Nat) : Bytes :=
  w.domain.grant (w.domain.id a) (w.domain.id c) since till (w.epoch (w.domain.id a))

end World

/-! ## Proofs -/

inductive Proof
  /-- Usually a signature. -/
  | key (witness : Bytes)
  | restrict (witness : Bytes) (inner : Proof)
  /-- One entry per member, empty for those that did not take part. -/
  | threshold (parts : List (Option Proof))
  | tree (path : Path) (leaf : Authority) (inner : Proof)
  /-- The authority signed a grant for `grantee`: here is the evidence, and the grantee's proof. -/
  | given (grantee : Authority) (since till : Nat) (evidence inner : Proof)
  /-- The same, where the evidence was checked before and the domain remembers it. -/
  | recorded (grantee : Authority) (since till : Nat) (inner : Proof)
  /-- The authority authorised a list. This is the way from the statement to its root, and the proof for the list. -/
  | batch (path : Path) (inner : Proof)

/-- How deep a proof may nest. It is part of the format, so that all verifiers accept the same proofs. -/
def depth : Nat := 16

/-- Whether `p` shows that `a` authorised `m`. With `direct`, no grant may be used: the authority itself must
have done it. -/
def verify (w : World) : Nat → (direct : Bool) → Authority → Bytes → Proof → Bool
  | 0, _, _, _, _ => false
  | n + 1, direct, a, m, p =>
    match p with
    | .key x =>
      match a with
      | .key r k => w.mods.check r k m x
      | _ => false
    | .restrict x p =>
      match a with
      | .restrict r k a => w.mods.allow r k m x && verify w n direct a m p
      | _ => false
    | .threshold ps =>
      match a with
      | .threshold t as =>
        decide (1 ≤ t) && (decide (ps.length = as.length) && (decide (t ≤ (ps.filter (·.isSome)).length) &&
          (as.zip ps).all fun x =>
            match x.2 with
            | none => true
            | some p => verify w n direct x.1 m p))
      | _ => false
    | .tree path leaf p =>
      match a with
      | .tree r root =>
        (match w.mods.hash r with
          | none => false
          | some h => opens h root path leaf.encode) && verify w n direct leaf m p
      | _ => false
    | .given c s u e p =>
      !direct && (w.within s u && (decide (w.status (w.grant a c s u) ≠ .revoked) &&
        (verify w n true a (w.grant a c s u) e && verify w n false c m p)))
    | .recorded c s u p =>
      !direct && (w.within s u && (decide (w.status (w.grant a c s u) = .recorded) && verify w n false c m p))
    | .batch path p =>
      path.all (fun s => s.2.length == w.domain.digest.width) &&
        verify w n direct a (w.domain.list (climb w.domain.digest m path)) p

end Hapteron
