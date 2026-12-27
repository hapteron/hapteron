import Hapteron.Standard

/-!
# Reading proofs from bytes

What a proof looks like depends on the authority it is for, so it is read along with the authority. The first
byte says how the authority is shown: 0 by itself, 1 by a grant with evidence, 2 by a recorded grant, 3 in a list.
-/

namespace Hapteron

/-- The hashes of a path come from the leaf upwards, with one bit each: 1 if the way comes from the right. -/
def readPath (width : Nat) : Nat → Nat → Bytes → Path → Path
  | 0, _, _, up => up
  | d + 1, bits, b, up => readPath width d (bits / 2) (b.drop width) ((bits % 2 == 1, b.take width) :: up)

/-- A path as it is written: how many levels, one bit for each, and the hashes from the leaf upwards. -/
def readWay (width : Nat) (b : Bytes) : Option (Path × Bytes) := do
  let (d, b) ← split 1 b
  let (bits, b) ← split 4 b
  let (hashes, b) ← split (value d * width) b
  if 32 < value d ∨ 2 ^ value d ≤ value bits then none
  else some (readPath width (value d) (value bits) hashes [], b)

/-- One entry per member. An empty one stands for a member that did not take part. -/
def readParts (read : Authority → Bytes → Option Proof) : List Authority → Bytes → Option (List (Option Proof))
  | [], b => if b = [] then some [] else none
  | a :: as, b => do
    let (x, b) ← readSized b
    let p ← if x = [] then some none else (read a x).map some
    let ps ← readParts read as b
    some (p :: ps)

/-- An authority inside a proof: in full or, if the verifier knows it already, by its hash. A key of a few thousand bytes
is sent once. What `known` finds counts only through its hash, so it does not matter where it comes from. -/
def readShown (w : World) (known : Bytes → Option Bytes) (b : Bytes) : Option (Authority × Bytes) := do
  let (x, b) ← readSized b
  if x = [] then
    let (id, b) ← split w.domain.digest.width b
    let x ← known id
    some (Authority.decode x, b)
  else some (Authority.decode x, b)

def readProof (w : World) (known : Bytes → Option Bytes) : Nat → Authority → Bytes → Bytes → Option Proof
  | 0, _, _, _ => none
  | _ + 1, _, _, [] => none
  | n + 1, a, m, kind :: b =>
    if kind = 0 then
      match a with
      | .other _ => none
      | .key _ _ => some (.key b)
      | .restrict _ _ a => do
        let (x, b) ← readSized b
        let p ← readProof w known n a m b
        some (.restrict x p)
      | .threshold _ as => do
        let ps ← readParts (fun a x => readProof w known n a m x) as b
        some (.threshold ps)
      | .tree r _ => do
        let h ← w.mods.hash r
        let (path, b) ← readWay h.width b
        let (leaf, b) ← readShown w known b
        let p ← readProof w known n leaf m b
        some (.tree path leaf p)
    else if kind = 1 then do
      let (s, b) ← split 8 b
      let (u, b) ← split 8 b
      let (c, b) ← readShown w known b
      let (e, b) ← readSized b
      let e ← readProof w known n a (w.grant a c (value s) (value u)) e
      let p ← readProof w known n c m b
      some (.given c (value s) (value u) e p)
    else if kind = 2 then do
      let (s, b) ← split 8 b
      let (u, b) ← split 8 b
      let (c, b) ← readShown w known b
      let p ← readProof w known n c m b
      some (.recorded c (value s) (value u) p)
    else if kind = 3 then do
      let (path, b) ← readWay w.domain.digest.width b
      let p ← readProof w known n a (w.domain.list (climb w.domain.digest m path)) b
      some (.batch path p)
    else none

/-- The whole judgement, from bytes. -/
def judge (w : World) (known : Bytes → Option Bytes) (direct : Bool) (authority message proof : Bytes) : Bool :=
  match readProof w known depth (Authority.decode authority) message proof with
  | none => false
  | some p => verify w depth direct (Authority.decode authority) message p

/-- **Bytes add nothing.** Whatever is accepted from bytes is an accepted proof for the one authority that these
bytes stand for, so every theorem about `verify` applies. -/
theorem judge_sound {w : World} {known : Bytes → Option Bytes} {d : Bool} {authority m proof : Bytes}
    (h : judge w known d authority m proof = true) :
    ∃ a p, a.WF ∧ a.encode = authority ∧ verify w depth d a m p = true := by
  unfold judge at h
  split at h
  · cases h
  · exact ⟨_, _, Authority.decode_wf _, Authority.encode_decode _, h⟩

end Hapteron
