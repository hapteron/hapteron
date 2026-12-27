import Hapteron.Stream
import Hapteron.Standard
import Hapteron.Wire

/-!
# Frames

What is sent for a stream, byte by byte, and what a reader does with it. Every frame begins with its length (4), a
version (1), flags (1) and its type (2). What follows depends on the type. A reader refuses whatever it does not
understand: another version, a flag it does not know, bytes that are left over.
-/

namespace Hapteron

structure Frame where
  flags : Nat
  type : Nat
  body : Bytes

def readFrame (b : Bytes) : Option Frame := do
  let (n, rest) ← split 4 b
  let (v, rest) ← split 1 rest
  let (f, rest) ← split 1 rest
  let (t, rest) ← split 2 rest
  if value n = b.length ∧ value v = 1 then some ⟨value f, value t, rest⟩ else none

/-! ## Opening a stream -/

/-- What the source lays down once. -/
structure Opening where
  author : Bytes
  epoch : Nat
  nonce : Bytes
  /-- 0: every message comes, in order. 1: messages may get lost and arrive in any order. -/
  order : Nat
  /-- How many messages may wait for a checkpoint, which bounds what both sides remember. 0: there are none. -/
  window : Nat
  /-- The hash of the only authority that this is meant for. Empty: whoever reads it. -/
  audience : Bytes
  /-- For the application. -/
  label : Bytes
  /-- Who signs the checkpoints. Empty: the author itself. -/
  signer : Bytes
  since : Nat
  till : Nat
  /-- The digest of the invitation that this answers. Empty: there was none. -/
  answers : Bytes
  /-- How the key for the tags was agreed. Empty: there are no tags. -/
  sealing : Bytes

def readOpening (width : Nat) (b : Bytes) : Option Opening := do
  let (author, b) ← split width b
  let (epoch, b) ← split 8 b
  let (nonce, b) ← split 32 b
  let (order, b) ← split 1 b
  let (window, b) ← split 4 b
  let (audience, b) ← readSized b
  let (label, b) ← readSized b
  let (signer, b) ← readSized b
  let (since, b) ← split 8 b
  let (till, b) ← split 8 b
  let (answers, b) ← readSized b
  let (sealing, b) ← readSized b
  if b = [] ∧ value order ≤ 1 then
    some ⟨author, value epoch, nonce, value order, value window, audience, label, signer, value since, value till, answers, sealing⟩
  else none

/-- Without tags only checkpoints can prove anything. With tags in any order there is nothing to checkpoint. -/
def Opening.sane (o : Opening) : Bool :=
  if o.sealing = [] then decide (0 < o.window) else o.order == 0 || o.window == 0

/-- The authority whose proof a checkpoint needs. -/
def Opening.signs (o : Opening) (a : Bytes) : Bytes := if o.signer = [] then a else o.signer

/-- An opening counts from one time to another, until its author revokes it, or everything. -/
def Opening.inForce (w : World) (fields : Bytes) (o : Opening) : Bool :=
  w.within o.since o.till && (o.epoch == w.epoch o.author && decide (w.status (w.domain.opening fields) ≠ .revoked))

/-! ## Reading messages -/

/-- What stands in the tree for a message: a salt, with its length in front, and the message. Without encryption the salt
is empty. With encryption it is secret, and keeps others from checking guesses against the hashes that they see. -/
def salted (salt m : Bytes) : Bytes := be 1 salt.length ++ (salt ++ m)

theorem salted_inj {s s' m m' : Bytes} (h1 : s.length < 256) (h2 : s'.length < 256) (h : salted s m = salted s' m') :
    s = s' ∧ m = m' := by
  obtain ⟨a, b⟩ := List.append_inj h (by simp)
  exact List.append_inj b (be_inj (k := 1) (by omega) (by omega) a)

/-- Tags of a sealed stream: how long they are, and what a frame contains if its tag fits the position, the beginning of
the frame, and the content: the salt and the message. -/
structure Tags where
  length : Nat
  opened : (position : Nat) → (before content tag : Bytes) → Option (Bytes × Bytes)

/-- A checkpoint whose signature was checked, and the positions that were read. -/
structure Signed where
  first : Nat
  count : Nat
  root : Bytes
  used : List Nat

/-- What a reader remembers, for each kind of stream. -/
inductive Kept
  /-- Every message, in order. -/
  | ordered (r : Reader)
  /-- Any order, with tags. -/
  | window (w : Window) (limit : Option Nat)
  /-- Any order, without a shared key: each message shows its way to a checkpoint. -/
  | signed (newest : List Signed)

/-- How many checkpoints are kept when messages come in any order. -/
def keep : Nat := 8

def chunks (width : Nat) : Nat → Bytes → List Bytes
  | 0, _ => []
  | n + 1, b => b.take width :: chunks width n (b.drop width)

/-- The way to entry `i` of `n`. The hashes come from the leaf upwards. -/
def pathOf (width i n : Nat) (b : Bytes) : Option Path :=
  if b.length = (sides i n).length * width then
    some ((sides i n).zip (chunks width (sides i n).length b).reverse)
  else none

/-- There is room for one more message before the next checkpoint. -/
def room (window : Nat) (r : Reader) : Bool := window == 0 || decide (r.pending.length < window)

def takeData (z : Domain) (fields : Bytes) (window : Nat) (tags : Option Tags) (s : Kept) (frame : Bytes) (flags : Nat) (b : Bytes) :
    Option Kept := do
  let (p, b) ← split 8 b
  let p := value p
  match tags, s with
  | some t, s =>
    if b.length < t.length ∨ 1 < flags then none else
    let (salt, m) ← t.opened p (frame.take 24) (b.take (b.length - t.length)) (b.drop (b.length - t.length))
    if 256 ≤ salt.length ∨ (flags = 1 ∧ m ≠ []) then none else
    match s with
    | .ordered r =>
      if flags = 1 then (r.step z fields (.close p)).map .ordered
      else if room window r then (r.step z fields (.data p (salted salt m))).map .ordered else none
    | .window w limit =>
      if limit.any (· ≤ p) then none else
      (w.accept p).map fun w => .window w (if flags = 1 then some p else limit)
    | .signed _ => none
  | none, .ordered r => if flags = 0 ∧ room window r = true then (r.step z fields (.data p (salted [] b))).map .ordered else none
  | none, .signed cs =>
    if flags ≠ 2 then none else
    let (levels, b) ← split 1 b
    let (hashes, m) ← split (value levels * z.digest.width) b
    let c ← cs.find? fun c => decide (c.first ≤ p) && decide (p < c.first + c.count)
    let path ← pathOf z.digest.width (p - c.first) c.count hashes
    if c.used.contains p = false ∧ climb z.digest (leafOf p (salted [] m)) path = c.root then
      some (.signed (cs.map fun x => if x.first = c.first ∧ x.count = c.count then { x with used := p :: x.used } else x))
    else none
  | none, .window .. => none

def takeCheckpoint (w : World) (known : Bytes → Option Bytes) (signer fields : Bytes) (window : Nat) (s : Kept) (flags : Nat)
    (b : Bytes) : Option Kept := do
  let (first, b) ← split 8 b
  let (count, b) ← split 4 b
  let (previous, b) ← split w.domain.digest.width b
  let (root, proof) ← split w.domain.digest.width b
  if 1 < flags ∨ window = 0 ∨ window < value count then none else
  let digest := w.domain.checkpoint (w.domain.opening fields) (value first) (value count) (flags == 1) previous root
  match s with
  | .ordered r => do
    let r ← r.step w.domain fields (.checkpoint (value first) (value count) (flags == 1) previous root)
    if judge w known false signer digest proof then some (.ordered r) else none
  | .window .. => none
  | .signed cs =>
    if cs.any fun c => decide (c.first < value first + value count) && decide (value first < c.first + c.count) then none
    else if judge w known false signer digest proof then
      some (.signed ((⟨value first, value count, root, []⟩ :: cs).take keep))
    else none

/-- A stream that a reader has accepted. -/
structure Following where
  fields : Bytes
  opening : Opening
  signer : Bytes
  tags : Option Tags
  kept : Kept

/-- The first frame. `a` is the authority that the reader expects, `me` the reader's own hash if it has one, and
`invited` the digest of its invitation if it sent one. -/
def openStream (w : World) (known : Bytes → Option Bytes) (a me invited : Bytes) (tags : Option Tags) (b : Bytes) :
    Option Following := do
  let f ← readFrame b
  let (fields, rest) ← readSized f.body
  let (author, proof) ← readSized rest
  let o ← readOpening w.domain.digest.width fields
  if f.type = 2 ∧ f.flags = 0 ∧ (author = [] ∨ author = a) ∧ o.author = w.domain.id (Authority.decode a) ∧
      o.sane = true ∧ o.inForce w fields = true ∧ (o.audience = [] ∨ o.audience = me) ∧ o.answers = invited ∧
      (o.sealing = [] ↔ tags.isNone = true) ∧ judge w known false a (w.domain.opening fields) proof = true then
    some ⟨fields, o, o.signs a, tags,
      if o.order = 0 then .ordered .new else if tags.isSome then .window .new none else .signed []⟩
  else none

/-- Any other frame. -/
def Following.take (w : World) (known : Bytes → Option Bytes) (s : Following) (b : Bytes) : Option Following := do
  let f ← readFrame b
  let (short, rest) ← split 8 f.body
  if short ≠ (w.domain.opening s.fields).take 8 ∨ s.opening.inForce w s.fields = false then none else
  if f.type = 3 then
    let kept ← takeData w.domain s.fields s.opening.window s.tags s.kept b f.flags rest
    some { s with kept }
  else if f.type = 4 then
    let kept ← takeCheckpoint w known s.signer s.fields s.opening.window s.kept f.flags rest
    some { s with kept }
  else none

/-! ## Evidence -/

/-- What evidence shows: the source of stream `opening` put this message at this position. -/
structure Shown where
  fields : Bytes
  opening : Opening
  position : Nat
  salt : Bytes

/-- The checkpoint that an evidence is about. Its root is computed from the message. -/
def evidenceDigest (z : Domain) (fields : Bytes) (first count : Nat) (last : Bool) (previous m : Bytes) (p : Nat)
    (path : Path) : Bytes :=
  z.checkpoint (z.opening fields) first count last previous (climb z.digest (leafOf p m) path)

/-- If the author signs the checkpoints itself, they contain the digest of the opening, and nothing else is needed. -/
def openedBy (w : World) (known : Bytes → Option Bytes) (a fields : Bytes) (o : Opening) (proof : Bytes) : Bool :=
  if o.signer = [] then proof == [] else judge w known false a (w.domain.opening fields) proof

def checkEvidence (w : World) (known : Bytes → Option Bytes) (a m b : Bytes) : Option Shown := do
  let width := w.domain.digest.width
  let f ← readFrame b
  let (fields, b) ← readSized f.body
  let (opened, b) ← readSized b
  let (first, b) ← split 8 b
  let (count, b) ← split 4 b
  let (previous, b) ← split width b
  let (signed, b) ← readSized b
  let (p, b) ← split 8 b
  let (n, b) ← split 1 b
  let (salt, b) ← split (value n) b
  let o ← readOpening width fields
  let path ← pathOf width (value p - value first) (value count) b
  if f.type = 5 ∧ f.flags ≤ 1 ∧ o.author = w.domain.id (Authority.decode a) ∧ o.inForce w fields = true ∧
      value first ≤ value p ∧ value p < value first + value count ∧
      openedBy w known a fields o opened = true ∧
      judge w known false (o.signs a) (evidenceDigest w.domain fields (value first) (value count)
        (f.flags == 1) previous (salted salt m) (value p) path) signed = true then
    some ⟨fields, o, value p, salt⟩
  else none

theorem value_split {k : Nat} {b x y : Bytes} (h : split k b = some (x, y)) : value x < 256 ^ k := by
  have := value_lt x
  rwa [(split_some h).2] at this

theorem chunks_length {width n : Nat} {b : Bytes} (h : b.length = n * width) : ∀ x ∈ chunks width n b, x.length = width := by
  induction n generalizing b with
  | zero => simp [chunks]
  | succ n ih =>
    rw [Nat.succ_mul] at h
    intro x hx
    rcases List.mem_cons.mp hx with rfl | hx
    · rw [List.length_take]; omega
    · exact ih (by rw [List.length_drop]; omega) x hx

theorem pathOf_width {width i n : Nat} {b : Bytes} {path : Path} (h : pathOf width i n b = some path) :
    ∀ s ∈ path, s.2.length = width := by
  unfold pathOf at h
  split at h
  · rename_i hl
    cases h
    intro s hs
    exact chunks_length hl _ (List.mem_reverse.mp (List.of_mem_zip hs).2)
  · cases h

/-- **Evidence that is accepted is about what the source really said.** The assumption is that a proof by the signer for a
checkpoint of this stream is only ever accepted for a stage of the one history `H` that the source signed. By the
theorem `sound` anything else is a forgery or a collision. -/
theorem evidence_in_history {w : World} {known : Bytes → Option Bytes} {a m b : Bytes} {s : Shown}
    (h : checkEvidence w known a m b = some s) {H : List Batch}
    (signs : ∀ f c l v r proof, judge w known false (s.opening.signs a)
        (w.domain.checkpoint (w.domain.opening s.fields) f c l v r) proof = true →
      ∃ k x older, H.drop k = x :: older ∧ Fits (x :: older) ∧
        w.domain.checkpoint (w.domain.opening s.fields) f c l v r = head w.domain s.fields (x :: older)) :
    (said H)[s.position]? = some (salted s.salt m) ∨ ∃ xy, Clash w.domain.digest xy := by
  simp only [checkEvidence, Option.bind_eq_bind, Option.bind_eq_some_iff, Prod.exists] at h
  obtain ⟨f, _, fields, b1, h1, opened, b2, h2, first, b3, h3, count, b4, h4, previous, b5, h5, signed, b6, h6, p, b7, h7,
    n, b8, _, salt, b9, _, o, h8, path, h9, h⟩ := h
  split at h
  · rename_i hc
    cases h
    obtain ⟨_, _, _, _, _, _, _, hs⟩ := hc
    obtain ⟨k, x, older, hk, hf, e⟩ := signs _ _ _ _ _ _ hs
    rcases evidence_sound hf (value_split h3) (value_split h4) (value_split h7) (split_some h5).2 (pathOf_width h9) e with
      r | c | c
    · refine .inl ?_
      have hp := Reader.said_drop H k
      rw [hk] at hp
      obtain ⟨t, ht⟩ := hp
      rw [← ht, List.getElem?_append_left (List.getElem?_eq_some_iff.mp r).1]
      exact r
    · exact .inr ⟨_, c⟩
    · exact .inr ⟨_, c⟩
  · cases h

theorem salt_short {w : World} {known : Bytes → Option Bytes} {a m b : Bytes} {s : Shown}
    (h : checkEvidence w known a m b = some s) : s.salt.length < 256 := by
  simp only [checkEvidence, Option.bind_eq_bind, Option.bind_eq_some_iff, Prod.exists] at h
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, n, _, h8, salt, _, h9, _, _, _, _, h⟩ := h
  split at h
  · cases h
    have := value_split h8
    rw [(split_some h9).2]
    omega
  · cases h

/-- **Nobody can show two different messages for one position of a stream**, whatever salt they claim. -/
theorem evidence_unique {w : World} {known : Bytes → Option Bytes} {a m m' b b' : Bytes} {s s' : Shown}
    (h : checkEvidence w known a m b = some s) (h' : checkEvidence w known a m' b' = some s')
    (same : s.fields = s'.fields) (opening : s.opening = s'.opening) (position : s.position = s'.position) {H : List Batch}
    (signs : ∀ f c l v r proof, judge w known false (s.opening.signs a)
        (w.domain.checkpoint (w.domain.opening s.fields) f c l v r) proof = true →
      ∃ k x older, H.drop k = x :: older ∧ Fits (x :: older) ∧
        w.domain.checkpoint (w.domain.opening s.fields) f c l v r = head w.domain s.fields (x :: older)) :
    m = m' ∨ ∃ xy, Clash w.domain.digest xy := by
  rcases evidence_in_history h signs with e | c
  · rcases evidence_in_history h' (H := H) (by rw [← same, ← opening]; exact signs) with e' | c
    · rw [← position, e] at e'
      exact .inl (salted_inj (salt_short h) (salt_short h') (Option.some.inj e')).2
    · exact .inr c
  · exact .inr c

end Hapteron
