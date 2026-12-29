import Hapteron.Registry
import Hapteron.Stream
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

/-- What a reader remembers, for each kind of stream. -/
inductive Kept
  /-- Every message, in order. -/
  | ordered (r : Reader)
  /-- Any order, with tags. -/
  | window (w : Window) (limit : Option Nat)
  /-- Any order, without a shared key: each message shows its way to a checkpoint. -/
  | signed (highest : List Signed)

def Kept.new (o : Opening) (tags : Option Tags) : Kept :=
  if o.order = 0 then .ordered .new else if tags.isSome then .window .new none else .signed []

def chunks (width : Nat) : Nat → Bytes → List Bytes
  | 0, _ => []
  | n + 1, b => b.take width :: chunks width n (b.drop width)

/-- The way to entry `i` of `n`. The hashes come from the leaf upwards. -/
def pathOf (width i n : Nat) (b : Bytes) : Option Path :=
  if b.length = (sides i n).length * width then
    some ((sides i n).zip (chunks width (sides i n).length b).reverse)
  else none

/-- There is room for one more message before the next checkpoint. The source lets no more than `window` messages wait.
If their checkpoint gets lost, it does not know this, and as many can follow before the next one. -/
def room (window : Nat) (r : Reader) : Bool := window == 0 || decide (r.pending.length < 2 * window)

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
    let c ← cs.find? (·.covers p)
    let path ← pathOf z.digest.width (p - c.first) c.count hashes
    if p ∉ c.used ∧ climb z.digest (leafOf p (salted [] m)) path = c.root then
      some (.signed (Signed.read p cs))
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
  if judge w known false signer digest proof = false then none else
  match s with
  | .ordered r =>
    (r.step w.domain fields (.checkpoint (value first) (value count) (flags == 1) previous root)).map .ordered
  | .window .. => none
  | .signed cs =>
    if value count = 0 then some (.signed cs)
    else (Signed.place ⟨value first, value count, root, []⟩ Signed.keep cs).map .signed

/-- A stream that a reader has accepted. -/
structure Following where
  author : Bytes
  fields : Bytes
  opening : Opening
  /-- The author's proof for the opening. -/
  proof : Proof
  tags : Option Tags
  kept : Kept

/-- A stream counts only as long as its opening does. So one that was opened with a grant ends with the grant. -/
def Following.counts (w : World) (s : Following) : Bool :=
  s.opening.inForce w s.fields &&
    verify w depth false (Authority.decode s.author) (w.domain.opening s.fields) s.proof

/-- The first frame. `a` is the authority that the reader expects, `me` the reader's own hash if it has one, and
`invited` the digest of its invitation if it sent one. -/
def openStream (w : World) (known : Bytes → Option Bytes) (a me invited : Bytes) (tags : Option Tags) (b : Bytes) :
    Option Following := do
  let f ← readFrame b
  let (fields, rest) ← readSized f.body
  let (author, proof) ← readSized rest
  let o ← readOpening w.domain.digest.width fields
  let p ← readProof w known depth (Authority.decode a) (w.domain.opening fields) proof
  let s : Following := ⟨a, fields, o, p, tags, .new o tags⟩
  if f.type = 2 ∧ f.flags = 0 ∧ (author = [] ∨ author = a) ∧ o.author = w.domain.id (Authority.decode a) ∧
      o.sane = true ∧ (o.audience = [] ∨ o.audience = me) ∧ o.answers = invited ∧
      (o.sealing = [] ↔ tags.isNone = true) ∧ s.counts w = true then some s
  else none

/-- Any other frame. The world is the one of this moment, not the one in which the stream was opened. -/
def Following.take (w : World) (known : Bytes → Option Bytes) (s : Following) (b : Bytes) : Option Following := do
  let f ← readFrame b
  let (short, rest) ← split 8 f.body
  if short ≠ (w.domain.opening s.fields).take 8 ∨ s.counts w = false then none else
  if f.type = 3 then
    let kept ← takeData w.domain s.fields s.opening.window s.tags s.kept b f.flags rest
    some { s with kept }
  else if f.type = 4 then
    let kept ← takeCheckpoint w known (s.opening.signs s.author) s.fields s.opening.window s.kept f.flags rest
    some { s with kept }
  else none

/-! ## A stream ends with its opening -/

theorem Following.take_counts {w : World} {known : Bytes → Option Bytes} {s s' : Following} {b : Bytes}
    (h : s.take w known b = some s') : s.counts w = true := by
  simp only [Following.take, Option.bind_eq_bind, Option.bind_eq_some_iff, Prod.exists] at h
  obtain ⟨_, _, _, _, _, h⟩ := h
  split at h
  · cases h
  · rename_i hc; simpa using (not_or.mp hc).2

/-- **A stream ends with every grant that its opening relies on.** When the grant is over or was revoked, no frame is
accepted any more. The proof may use the grant anywhere, for example for one member of a threshold. -/
theorem Following.ends_with_grant {w : World} {s : Following} {a c : Authority} {since till : Nat}
    (hu : Uses a c since till (Authority.decode s.author) s.proof)
    (h : till < w.now ∨ w.status (w.grant a c since till) = .revoked) (known : Bytes → Option Bytes) (b : Bytes) :
    s.take w known b = none := by
  refine Option.eq_none_iff_forall_not_mem.mpr fun s' hs => ?_
  have hc := take_counts hs
  simp only [counts, Bool.and_eq_true] at hc
  obtain ⟨h1, h2, _⟩ := uses_in_force hu hc.2
  simp only [World.within, Bool.and_eq_true, decide_eq_true_eq] at h1
  exact h.elim (by omega) h2

/-- **A request to end everything also ends the streams** that its author opened in that epoch or before, now and later.
Neither an opening nor a frame nor evidence is accepted if this is false. -/
theorem Opening.ends_with_epoch {z : Domain} {t : Moment} {g g' g'' : Registry} {a : Authority} {k : Nat} {e : Proof}
    (h : step z t g (.revokeAll a k e) = some g') (hl : Later z g' g'') {o : Opening} (ha : o.author = z.id a)
    (hk : o.epoch ≤ k) (t' : Moment) (fields : Bytes) : o.inForce (g''.world z t') fields = false := by
  have hne : o.epoch ≠ g''.epoch (z.id a) := Nat.ne_of_lt (Nat.lt_of_le_of_lt hk (epoch_over h hl))
  simp [Opening.inForce, Registry.world, ha, hne]

/-! ## Every position is read at most once -/

/-- A stream, and the frames that were accepted after its opening, latest first. Between two of them the time may have
changed, and also what is remembered about grants and streams. -/
inductive Followed : List Bytes → Following → Prop
  | opened {w : World} {known : Bytes → Option Bytes} {a me invited b : Bytes} {tags : Option Tags} {s : Following} :
      openStream w known a me invited tags b = some s → Followed [] s
  | next {past : List Bytes} {w : World} {known : Bytes → Option Bytes} {s s' : Following} {b : Bytes} :
      Followed past s → s.take w known b = some s' → Followed (b :: past) s'

/-- The position of a message, or of the frame that says that nothing follows. -/
def positionOf (b : Bytes) : Option Nat := do
  let f ← readFrame b
  let (_, rest) ← split 8 f.body
  let (p, _) ← split 8 rest
  if f.type = 3 then some (value p) else none

namespace Kept

/-- Nothing is accepted at position `p` any more. -/
def Spent (p : Nat) : Kept → Prop
  | .ordered r => p < r.next ∨ r.ended = true
  | .window w _ => w.fresh p = false
  | .signed cs => Signed.Spent p Signed.keep cs

def Sorted : Kept → Prop
  | .signed cs => Signed.Sorted cs
  | _ => True

/-- From `k` to `k'` nothing is forgotten. -/
def Keeps (k k' : Kept) : Prop := k.Sorted → k'.Sorted ∧ ∀ p, k.Spent p → k'.Spent p

theorem new_sorted (o : Opening) (tags : Option Tags) : (new o tags).Sorted := by
  unfold new
  split
  · trivial
  split
  · trivial
  · exact List.Pairwise.nil

theorem ordered_keeps {z : Domain} {o : Bytes} {r r' : Reader} {s : Step} (h : r.step z o s = some r') :
    r.ended = false ∧ Keeps (.ordered r) (.ordered r') := by
  have he : r.ended = false := Bool.eq_false_iff.mpr fun he => by rw [Reader.ended_is_final he] at h; cases h
  refine ⟨he, fun _ => ⟨trivial, fun p hp => .inl ?_⟩⟩
  have hp : p < r.next := hp.resolve_right (by simp [he])
  rw [Reader.next_eq] at hp ⊢
  rcases Reader.step_all h with ⟨m, _, e⟩ | e <;> rw [e]
  · rw [List.length_append]; omega
  · exact hp

theorem ordered_once {z : Domain} {o m : Bytes} {r r' : Reader} {p : Nat}
    (h : r.step z o (.data p m) = some r' ∨ r.step z o (.close p) = some r') :
    Keeps (.ordered r) (.ordered r') ∧ ¬ Spent p (.ordered r) ∧ Spent p (.ordered r') := by
  obtain ⟨he, hk⟩ := h.elim ordered_keeps ordered_keeps
  refine ⟨hk, ?_⟩
  simp only [Reader.step] at h
  rcases h with h | h <;> split at h <;> cases h <;> rename_i hc
  · refine ⟨by simp [Spent, he, hc.2], .inl ?_⟩
    simp only [Reader.next, List.length_append, List.length_singleton, hc.2]
    omega
  · exact ⟨by simp [Spent, he, hc.2], .inr (by simp [Reader.ended])⟩

theorem window_once {w w' : Window} {l l' : Option Nat} {p : Nat} (h : w.accept p = some w') :
    Keeps (.window w l) (.window w' l') ∧ ¬ Spent p (.window w l) ∧ Spent p (.window w' l') := by
  refine ⟨fun _ => ⟨trivial, fun q hq => Window.stays h hq⟩, fun hp => ?_, Window.used h⟩
  simp only [Spent] at hp
  simp [Window.accept, hp] at h

theorem signed_once {cs : List Signed} {c : Signed} {p : Nat} (hc : cs.find? (·.covers p) = some c) (hp : p ∉ c.used) :
    Keeps (.signed cs) (.signed (Signed.read p cs)) ∧ ¬ Spent p (.signed cs) ∧
      Spent p (.signed (Signed.read p cs)) := by
  have hm := List.mem_of_find?_eq_some hc
  have hcov := List.find?_some hc
  exact ⟨fun hs => ⟨Signed.read_sorted hs, fun q hq => Signed.read_stays hq⟩, fun h => hp (h.1 c hm hcov),
    Signed.read_spent ⟨c, hm, hcov⟩⟩

theorem data_once {z : Domain} {fields frame b x rest : Bytes} {window flags : Nat} {tags : Option Tags} {k k' : Kept}
    (h : takeData z fields window tags k frame flags b = some k') (hb : split 8 b = some (x, rest)) :
    Keeps k k' ∧ ¬ k.Spent (value x) ∧ k'.Spent (value x) := by
  simp only [takeData, hb, Option.bind_eq_bind, Option.bind_some] at h
  cases tags with
  | some t =>
    simp only at h
    split at h
    · cases h
    simp only [Option.bind_eq_some_iff, Prod.exists] at h
    obtain ⟨salt, m, _, h⟩ := h
    split at h
    · cases h
    cases k with
    | ordered r =>
      simp only at h
      split at h
      · obtain ⟨r', hr, rfl⟩ := Option.map_eq_some_iff.mp h
        exact ordered_once (m := m) (.inr hr)
      split at h
      · obtain ⟨r', hr, rfl⟩ := Option.map_eq_some_iff.mp h
        exact ordered_once (.inl hr)
      · cases h
    | window w limit =>
      simp only at h
      split at h
      · cases h
      · obtain ⟨w', hw, rfl⟩ := Option.map_eq_some_iff.mp h
        exact window_once hw
    | signed => cases h
  | none =>
    cases k with
    | ordered r =>
      simp only at h
      split at h
      · obtain ⟨r', hr, rfl⟩ := Option.map_eq_some_iff.mp h
        exact ordered_once (.inl hr)
      · cases h
    | window => cases h
    | signed cs =>
      simp only at h
      split at h
      · cases h
      simp only [Option.bind_eq_some_iff, Prod.exists] at h
      obtain ⟨_, _, _, _, _, _, c, hc, path, _, h⟩ := h
      split at h
      · rename_i hp; cases h; exact signed_once hc hp.1
      · cases h

theorem checkpoint_keeps {w : World} {known : Bytes → Option Bytes} {signer fields b : Bytes} {window flags : Nat}
    {k k' : Kept} (h : takeCheckpoint w known signer fields window k flags b = some k') : Keeps k k' := by
  simp only [takeCheckpoint, Option.bind_eq_bind, Option.bind_eq_some_iff, Prod.exists] at h
  obtain ⟨first, _, _, count, _, _, previous, _, _, root, proof, _, h⟩ := h
  split at h
  · cases h
  split at h
  · cases h
  cases k with
  | ordered r =>
    obtain ⟨r', hr, rfl⟩ := Option.map_eq_some_iff.mp h
    exact (ordered_keeps hr).2
  | window => cases h
  | signed cs =>
    simp only at h
    split at h
    · cases h; exact fun hs => ⟨hs, fun _ hp => hp⟩
    · obtain ⟨cs', hc, rfl⟩ := Option.map_eq_some_iff.mp h
      exact fun hs => ⟨(Signed.place_sorted hc hs).1, fun p hp => Signed.place_spent hc hs hp⟩

end Kept

theorem Followed.spent {past : List Bytes} {s : Following} (h : Followed past s) :
    s.kept.Sorted ∧ (past.filterMap positionOf).Nodup ∧ ∀ p ∈ past.filterMap positionOf, s.kept.Spent p := by
  induction h with
  | opened h =>
    refine ⟨?_, by simp, by simp⟩
    simp only [openStream, Option.bind_eq_bind, Option.bind_eq_some_iff, Prod.exists] at h
    obtain ⟨_, _, _, _, _, _, _, _, o, _, _, _, h⟩ := h
    split at h
    · cases h; exact Kept.new_sorted ..
    · cases h
  | @next past w known s s' b _ h ih =>
    obtain ⟨hs, hd, hp⟩ := ih
    simp only [Following.take, Option.bind_eq_bind, Option.bind_eq_some_iff, Prod.exists] at h
    obtain ⟨f, hf, short, rest, hsplit, h⟩ := h
    split at h
    · cases h
    split at h
    · rename_i ht
      obtain ⟨kept, hk, h⟩ := Option.bind_eq_some_iff.mp h
      cases h
      obtain ⟨x, r, hx⟩ : ∃ x r, split 8 rest = some (x, r) := by
        cases hx : split 8 rest with
        | none => simp [takeData, hx] at hk
        | some xr => exact ⟨xr.1, xr.2, rfl⟩
      have hb : positionOf b = some (value x) := by simp [positionOf, hf, hsplit, hx, ht]
      obtain ⟨h1, h2, h3⟩ := Kept.data_once hk hx
      obtain ⟨h1, h4⟩ := h1 hs
      rw [List.filterMap_cons_some hb]
      refine ⟨h1, List.nodup_cons.mpr ⟨fun hm => h2 (hp _ hm), hd⟩, fun p hm => ?_⟩
      rcases List.mem_cons.mp hm with rfl | hm
      · exact h3
      · exact h4 p (hp p hm)
    split at h
    · rename_i ht _
      obtain ⟨kept, hk, h⟩ := Option.bind_eq_some_iff.mp h
      cases h
      have hb : positionOf b = none := by
        simp only [positionOf, hf, hsplit, Option.bind_eq_bind, Option.bind_some, ite_eq_right ht]
        cases split 8 rest <;> rfl
      obtain ⟨h1, h4⟩ := Kept.checkpoint_keeps hk hs
      rw [List.filterMap_cons_none hb]
      exact ⟨h1, hd, fun p hm => h4 p (hp p hm)⟩
    · cases h

/-- **No position is accepted twice**, however messages, checkpoints and second copies of them arrive. This holds for
all kinds of streams. -/
theorem Followed.at_most_once {past : List Bytes} {s : Following} (h : Followed past s) :
    (past.filterMap positionOf).Nodup := h.spent.2.1

/-! ## Grants and revocations

They can be sent like anything else, so that others can check and record them. -/

/-- `grantor` lets `grantee` sign for it. Both are here in full, not by their hashes. -/
structure Grant where
  grantor : Bytes
  grantee : Bytes
  since : Nat
  till : Nat
  epoch : Nat
  evidence : Bytes

/-- A grant or a stream is over. `kind` and `content` are those of the statement that ends. With kind 3 all grants and
streams of the author are over, up to an epoch, and the content is that of the request itself. -/
structure Revocation where
  author : Bytes
  kind : UInt8
  content : Bytes
  evidence : Bytes

def writeFrame (type : Nat) (body : Bytes) : Bytes := be 4 (8 + body.length) ++ (1 :: 0 :: (be 2 type ++ body))

def Grant.write (g : Grant) : Bytes :=
  writeFrame 6 (sized g.grantor ++ (sized g.grantee ++ (be 8 g.since ++ (be 8 g.till ++ (be 8 g.epoch ++ g.evidence)))))

def Grant.read (b : Bytes) : Option Grant := do
  let f ← readFrame b
  let (grantor, b) ← readSized f.body
  let (grantee, b) ← readSized b
  let (since, b) ← split 8 b
  let (till, b) ← split 8 b
  let (epoch, evidence) ← split 8 b
  if f.type = 6 ∧ f.flags = 0 then some ⟨grantor, grantee, value since, value till, value epoch, evidence⟩ else none

def Revocation.write (r : Revocation) : Bytes :=
  writeFrame 7 (sized r.author ++ (r.kind :: (sized r.content ++ r.evidence)))

def Revocation.read (b : Bytes) : Option Revocation := do
  let f ← readFrame b
  let (author, b) ← readSized f.body
  match b with
  | [] => none
  | kind :: b =>
    let (content, evidence) ← readSized b
    if f.type = 7 ∧ f.flags = 0 ∧ 1 ≤ kind ∧ kind ≤ 8 then some ⟨author, kind, content, evidence⟩ else none

/-- Within the limits of the format. -/
def Grant.Fits (g : Grant) : Prop :=
  g.grantor.length < 2 ^ 24 ∧ g.grantee.length < 2 ^ 24 ∧ g.since < 256 ^ 8 ∧ g.till < 256 ^ 8 ∧ g.epoch < 256 ^ 8 ∧
    g.write.length < 256 ^ 4

def Revocation.Fits (r : Revocation) : Prop :=
  r.author.length < 2 ^ 24 ∧ 1 ≤ r.kind ∧ r.kind ≤ 8 ∧ r.content.length < 2 ^ 24 ∧ r.write.length < 256 ^ 4

theorem readFrame_writeFrame {type : Nat} {body : Bytes} (ht : type < 256 ^ 2)
    (hl : (writeFrame type body).length < 256 ^ 4) : readFrame (writeFrame type body) = some ⟨0, type, body⟩ := by
  have hn : (writeFrame type body).length = 8 + body.length := by simp [writeFrame]; omega
  rw [hn] at hl
  have h1 : split 4 (writeFrame type body) = some (be 4 (8 + body.length), 1 :: 0 :: (be 2 type ++ body)) :=
    split_append (be_length ..)
  have h2 : ∀ (x : UInt8) (b : Bytes), split 1 (x :: b) = some ([x], b) := fun x b => split_append (a := [x]) rfl
  simp only [readFrame, h1, h2, split_append (be_length 2 type), Option.bind_eq_bind, Option.bind_some, value_be hl,
    value_be ht, hn]
  rfl

/-- **A grant is read as it was written.** -/
theorem Grant.read_write {g : Grant} (h : g.Fits) : Grant.read g.write = some g := by
  obtain ⟨h1, h2, h3, h4, h5, h6⟩ := h
  simp only [Grant.read, Grant.write, readFrame_writeFrame (by decide) h6, Option.bind_eq_bind, Option.bind_some,
    readSized_sized h1, readSized_sized h2, split_append (be_length _ _), value_be h3, value_be h4, value_be h5]
  rfl

/-- **So is a revocation.** -/
theorem Revocation.read_write {r : Revocation} (h : r.Fits) : Revocation.read r.write = some r := by
  obtain ⟨h1, h2, h3, h4, h5⟩ := h
  simp only [Revocation.read, Revocation.write, readFrame_writeFrame (by decide) h5, Option.bind_eq_bind,
    Option.bind_some, readSized_sized h1, readSized_sized h4]
  exact ite_eq_left ⟨trivial, trivial, h2, h3⟩

/-- What a grant asks a registry to do. It was made for one epoch of the grantor and counts in no other. -/
def Grant.op (w : World) (known : Bytes → Option Bytes) (g : Grant) : Option Op := do
  let a := Authority.decode g.grantor
  let c := w.domain.id (Authority.decode g.grantee)
  let e ← readProof w known depth a (w.domain.grant (w.domain.id a) c g.since g.till g.epoch) g.evidence
  if g.epoch = w.epoch (w.domain.id a) then some (.record a c g.since g.till e) else none

/-- The same for a revocation. The statement that ends begins with the hash of its author, so nobody can end a statement
of somebody else. -/
def Revocation.op (w : World) (known : Bytes → Option Bytes) (r : Revocation) : Option Op := do
  let a := Authority.decode r.author
  let (author, rest) ← split w.domain.digest.width r.content
  if author ≠ w.domain.id a then none else
  if r.kind = 3 then
    let e ← readProof w known depth a (w.domain.statement 3 r.content) r.evidence
    if rest.length = 8 then some (.revokeAll a (value rest) e) else none
  else
    let e ← readProof w known depth a (w.domain.revoke (w.domain.statement r.kind r.content)) r.evidence
    some (.revoke a r.kind rest e)

/-- **What is recorded is the grant that was sent.** -/
theorem Grant.op_records {z : Domain} {t : Moment} {g g' : Registry} {known : Bytes → Option Bytes} {x : Grant}
    {op : Op} (h : x.op (g.world z t) known = some op) (hs : step z t g op = some g') :
    g'.status (z.grant (z.id (Authority.decode x.grantor)) (z.id (Authority.decode x.grantee)) x.since x.till x.epoch) =
      .recorded := by
  simp only [Grant.op, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
  obtain ⟨e, _, h⟩ := h
  split at h
  · rename_i he
    cases h
    simp only [step] at hs
    split at hs
    · cases hs; rw [he]; exact put_same ..
    · cases hs
  · cases h

/-- **What ends is the statement that the revocation names**, or, with kind 3, every epoch up to the one in it. -/
theorem Revocation.op_ends {z : Domain} {t : Moment} {g g' : Registry} {known : Bytes → Option Bytes} {r : Revocation}
    {op : Op} (h : r.op (g.world z t) known = some op) (hs : step z t g op = some g') :
    (r.kind ≠ 3 → g'.status (z.statement r.kind r.content) = .revoked) ∧
      (r.kind = 3 → ∃ n, r.content = z.id (Authority.decode r.author) ++ be 8 n ∧
        ∀ k ≤ n, k < g'.epoch (z.id (Authority.decode r.author))) := by
  simp only [Revocation.op, Option.bind_eq_bind, Option.bind_eq_some_iff, Prod.exists] at h
  obtain ⟨author, rest, hr, h⟩ := h
  split at h
  · cases h
  rename_i ha
  have hc : r.content = z.id (Authority.decode r.author) ++ rest := by
    rw [(split_some hr).1, Classical.not_not.mp ha]; rfl
  split at h
  · rename_i hk
    obtain ⟨e, _, h⟩ := Option.bind_eq_some_iff.mp h
    split at h
    · rename_i hl
      cases h
      refine ⟨fun h => absurd hk h, fun _ => ⟨value rest, by rw [hc, be_value hl], fun k hle => ?_⟩⟩
      exact (revokeAll_ends hs k).mpr (.inr hle)
    · cases h
  · rename_i hk
    obtain ⟨e, _, h⟩ := Option.bind_eq_some_iff.mp h
    cases h
    refine ⟨fun _ => ?_, fun h => absurd h hk⟩
    simp only [step] at hs
    split at hs
    · cases hs; rw [hc]; exact put_same ..
    · cases hs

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
