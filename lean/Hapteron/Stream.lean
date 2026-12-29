import Hapteron.Statements

/-!
# Streams

A stream is a sequence of messages from one source. The source signs once to open it. From then on a message
costs a hash, a tag, or both, and now and then the source signs a checkpoint, which covers all messages since the
one before. Each checkpoint contains the digest of the previous one, and the first contains the digest of the
opening. So the newest signature covers everything.

This file is about what a reader can conclude. A reader that shares a key with the source knows at once, from the
tag, that a message is genuine. A reader without a key knows it with the next checkpoint, and so does anyone to whom
the message is shown later.
-/

namespace Hapteron

/-- The messages between two signatures. -/
structure Batch where
  messages : List Bytes
  /-- Nothing follows. -/
  last : Bool
  deriving DecidableEq

/-- How many messages, over all batches. Histories are written with the newest batch first. -/
def size : List Batch → Nat
  | [] => 0
  | b :: older => size older + b.messages.length

/-- All messages, oldest first. -/
def said : List Batch → List Bytes
  | [] => []
  | b :: older => said older ++ b.messages

/-- A message under its position. -/
def leafOf (position : Nat) (m : Bytes) : Bytes := be 8 position ++ m

def leavesFrom : Nat → List Bytes → List Bytes
  | _, [] => []
  | p, m :: ms => leafOf p m :: leavesFrom (p + 1) ms

def batchTree (first : Nat) (ms : List Bytes) : Tree := Tree.ofList (leavesFrom first ms) []

namespace Domain

/-- The stream is known by the digest of its opening. What an opening contains is fixed in the format. -/
def opening (z : Domain) (fields : Bytes) : Bytes := z.statement 6 fields

def checkpointFields (stream : Bytes) (first count : Nat) (last : Bool) (previous root : Bytes) : Bytes :=
  stream ++ (be 8 first ++ (be 4 count ++ ((if last then 1 else 0) :: (previous ++ root))))

def checkpoint (z : Domain) (stream : Bytes) (first count : Nat) (last : Bool) (previous root : Bytes) : Bytes :=
  z.statement 7 (checkpointFields stream first count last previous root)

end Domain

/-- What is hashed for the newest checkpoint of a stream. Before the first one, that is the opening. -/
def headContent (z : Domain) (o : Bytes) : List Batch → Bytes
  | [] => z.content 6 o
  | b :: older => z.content 7 (Domain.checkpointFields (z.opening o) (size older) b.messages.length b.last
      (z.digest.run (headContent z o older)) ((batchTree (size older) b.messages).root z.digest))

/-- The digest of the newest checkpoint. -/
def head (z : Domain) (o : Bytes) (bs : List Batch) : Bytes := z.digest.run (headContent z o bs)

/-- Within the limits of the format. -/
def Fits : List Batch → Prop
  | [] => True
  | b :: older => size (b :: older) < 256 ^ 8 ∧ b.messages.length < 256 ^ 4 ∧ Fits older

/-! ## Lists of messages -/

theorem said_length (bs : List Batch) : (said bs).length = size bs := by
  induction bs with
  | nil => rfl
  | cons b older ih => simp [said, size, ih]

theorem leavesFrom_length (p : Nat) (ms : List Bytes) : (leavesFrom p ms).length = ms.length := by
  induction ms generalizing p with
  | nil => rfl
  | cons m ms ih => simp [leavesFrom, ih]

theorem leavesFrom_inj {p : Nat} {ms ms' : List Bytes} (h : leavesFrom p ms = leavesFrom p ms') : ms = ms' := by
  induction ms generalizing p ms' with
  | nil => cases ms' with
    | nil => rfl
    | cons => simp [leavesFrom] at h
  | cons m ms ih => cases ms' with
    | nil => simp [leavesFrom] at h
    | cons m' ms' =>
      simp only [leavesFrom, List.cons.injEq] at h
      rw [(List.append_inj h.1 (by simp)).2, ih h.2]

theorem mem_leavesFrom {p : Nat} {ms : List Bytes} {x : Bytes} (h : x ∈ leavesFrom p ms) :
    ∃ i m, ms[i]? = some m ∧ x = leafOf (p + i) m := by
  induction ms generalizing p with
  | nil => simp [leavesFrom] at h
  | cons m ms ih =>
    rcases List.mem_cons.mp h with rfl | h
    · exact ⟨0, m, by simp, rfl⟩
    · obtain ⟨i, m', h1, h2⟩ := ih h
      exact ⟨i + 1, m', by simpa using h1, by rw [h2]; congr 1; omega⟩

theorem batch_inj (h : HashFn) {p : Nat} {ms ms' : List Bytes} (hl : ms.length = ms'.length)
    (e : (batchTree p ms).root h = (batchTree p ms').root h) :
    ms = ms' ∨ Clash h (Tree.clash h (batchTree p ms) (batchTree p ms')) := by
  refine (Tree.root_inj h _ _ e).imp_left fun e => ?_
  by_cases hm : ms = []
  · subst hm; exact (List.length_eq_zero_iff.mp (by simpa using hl.symm)).symm
  · have h1 : leavesFrom p ms ≠ [] := by
      intro e; have := congrArg List.length e
      rw [leavesFrom_length] at this; exact hm (List.length_eq_zero_iff.mp this)
    have h2 : leavesFrom p ms' ≠ [] := by
      intro e; have := congrArg List.length e
      rw [leavesFrom_length] at this
      exact hm (List.length_eq_zero_iff.mp (by rw [hl]; exact this))
    have := congrArg Tree.leaves e
    rw [batchTree, batchTree, Tree.leaves_ofList _ _ h1, Tree.leaves_ofList _ _ h2] at this
    exact leavesFrom_inj this

/-! ## The newest checkpoint covers everything -/

theorem checkpointFields_inj {z : Domain} {s s' : Bytes} {f f' c c' : Nat} {l l' : Bool} {v v' r r' : Bytes}
    (hs : s.length = z.digest.width) (hs' : s'.length = z.digest.width)
    (hv : v.length = z.digest.width) (hv' : v'.length = z.digest.width)
    (hf : f < 256 ^ 8) (hf' : f' < 256 ^ 8) (hc : c < 256 ^ 4) (hc' : c' < 256 ^ 4)
    (h : Domain.checkpointFields s f c l v r = Domain.checkpointFields s' f' c' l' v' r') :
    s = s' ∧ f = f' ∧ c = c' ∧ l = l' ∧ v = v' ∧ r = r' := by
  obtain ⟨h1, h⟩ := List.append_inj h (by rw [hs, hs'])
  obtain ⟨h2, h⟩ := List.append_inj h (by simp)
  obtain ⟨h3, h⟩ := List.append_inj h (by simp)
  obtain ⟨h4, h⟩ := List.cons.inj h
  obtain ⟨h5, h6⟩ := List.append_inj h (by rw [hv, hv'])
  refine ⟨h1, be_inj hf hf' h2, be_inj hc hc' h3, ?_, h5, h6⟩
  cases l <;> cases l' <;> simp at h4 <;> rfl

/-- Where two histories with the same newest digest first differ. -/
def headClash (z : Domain) (o : Bytes) : List Batch → List Batch → Bytes × Bytes
  | b :: bs, b' :: bs' =>
    if headContent z o (b :: bs) = headContent z o (b' :: bs') then
      if bs = bs' then Tree.clash z.digest (batchTree (size bs) b.messages) (batchTree (size bs') b'.messages)
      else headClash z o bs bs'
    else (headContent z o (b :: bs), headContent z o (b' :: bs'))
  | bs, bs' => (headContent z o bs, headContent z o bs')

/-- **One digest, one history.** The digest of the newest checkpoint fixes every message before it, their order, and
whether the stream has ended. Nothing can be missing, added or moved without a collision, and here it is. -/
theorem one_history {z : Domain} {o : Bytes} {bs bs' : List Batch} (hf : Fits bs) (hf' : Fits bs')
    (h : head z o bs = head z o bs') : bs = bs' ∨ Clash z.digest (headClash z o bs bs') := by
  have hw : ∀ x, (z.digest.run x).length = z.digest.width := z.digest.run_length
  induction bs generalizing bs' with
  | nil =>
    cases bs' with
    | nil => exact .inl rfl
    | cons b' bs' =>
      refine .inr ⟨fun e => ?_, h⟩
      exact absurd (Domain.content_inj e).1 (by decide)
  | cons b bs ih =>
    cases bs' with
    | nil =>
      refine .inr ⟨fun e => ?_, h⟩
      exact absurd (Domain.content_inj e).1 (by decide)
    | cons b' bs' =>
      by_cases hc : headContent z o (b :: bs) = headContent z o (b' :: bs')
      · have hfields := (Domain.content_inj hc).2
        simp only [Fits, size] at hf hf'
        obtain ⟨_, h1, h2, h3, h4, h5⟩ := checkpointFields_inj (z := z) (hw _) (hw _) (hw _) (hw _)
          (by omega) (by omega) hf.2.1 hf'.2.1 hfields
        rcases ih hf.2.2 hf'.2.2 h4 with e | c
        · subst e
          rcases batch_inj z.digest h2 h5 with e | c
          · refine .inl ?_
            obtain ⟨m, l⟩ := b
            obtain ⟨m', l'⟩ := b'
            simp only at e h3
            rw [e, h3]
          · exact .inr (by simpa [headClash, hc] using c)
        · by_cases e : bs = bs'
          · subst e
            rcases batch_inj z.digest h2 h5 with e | c
            · refine .inl ?_
              obtain ⟨m, l⟩ := b
              obtain ⟨m', l'⟩ := b'
              simp only at e h3
              rw [e, h3]
            · exact .inr (by simpa [headClash, hc] using c)
          · exact .inr (by simpa [headClash, hc, e] using c)
      · refine .inr ?_
        rw [headClash, ite_eq_right hc]; exact ⟨hc, h⟩

/-! ## One message for a third party -/

/-- **Evidence is about one message at one position.** Whoever holds the digest of a checkpoint of a stream and is shown a
message, a position and the hashes along the way knows that this very message stands at this position. -/
theorem evidence_sound {z : Domain} {o : Bytes} {b : Batch} {older : List Batch} (hf : Fits (b :: older))
    {first count p : Nat} {last : Bool} {previous m : Bytes} {path : Path}
    (h1 : first < 256 ^ 8) (h2 : count < 256 ^ 4) (h3 : p < 256 ^ 8) (hv : previous.length = z.digest.width)
    (hw : ∀ s ∈ path, s.2.length = z.digest.width)
    (h : z.checkpoint (z.opening o) first count last previous (climb z.digest (leafOf p m) path) = head z o (b :: older)) :
    (said (b :: older))[p]? = some m ∨
      Clash z.digest (z.content 7 (Domain.checkpointFields (z.opening o) first count last previous
        (climb z.digest (leafOf p m) path)), headContent z o (b :: older)) ∨
      Clash z.digest (clash z.digest (leafOf p m) (batchTree (size older) b.messages) path) := by
  rcases same_or_clash h with e | c
  · simp only [Fits, size] at hf
    obtain ⟨_, _, _, _, _, e⟩ := checkpointFields_inj (z := z) (z.digest.run_length _) (z.digest.run_length _) hv
      (z.digest.run_length _) h1 (by omega) h2 hf.2.1 (Domain.content_inj e).2
    refine (climb_sound z.digest _ _ path hw e).elim (fun hm => .inl ?_) fun c => .inr (.inr c)
    by_cases hb : b.messages = []
    · rw [batchTree, hb] at hm
      simp only [leavesFrom, Tree.ofList, Tree.leaves, List.mem_singleton] at hm
      have := congrArg List.length hm
      simp [leafOf] at this
    · have hne : leavesFrom (size older) b.messages ≠ [] := by
        intro e; have := congrArg List.length e
        rw [leavesFrom_length] at this; exact hb (List.length_eq_zero_iff.mp this)
      rw [batchTree, Tree.leaves_ofList _ _ hne] at hm
      obtain ⟨i, m', hi, e⟩ := mem_leavesFrom hm
      obtain ⟨e1, e2⟩ := List.append_inj e (by simp)
      have hlt : i < b.messages.length := (List.getElem?_eq_some_iff.mp hi).1
      have hp : p = size older + i := be_inj h3 (by omega) e1
      rw [said, List.getElem?_append_right (by rw [said_length]; omega), said_length, hp, e2]
      rw [show size older + i - size older = i by omega]; exact hi
  · exact .inr (.inl c)

/-! ## Following a stream -/

/-- What a reader has seen: the batches that a checkpoint closed, newest first, and the messages since. A program keeps
only how many there are, the newest digest, and the hashes of the pending messages. -/
structure Reader where
  batches : List Batch
  pending : List Bytes
  /-- The source has said, with a tag, that nothing follows. -/
  closed : Bool

inductive Step
  | data (position : Nat) (message : Bytes)
  | close (position : Nat)
  | checkpoint (first count : Nat) (last : Bool) (previous root : Bytes)

/-- The checkpoint that the source makes for its next batch. -/
def Step.after (z : Domain) (o : Bytes) (older : List Batch) (b : Batch) : Step :=
  .checkpoint (size older) b.messages.length b.last (head z o older) ((batchTree (size older) b.messages).root z.digest)

namespace Reader

def new : Reader := ⟨[], [], false⟩

/-- All messages so far. -/
def all (r : Reader) : List Bytes := said r.batches ++ r.pending

/-- The position that has to come next. -/
def next (r : Reader) : Nat := size r.batches + r.pending.length

def ended (r : Reader) : Bool :=
  r.closed || match r.batches with
    | b :: _ => b.last
    | [] => false

/-- The reader after a checkpoint that did not arrive, if the next one begins at position `f`. There is only one thing
that the missing one can have said: these are the messages before `f`, and something follows. -/
def filled (r : Reader) (f : Nat) : Reader :=
  let n := f - size r.batches
  ⟨⟨r.pending.take n, false⟩ :: r.batches, r.pending.drop n, r.closed⟩

/-- A message has to come at the next position. A checkpoint has to say what the reader computed itself. It may cover only
the first of the pending messages: while the source signs, more of them are on their way. If it does not follow the
newest checkpoint that the reader has, the one between them is missing. Its digest is part of what is signed now, so
this signature is enough for both. -/
def step (z : Domain) (o : Bytes) (r : Reader) : Step → Option Reader
  | .data p m => if r.ended = false ∧ p = r.next then some { r with pending := r.pending ++ [m] } else none
  | .close p => if r.ended = false ∧ p = r.next then some { r with closed := true } else none
  | .checkpoint f c l v root =>
    let r' := if v = head z o r.batches then r else r.filled f
    if r.ended = false ∧ f = size r'.batches ∧ c ≤ r'.pending.length ∧ (l = true → c = r'.pending.length) ∧
        v = head z o r'.batches ∧ root = (batchTree f (r'.pending.take c)).root z.digest then
      some ⟨⟨r'.pending.take c, l⟩ :: r'.batches, r'.pending.drop c, false⟩
    else none

def run (z : Domain) (o : Bytes) (r : Reader) : List Step → Option Reader
  | [] => some r
  | s :: rest => (r.step z o s).bind fun r => run z o r rest

theorem next_eq (r : Reader) : r.next = r.all.length := by simp [next, all, said_length]

theorem filled_all (r : Reader) (f : Nat) : (r.filled f).all = r.all := by
  simp [filled, all, said, List.append_assoc, List.take_append_drop]

theorem step_all {z : Domain} {o : Bytes} {r r' : Reader} {s : Step} (h : r.step z o s = some r') :
    (∃ m, s = .data r.next m ∧ r'.all = r.all ++ [m]) ∨ r'.all = r.all := by
  cases s with
  | data p m =>
    simp only [step] at h
    split at h
    · rename_i hc; cases h; exact .inl ⟨m, by rw [hc.2], by simp [all]⟩
    · cases h
  | close p =>
    simp only [step] at h
    split at h
    · cases h; exact .inr rfl
    · cases h
  | checkpoint f c l v root =>
    simp only [step] at h
    generalize hr : (if v = head z o r.batches then r else r.filled f) = r₁ at h
    have ha : r₁.all = r.all := by
      rw [← hr]
      split
      · rfl
      · exact filled_all r f
    split at h
    · cases h
      refine .inr (.trans ?_ ha)
      simp [all, said, List.append_assoc, List.take_append_drop]
    · cases h

theorem run_all {z : Domain} {o : Bytes} {steps : List Step} {r r' : Reader} (h : r.run z o steps = some r') :
    ∀ p m, r'.all[p]? = some m → r.all[p]? = some m ∨ .data p m ∈ steps := by
  induction steps generalizing r with
  | nil => intro p m hm; cases h; exact .inl hm
  | cons s rest ih =>
    intro p m hm
    simp only [run, Option.bind_eq_some_iff] at h
    obtain ⟨r1, h1, h2⟩ := h
    rcases ih h2 p m hm with hm | hm
    · rcases step_all h1 with ⟨m', rfl, e⟩ | e
      · rw [e] at hm
        by_cases hp : p < r.all.length
        · rw [List.getElem?_append_left hp] at hm; exact .inl hm
        · rw [List.getElem?_append_right (by omega)] at hm
          have h0 : p - r.all.length = 0 := by
            have := (List.getElem?_eq_some_iff.mp hm).1
            simp only [List.length_cons, List.length_nil] at this; omega
          rw [h0] at hm
          simp only [List.getElem?_cons_zero, Option.some.injEq] at hm
          subst hm
          refine .inr ?_
          rw [show p = r.next by rw [next_eq]; omega]
          exact List.mem_cons_self ..
      · rw [e] at hm; exact .inl hm
    · exact .inr (List.mem_cons_of_mem _ hm)

/-- **With tags, a reader has at every moment exactly the beginning of what was sent.** The assumption is that a tag that
passes was made by the source for this message at this position. Then nothing is lost, repeated, moved or added. -/
theorem tagged {z : Domain} {o : Bytes} {steps : List Step} {r : Reader} (h : new.run z o steps = some r)
    {sent : List Bytes} (genuine : ∀ p m, .data p m ∈ steps → sent[p]? = some m) : r.all <+: sent := by
  rw [List.prefix_iff_getElem?]
  intro i hi
  rcases run_all h i r.all[i] (List.getElem?_eq_getElem hi) with h | h
  · simp [new, all, said] at h
  · exact genuine _ _ h

/-- **After the end nothing is accepted.** -/
theorem ended_is_final {z : Domain} {o : Bytes} {r : Reader} (h : r.ended = true) (s : Step) : r.step z o s = none := by
  cases s <;> simp [step, h]

/-- What a checkpoint needs a signature for is the reader's own newest digest afterwards. This is also so if the one
before was missing, so `signed` holds for the messages of both. -/
theorem step_head {z : Domain} {o : Bytes} {r r' : Reader} {f c : Nat} {l : Bool} {v root : Bytes}
    (h : r.step z o (.checkpoint f c l v root) = some r') :
    head z o r'.batches = z.checkpoint (z.opening o) f c l v root := by
  simp only [step] at h
  generalize (if v = head z o r.batches then r else r.filled f) = r₁ at h
  split at h
  · rename_i hc
    obtain ⟨_, hf, hl, _, hv, hroot⟩ := hc
    cases h
    simp only [head, headContent, List.length_take, Nat.min_eq_left hl]
    rw [← hf, ← hroot, show z.digest.run (headContent z o r₁.batches) = v from hv.symm]
    rfl
  · cases h

/-- **One missing checkpoint does no harm.** The source made the batches `b₂ :: b₁ :: older`. The reader got all
messages, and perhaps some that came later, but not the checkpoint for `b₁`. The one for `b₂` brings it to where the
source is. -/
theorem one_missing {z : Domain} {o : Bytes} {older : List Batch} {b₁ b₂ : Batch} {more : List Bytes}
    (hf : Fits (b₁ :: older)) (h₀ : ended ⟨older, [], false⟩ = false) (h₁ : b₁.last = false)
    (h₂ : b₂.last = true → more = []) :
    step z o ⟨older, b₁.messages ++ (b₂.messages ++ more), false⟩ (.after z o (b₁ :: older) b₂) =
        some ⟨b₂ :: b₁ :: older, more, false⟩ ∨
      Clash z.digest (headClash z o (b₁ :: older) older) := by
  by_cases hv : head z o (b₁ :: older) = head z o older
  · refine (one_history hf hf.2.2 hv).imp_left fun e => ?_
    have := congrArg List.length e
    simp at this
  · have hb : (⟨b₁.messages, false⟩ : Batch) = b₁ := by rw [← h₁]
    have he : ended ⟨older, b₁.messages ++ (b₂.messages ++ more), false⟩ = false := h₀
    have hr : filled ⟨older, b₁.messages ++ (b₂.messages ++ more), false⟩ (size (b₁ :: older)) =
        ⟨b₁ :: older, b₂.messages ++ more, false⟩ := by simp [filled, size, hb]
    refine .inl ?_
    simp only [Step.after, step, ite_eq_right hv, hr, he]
    simpa using h₂

theorem said_drop (H : List Batch) (k : Nat) : said (H.drop k) <+: said H := by
  induction H generalizing k with
  | nil => simp
  | cons b older ih =>
    cases k with
    | zero => exact List.prefix_refl _
    | succ k => exact (ih k).trans (List.prefix_append _ _)

/-- **With checkpoints, one signature is enough for everything before it.** The source signs only stages of its one
history `H`. A reader whose own digest equals one that was signed has exactly the beginning of what the source said.
It need not have checked any earlier signature. -/
theorem signed {z : Domain} {o : Bytes} {r : Reader} {H : List Batch} {k : Nat} (hr : Fits r.batches)
    (hH : Fits (H.drop k)) (h : head z o r.batches = head z o (H.drop k)) :
    said r.batches <+: said H ∨ Clash z.digest (headClash z o r.batches (H.drop k)) :=
  (one_history hr hH h).imp_left fun e => by rw [e]; exact said_drop H k

end Reader

/-! ## Messages that may arrive in any order

Over a medium that loses and reorders, a reader with a key accepts each position at most once. It remembers the highest
position and one bit for each of the 1,024 below. -/

structure Window where
  /-- One more than the highest position that was accepted. -/
  next : Nat
  /-- Bit `i` is set if position `next - 1 - i` was accepted. -/
  bits : Nat

namespace Window

/-- How many positions below `next` are remembered. Whatever is older counts as accepted. -/
def behind : Nat := 1024

def new : Window := ⟨0, 0⟩

def fresh (w : Window) (p : Nat) : Bool :=
  if w.next ≤ p then true else if w.next - p ≤ behind then !w.bits.testBit (w.next - 1 - p) else false

def accept (w : Window) (p : Nat) : Option Window :=
  if w.fresh p then
    if w.next ≤ p then some ⟨p + 1, ((w.bits <<< (p + 1 - w.next)) ||| 1) % 2 ^ behind⟩
    else some ⟨w.next, w.bits ||| (1 <<< (w.next - 1 - p))⟩
  else none

theorem used {w w' : Window} {p : Nat} (h : w.accept p = some w') : w'.fresh p = false := by
  unfold accept at h
  split at h
  · split at h
    · cases h
      simp [fresh, behind]
    · rename_i h1 h2
      cases h
      simp only [fresh, ite_eq_right h2]
      split
      · simp [Nat.testBit_or, Nat.testBit_shiftLeft]
      · rfl
  · cases h

theorem stays {w w' : Window} {p q : Nat} (h : w.accept p = some w') (hq : w.fresh q = false) : w'.fresh q = false := by
  unfold accept at h
  split at h
  · have hq' : ¬ w.next ≤ q := by intro hc; simp [fresh, hc] at hq
    simp only [fresh, ite_eq_right hq'] at hq
    split at h
    · rename_i h2
      cases h
      simp only [fresh, ite_eq_right (show ¬ p + 1 ≤ q by omega)]
      split
      · rename_i h3
        have h4 : w.next - q ≤ behind := by omega
        simp only [ite_eq_left h4, Bool.not_eq_eq_eq_not, Bool.not_false] at hq
        simp only [Nat.testBit_mod_two_pow, Nat.testBit_or, Nat.testBit_shiftLeft, Bool.not_eq_eq_eq_not, Bool.not_false,
          Bool.and_eq_true, decide_eq_true_eq, Bool.or_eq_true]
        refine ⟨by omega, .inl ⟨by omega, ?_⟩⟩
        rw [show p + 1 - 1 - q - (p + 1 - w.next) = w.next - 1 - q by omega]; exact hq
      · rfl
    · cases h
      simp only [fresh, ite_eq_right hq']
      split
      · rename_i h3
        simp only [ite_eq_left h3, Bool.not_eq_eq_eq_not, Bool.not_false] at hq
        simp [Nat.testBit_or, hq]
      · rfl
  · cases h

/-- One state after another. -/
inductive Later : Window → Window → Prop
  | same {w : Window} : Later w w
  | step {w w' w'' : Window} {p : Nat} : Later w w' → w'.accept p = some w'' → Later w w''

/-- **No position is accepted twice**, however the messages arrive. -/
theorem at_most_once {w w' w'' : Window} {p : Nat} (h : w.accept p = some w') (hl : Later w' w'') : w''.accept p = none := by
  have : w''.fresh p = false := by
    induction hl with
    | same => exact used h
    | step _ hs ih => exact stays hs ih
  simp [accept, this]

end Window

/-! ### Without a key

Then each message shows its way to a checkpoint. A reader keeps the checkpoints with the highest positions, and for each
of them the positions that were read. -/

/-- A checkpoint whose signature was checked, and the positions that were read. -/
structure Signed where
  first : Nat
  count : Nat
  root : Bytes
  used : List Nat

namespace Signed

/-- How many are kept. -/
def keep : Nat := 8

def covers (c : Signed) (p : Nat) : Bool := decide (c.first ≤ p) && decide (p < c.first + c.count)

/-- Put a checkpoint in its place among those that are kept, the highest positions first. There are `n` places, so the
lowest one may have to go, and a checkpoint that is below all of them comes too late: nobody knows any more which of its
positions were read. Two checkpoints for one position cannot both be kept, and nor can two copies of one. -/
def place (c : Signed) : Nat → List Signed → Option (List Signed)
  | 0, _ => none
  | _ + 1, [] => some [c]
  | n + 1, x :: lower =>
    if x.first + x.count ≤ c.first then some (c :: (x :: lower).take n)
    else if c.first + c.count ≤ x.first then (c.place n lower).map (x :: ·)
    else none

/-- Position `p` is read. -/
def read (p : Nat) (cs : List Signed) : List Signed :=
  cs.map fun c => if c.covers p then { c with used := p :: c.used } else c

/-- Each one ends before the one in front of it begins. -/
def Sorted (cs : List Signed) : Prop := cs.Pairwise fun x y => y.first + y.count ≤ x.first

/-- Position `p` was read. It stays marked as long as its checkpoint is kept. After that all places are taken by higher
ones. -/
def Spent (p n : Nat) (cs : List Signed) : Prop :=
  (∀ c ∈ cs, c.covers p = true → p ∈ c.used) ∧
    ((∃ c ∈ cs, c.covers p = true) ∨ (n ≤ cs.length ∧ ∀ c ∈ cs, p < c.first))

theorem covers_iff {c : Signed} {p : Nat} : c.covers p = true ↔ c.first ≤ p ∧ p < c.first + c.count := by simp [covers]

/-- The places that are kept stay sorted, and nothing else gets into them. -/
theorem place_sorted {c : Signed} {n : Nat} {cs cs' : List Signed} (h : c.place n cs = some cs') (hs : Sorted cs) :
    Sorted cs' ∧ ∀ x ∈ cs', x = c ∨ x ∈ cs := by
  induction cs generalizing n cs' with
  | nil =>
    cases n with
    | zero => cases h
    | succ n => cases h; exact ⟨List.pairwise_singleton _ _, by simp⟩
  | cons x lower ih =>
    cases n with
    | zero => cases h
    | succ n =>
      simp only [place] at h
      split at h
      · rename_i hx
        cases h
        have hsub : ((x :: lower).take n).Sublist (x :: lower) := List.take_sublist _ _
        refine ⟨List.pairwise_cons.mpr ⟨fun y hy => ?_, hs.sublist hsub⟩, fun y hy => ?_⟩
        · rcases List.mem_cons.mp (hsub.subset hy) with rfl | hy
          · exact hx
          · have := (List.pairwise_cons.mp hs).1 y hy; omega
        · exact (List.mem_cons.mp hy).imp_right (hsub.subset ·)
      split at h
      · rename_i hx
        obtain ⟨rest, hr, rfl⟩ := Option.map_eq_some_iff.mp h
        obtain ⟨h1, h2⟩ := ih hr (List.pairwise_cons.mp hs).2
        refine ⟨List.pairwise_cons.mpr ⟨fun y hy => ?_, h1⟩, fun y hy => ?_⟩
        · rcases h2 y hy with rfl | hy
          · exact hx
          · exact (List.pairwise_cons.mp hs).1 y hy
        · rcases List.mem_cons.mp hy with rfl | hy
          · exact .inr (List.mem_cons_self ..)
          · exact (h2 y hy).imp_right (List.mem_cons_of_mem _)
      · cases h

theorem place_spent {c : Signed} {p n : Nat} {cs cs' : List Signed} (h : c.place n cs = some cs') (hs : Sorted cs)
    (hp : Spent p n cs) : Spent p n cs' := by
  induction cs generalizing n cs' with
  | nil =>
    cases n with
    | zero => cases h
    | succ n => rcases hp.2 with ⟨x, hx, _⟩ | ⟨hn, _⟩ <;> simp at *
  | cons x lower ih =>
    cases n with
    | zero => cases h
    | succ n =>
      have hs' := List.pairwise_cons.mp hs
      simp only [place] at h
      split at h
      · rename_i hx
        cases h
        have hsub := List.take_subset n (x :: lower)
        have hc : p < c.first := by
          rcases hp.2 with ⟨y, hy, hyp⟩ | ⟨_, hall⟩
          · have := (covers_iff.mp hyp).2
            rcases List.mem_cons.mp hy with rfl | hy
            · omega
            · have := hs'.1 y hy; omega
          · have := hall x (List.mem_cons_self ..); omega
        refine ⟨fun y hy hyp => ?_, ?_⟩
        · rcases List.mem_cons.mp hy with rfl | hy
          · have := (covers_iff.mp hyp).1; omega
          · exact hp.1 y (hsub hy) hyp
        · rcases hp.2 with ⟨y, hy, hyp⟩ | ⟨hn, hall⟩
          · by_cases hm : y ∈ (x :: lower).take n
            · exact .inl ⟨y, List.mem_cons_of_mem _ hm, hyp⟩
            · have hd : y ∈ (x :: lower).drop n := by
                rw [← List.take_append_drop n (x :: lower), List.mem_append] at hy
                exact hy.resolve_left hm
              have hn : n < (x :: lower).length := Classical.byContradiction fun hc => by
                rw [List.drop_eq_nil_of_le (by omega)] at hd; cases hd
              refine .inr ⟨by rw [List.length_cons, List.length_take]; omega, fun z hz => ?_⟩
              rcases List.mem_cons.mp hz with rfl | hz
              · exact hc
              · have hs := hs
                rw [Sorted, ← List.take_append_drop n (x :: lower), List.pairwise_append] at hs
                have := hs.2.2 z hz y hd
                have := (covers_iff.mp hyp).2
                omega
          · refine .inr ⟨by rw [List.length_cons, List.length_take]; omega, fun z hz => ?_⟩
            rcases List.mem_cons.mp hz with rfl | hz
            · exact hc
            · exact hall z (hsub hz)
      split at h
      · rename_i hx
        obtain ⟨rest, hr, rfl⟩ := Option.map_eq_some_iff.mp h
        have lift : p < x.first → Spent p n lower → Spent p (n + 1) (x :: rest) := by
          intro hpx hl
          obtain ⟨h1, h2⟩ := ih hr hs'.2 hl
          refine ⟨fun y hy hyp => ?_, ?_⟩
          · rcases List.mem_cons.mp hy with rfl | hy
            · exact hp.1 y (List.mem_cons_self ..) hyp
            · exact h1 y hy hyp
          · refine h2.imp (fun ⟨y, hy, hyp⟩ => ⟨y, List.mem_cons_of_mem _ hy, hyp⟩) fun ⟨hn, hall⟩ => ?_
            refine ⟨by rw [List.length_cons]; omega, fun y hy => ?_⟩
            rcases List.mem_cons.mp hy with rfl | hy
            · exact hpx
            · exact hall y hy
        have h1 : ∀ y ∈ lower, y.covers p = true → p ∈ y.used := fun y hy => hp.1 y (List.mem_cons_of_mem _ hy)
        rcases hp.2 with ⟨y, hy, hyp⟩ | ⟨hn, hall⟩
        · rcases List.mem_cons.mp hy with rfl | hy
          · refine ⟨fun z hz hzp => ?_, .inl ⟨y, List.mem_cons_self .., hyp⟩⟩
            rcases List.mem_cons.mp hz with rfl | hz
            · exact hp.1 z (List.mem_cons_self ..) hyp
            · rcases (place_sorted hr hs'.2).2 z hz with rfl | hz
              · have := covers_iff.mp hyp; have := covers_iff.mp hzp; omega
              · exact h1 z hz hzp
          · have := hs'.1 y hy
            have := covers_iff.mp hyp
            exact lift (by omega) ⟨h1, .inl ⟨y, hy, hyp⟩⟩
        · exact lift (hall x (List.mem_cons_self ..))
            ⟨h1, .inr ⟨by rw [List.length_cons] at hn; omega, fun y hy => hall y (List.mem_cons_of_mem _ hy)⟩⟩
      · cases h

theorem read_sorted {p : Nat} {cs : List Signed} (h : Sorted cs) : Sorted (read p cs) := by
  refine List.pairwise_map.mpr (h.imp fun {x y} hxy => ?_)
  split <;> split <;> exact hxy

theorem read_spent {p n : Nat} {cs : List Signed} (h : ∃ c ∈ cs, c.covers p = true) : Spent p n (read p cs) := by
  obtain ⟨c, hc, hp⟩ := h
  refine ⟨fun x hx hxp => ?_, .inl ⟨{ c with used := p :: c.used }, List.mem_map.mpr ⟨c, hc, ite_eq_left hp⟩, hp⟩⟩
  obtain ⟨y, _, rfl⟩ := List.mem_map.mp hx
  by_cases hy : y.covers p = true
  · simp [hy]
  · simp [hy] at hxp

theorem read_stays {p q n : Nat} {cs : List Signed} (h : Spent q n cs) : Spent q n (read p cs) := by
  have same : ∀ x : Signed, (if x.covers p then { x with used := p :: x.used } else x).covers q = x.covers q := by
    intro x; split <;> rfl
  refine ⟨fun x hx hxq => ?_, ?_⟩
  · obtain ⟨y, hy, rfl⟩ := List.mem_map.mp hx
    have := h.1 y hy (by rwa [same] at hxq)
    split
    · exact List.mem_cons_of_mem _ this
    · exact this
  · refine h.2.imp (fun ⟨x, hx, hxq⟩ => ⟨_, List.mem_map.mpr ⟨x, hx, rfl⟩, by rwa [same]⟩) fun ⟨hn, hall⟩ => ?_
    refine ⟨by rwa [read, List.length_map], fun x hx => ?_⟩
    obtain ⟨y, hy, rfl⟩ := List.mem_map.mp hx
    split <;> exact hall y hy

end Signed

/-! ## Tags convince the reader and nobody else -/

/-- **A tag proves nothing to a third party.** Whoever can check a tag can make one, for any message at any position. This
is why a stream has checkpoints if somebody else is ever to be convinced. -/
theorem tag_made_by_reader (tag : (key position content : Bytes) → Bytes) (key position content : Bytes) :
    ∃ t, (t == tag key position content) = true := ⟨_, beq_self_eq_true _⟩

end Hapteron
