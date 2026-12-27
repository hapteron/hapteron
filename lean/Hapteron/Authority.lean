import Hapteron.Bytes

/-!
# Authorities

An authority says who can authorise a message. It is built from four forms:

* a key, checked by the module that `ref` names: usually a signature algorithm;
* a restriction, which narrows another authority: a time window, a fixed beginning of the message, …;
* a threshold: some number of other authorities;
* a tree: any one authority out of a list that is known only by its hash.

The forms never mention an algorithm. Algorithms are modules, named by a number from the IANA registry for
COSE or by any other name, so new ones need no change here and nobody's permission.

Bytes that are none of the four forms are kept as they are. Nobody can satisfy them, but a threshold with such
a member still works with its other members. So a later version can add a form without breaking this one.

The second half shows that every byte string is read in exactly one way and written back unchanged. What was
hashed or signed is therefore never open to a second reading.
-/

namespace Hapteron

/-- What a module is called: a registered number, or a name of up to 255 bytes that its author chose. -/
inductive Ref
  | std (code : Nat)
  | ext (name : Bytes)
  deriving DecidableEq, Repr

inductive Authority
  | key (ref : Ref) (params : Bytes)
  | restrict (ref : Ref) (params : Bytes) (inner : Authority)
  | threshold (need : Nat) (among : List Authority)
  | tree (hash : Ref) (root : Bytes)
  /-- Bytes that are none of the above. -/
  | other (bytes : Bytes)
  deriving Repr

/-! ## Writing -/

/-- Four bytes with the number, or four zero bytes, one with the length of the name, and the name. -/
def Ref.encode : Ref → Bytes
  | .std c => be 4 c
  | .ext a => be 4 0 ++ (UInt8.ofNat a.length :: a)

def Ref.WF : Ref → Prop
  | .std c => 0 < c ∧ c < 2 ^ 32
  | .ext a => 0 < a.length ∧ a.length < 256

mutual
def Authority.encode : Authority → Bytes
  | .key r k => 1 :: (r.encode ++ k)
  | .restrict r k a => 2 :: (r.encode ++ (sized k ++ a.encode))
  | .threshold n as => 3 :: UInt8.ofNat n :: UInt8.ofNat as.length :: encodeAll as
  | .tree r root => 4 :: (r.encode ++ root)
  | .other b => b
def encodeAll : List Authority → Bytes
  | [] => []
  | a :: as => sized a.encode ++ encodeAll as
end

/-! ## Reading -/

def Ref.read (b : Bytes) : Option (Ref × Bytes) :=
  match split 4 b with
  | none => none
  | some (c, b) =>
    if value c = 0 then
      match b with
      | [] => none
      | n :: b =>
        if n = 0 then none
        else
          match split n.toNat b with
          | none => none
          | some (a, b) => some (.ext a, b)
    else some (.std (value c), b)

mutual
def Authority.read : Nat → Bytes → Authority
  | 0, b => .other b
  | _ + 1, [] => .other []
  | f + 1, tag :: b =>
    if tag = 1 then
      match Ref.read b with
      | none => .other (tag :: b)
      | some (r, k) => .key r k
    else if tag = 2 then
      match Ref.read b with
      | none => .other (tag :: b)
      | some (r, rest) =>
        match readSized rest with
        | none => .other (tag :: b)
        | some (k, rest) => .restrict r k (Authority.read f rest)
    else if tag = 3 then
      match b with
      | n :: c :: rest =>
        if 1 ≤ n.toNat ∧ n.toNat ≤ c.toNat then
          match readAll f c.toNat rest with
          | none => .other (tag :: b)
          | some as => .threshold n.toNat as
        else .other (tag :: b)
      | _ => .other (tag :: b)
    else if tag = 4 then
      match Ref.read b with
      | none => .other (tag :: b)
      | some (r, root) => .tree r root
    else .other (tag :: b)
/-- Exactly `c` members, each with its length in front, and nothing after them. -/
def readAll : Nat → Nat → Bytes → Option (List Authority)
  | _, 0, b => if b = [] then some [] else none
  | 0, _ + 1, _ => none
  | f + 1, c + 1, b =>
    match readSized b with
    | none => none
    | some (x, b) =>
      match readAll f c b with
      | none => none
      | some as => some (Authority.read f x :: as)
end

/-- The authority that these bytes stand for. -/
def Authority.decode (b : Bytes) : Authority := Authority.read (b.length + 1) b

/-! ## One reading, one writing -/

theorem Ref.read_encode {r : Ref} (h : r.WF) (rest : Bytes) : Ref.read (r.encode ++ rest) = some (r, rest) := by
  cases r with
  | std c =>
    obtain ⟨h0, h1⟩ := h
    have hv : value (be 4 c) = c := value_be (by simpa using h1)
    simp only [Ref.read, Ref.encode, split_append (be_length 4 c), hv]
    rw [ite_eq_right (by omega)]
  | ext a =>
    obtain ⟨h0, h1⟩ := h
    have hv : value (be 4 0) = 0 := value_be (by decide)
    have hn : (UInt8.ofNat a.length).toNat = a.length := by simp only [UInt8.toNat_ofNat']; omega
    have hz : UInt8.ofNat a.length ≠ 0 := by
      intro e
      have := congrArg UInt8.toNat e
      rw [hn] at this
      simp at this
      simp [this] at h0
    simp only [Ref.read, Ref.encode, List.append_assoc, split_append (be_length 4 0), hv, ite_true,
      List.cons_append, ite_eq_right hz, hn, split_append rfl]

theorem Ref.read_some {b rest : Bytes} {r : Ref} (h : Ref.read b = some (r, rest)) :
    b = r.encode ++ rest ∧ r.WF := by
  unfold Ref.read at h
  split at h
  · cases h
  · rename_i c b' hs
    obtain ⟨rfl, hc⟩ := split_some hs
    have hlt := value_lt c
    rw [hc] at hlt
    split at h
    · rename_i h0
      split at h
      · cases h
      · rename_i n b''
        split at h
        · cases h
        · rename_i hn
          split at h
          · cases h
          · rename_i a b''' ha
            obtain ⟨rfl, hal⟩ := split_some ha
            simp only [Option.some.injEq, Prod.mk.injEq] at h
            obtain ⟨rfl, rfl⟩ := h
            have hlt' := n.toNat_lt
            have hpos : n.toNat ≠ 0 := fun e => hn (UInt8.toNat_inj.mp (by simpa using e))
            refine ⟨?_, by omega, by omega⟩
            have := be_value hc
            rw [h0] at this
            simp [Ref.encode, this, hal]
    · rename_i h0
      simp only [Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      exact ⟨by simp [Ref.encode, be_value hc], by omega, by simpa using hlt⟩

theorem encode_read (f : Nat) :
    (∀ b, (Authority.read f b).encode = b) ∧
    (∀ c b as, readAll f c b = some as → encodeAll as = b ∧ as.length = c) := by
  induction f with
  | zero =>
    refine ⟨fun b => by simp [Authority.read, Authority.encode], ?_⟩
    intro c b as h
    cases c with
    | zero =>
      simp only [readAll] at h
      split at h
      · rename_i hb; simp only [Option.some.injEq] at h; subst h; simp [encodeAll, hb]
      · cases h
    | succ c => simp [readAll] at h
  | succ f ih =>
    constructor
    · intro b
      cases b with
      | nil => simp [Authority.read, Authority.encode]
      | cons tag b =>
        simp only [Authority.read]
        split
        · rename_i ht
          split
          · simp [Authority.encode]
          · rename_i r k hr
            obtain ⟨rfl, _⟩ := Ref.read_some hr
            simp [Authority.encode, ht]
        split
        · rename_i ht
          split
          · simp [Authority.encode]
          · rename_i r rest hr
            obtain ⟨rfl, _⟩ := Ref.read_some hr
            split
            · simp [Authority.encode]
            · rename_i k rest' hk
              obtain ⟨rfl, _⟩ := readSized_some hk
              simp [Authority.encode, ht, ih.1]
        split
        · rename_i ht
          split
          · rename_i n c rest
            split
            · split
              · simp [Authority.encode]
              · rename_i as has
                obtain ⟨rfl, hl⟩ := ih.2 _ _ _ has
                simp [Authority.encode, ht, hl]
            · simp [Authority.encode]
          · simp [Authority.encode]
        split
        · rename_i ht
          split
          · simp [Authority.encode]
          · rename_i r k hr
            obtain ⟨rfl, _⟩ := Ref.read_some hr
            simp [Authority.encode, ht]
        · simp [Authority.encode]
    · intro c b as h
      cases c with
      | zero =>
        simp only [readAll] at h
        split at h
        · rename_i hb; simp only [Option.some.injEq] at h; subst h; simp [encodeAll, hb]
        · cases h
      | succ c =>
        simp only [readAll] at h
        split at h
        · cases h
        · rename_i x rest hx
          obtain ⟨rfl, _⟩ := readSized_some hx
          split at h
          · cases h
          · rename_i as' has
            obtain ⟨rfl, hl⟩ := ih.2 _ _ _ has
            simp only [Option.some.injEq] at h; subst h
            simp [encodeAll, ih.1, hl]

/-- **Reading loses nothing.** Every byte string is written back as it was. -/
theorem Authority.encode_decode (b : Bytes) : (Authority.decode b).encode = b := (encode_read _).1 b

/-- The authority is the one that its own bytes stand for. -/
def Authority.WF (a : Authority) : Prop := Authority.decode a.encode = a

theorem Authority.decode_wf (b : Bytes) : (Authority.decode b).WF := by
  rw [Authority.WF, Authority.encode_decode]

/-- **No two authorities share their bytes.** -/
theorem Authority.encode_inj {a b : Authority} (ha : a.WF) (hb : b.WF) (h : a.encode = b.encode) : a = b := by
  rw [← ha, ← hb, h]

mutual
/-- Within the limits of the format: numbers in their range, parts shorter than 16 MB. -/
def Authority.Fits : Authority → Prop
  | .key r _ => r.WF
  | .restrict r k a => r.WF ∧ k.length < 2 ^ 24 ∧ a.Fits
  | .threshold n as => 1 ≤ n ∧ n ≤ as.length ∧ as.length < 256 ∧ allFit as
  | .tree r _ => r.WF
  | .other _ => False
def allFit : List Authority → Prop
  | [] => True
  | a :: as => a.Fits ∧ a.encode.length < 2 ^ 24 ∧ allFit as
end

mutual
theorem Authority.read_encode (a : Authority) (f : Nat) (h : a.Fits) (hf : a.encode.length < f) :
    Authority.read f a.encode = a := by
  match f with
  | 0 => omega
  | f + 1 =>
    match a with
    | .key r k =>
      rw [Authority.Fits] at h
      simp [Authority.encode, Authority.read, Ref.read_encode h]
    | .tree r root =>
      rw [Authority.Fits] at h
      simp [Authority.encode, Authority.read, Ref.read_encode h]
    | .restrict r k a =>
      rw [Authority.Fits] at h
      obtain ⟨h1, h2, h3⟩ := h
      have ih := Authority.read_encode a f h3 (by
        simp only [Authority.encode, List.length_cons, List.length_append] at hf; omega)
      simp [Authority.encode, Authority.read, Ref.read_encode h1, readSized_sized h2, ih]
    | .threshold n as =>
      rw [Authority.Fits] at h
      obtain ⟨h1, h2, h3, h4⟩ := h
      have ih := readAll_encode as f h4 (by
        simp only [Authority.encode, List.length_cons] at hf; omega)
      have hn : (UInt8.ofNat n).toNat = n := by simp only [UInt8.toNat_ofNat']; omega
      have hc : (UInt8.ofNat as.length).toNat = as.length := by simp only [UInt8.toNat_ofNat']; omega
      simp [Authority.encode, Authority.read, hn, hc, h1, h2, ih]
    | .other _ => rw [Authority.Fits] at h; exact h.elim
termination_by structural a
theorem readAll_encode (as : List Authority) (f : Nat) (h : allFit as) (hf : (encodeAll as).length < f) :
    readAll f as.length (encodeAll as) = some as := by
  match as with
  | [] => simp [encodeAll, readAll]
  | a :: as =>
    match f with
    | 0 => omega
    | f + 1 =>
      rw [allFit] at h
      obtain ⟨h1, h2, h3⟩ := h
      simp only [encodeAll, sized, List.length_append, be_length] at hf
      have ih1 := Authority.read_encode a f h1 (by omega)
      have ih2 := readAll_encode as f h3 (by omega)
      simp [encodeAll, readAll, readSized_sized h2, ih1, ih2]
termination_by structural as
end

/-- **What is written is read back**, for every authority within the limits of the format. -/
theorem Authority.decode_encode {a : Authority} (h : a.Fits) : a.WF :=
  Authority.read_encode a _ h (Nat.lt_succ_self _)

end Hapteron
