/-!
# Byte strings

Everything that is hashed, signed or sent is a byte string. The format writes numbers with a fixed number
of bytes and nested strings with their length in front. Both can be read back in exactly one way.
-/

namespace Hapteron

abbrev Bytes := List UInt8

/-- `n` in exactly `k` bytes, most significant first. -/
def be : Nat → Nat → Bytes
  | 0, _ => []
  | k + 1, n => be k (n / 256) ++ [UInt8.ofNat n]

/-- The number written in `b`. -/
def value (b : Bytes) : Nat := b.foldl (fun a x => a * 256 + x.toNat) 0

@[simp] theorem be_length (k n : Nat) : (be k n).length = k := by
  induction k generalizing n with
  | zero => rfl
  | succ k ih => simp [be, ih]

theorem value_append (a : Bytes) (x : UInt8) : value (a ++ [x]) = value a * 256 + x.toNat := by
  simp [value, List.foldl_append]

theorem value_be {k n : Nat} (h : n < 256 ^ k) : value (be k n) = n := by
  induction k generalizing n with
  | zero => simp [be, value] at *; omega
  | succ k ih =>
    rw [Nat.pow_succ] at h
    rw [be, value_append, ih (Nat.div_lt_of_lt_mul (by omega))]
    simp only [UInt8.toNat_ofNat']
    omega

theorem be_inj {k n m : Nat} (hn : n < 256 ^ k) (hm : m < 256 ^ k) (h : be k n = be k m) : n = m := by
  rw [← value_be hn, h, value_be hm]

theorem last_byte {b : Bytes} (h : b ≠ []) : ∃ a x, b = a ++ [x] :=
  ⟨b.dropLast, b.getLast h, (List.dropLast_concat_getLast h).symm⟩

theorem be_value {k : Nat} {b : Bytes} (h : b.length = k) : be k (value b) = b := by
  induction k generalizing b with
  | zero => rw [List.length_eq_zero_iff.mp h]; rfl
  | succ k ih =>
    obtain ⟨a, x, rfl⟩ := last_byte (b := b) (by intro e; simp [e] at h)
    have ha : a.length = k := by simpa using h
    have hx := x.toNat_lt
    rw [be, value_append, show (value a * 256 + x.toNat) / 256 = value a by omega, ih ha]
    have : UInt8.ofNat (value a * 256 + x.toNat) = x := by
      apply UInt8.toNat_inj.mp
      simp only [UInt8.toNat_ofNat']
      omega
    rw [this]

theorem value_lt (b : Bytes) : value b < 256 ^ b.length := by
  generalize hk : b.length = k
  induction k generalizing b with
  | zero => rw [List.length_eq_zero_iff.mp hk]; decide
  | succ k ih =>
    obtain ⟨a, x, rfl⟩ := last_byte (b := b) (by intro e; simp [e] at hk)
    have ha := ih a (by simpa using hk)
    have hx := x.toNat_lt
    rw [value_append, Nat.pow_succ]
    omega

/-- The first `k` bytes and the rest, if there are that many. -/
def split (k : Nat) (b : Bytes) : Option (Bytes × Bytes) :=
  if k ≤ b.length then some (b.take k, b.drop k) else none

theorem split_append {k : Nat} {a b : Bytes} (h : a.length = k) : split k (a ++ b) = some (a, b) := by
  subst h
  simp [split]

theorem split_some {k : Nat} {b x y : Bytes} (h : split k b = some (x, y)) : b = x ++ y ∧ x.length = k := by
  unfold split at h
  split at h
  · rename_i hk
    simp only [Option.some.injEq, Prod.mk.injEq] at h
    obtain ⟨rfl, rfl⟩ := h
    exact ⟨(List.take_append_drop k b).symm, by simp [List.length_take]; omega⟩
  · cases h

/-- A string with its length in front, in three bytes. -/
def sized (b : Bytes) : Bytes := be 3 b.length ++ b

def readSized (b : Bytes) : Option (Bytes × Bytes) :=
  match split 3 b with
  | none => none
  | some (n, b) => split (value n) b

theorem readSized_sized {x rest : Bytes} (h : x.length < 2 ^ 24) : readSized (sized x ++ rest) = some (x, rest) := by
  have hv : value (be 3 x.length) = x.length := value_be (by simpa using h)
  simp only [readSized, sized, List.append_assoc, split_append (be_length 3 x.length), hv]
  exact split_append rfl

theorem readSized_some {b x rest : Bytes} (h : readSized b = some (x, rest)) :
    b = sized x ++ rest ∧ x.length < 2 ^ 24 := by
  unfold readSized at h
  split at h
  · cases h
  · rename_i n b' hs
    obtain ⟨rfl, hn⟩ := split_some hs
    obtain ⟨rfl, hx⟩ := split_some h
    have hlt := value_lt n
    rw [hn] at hlt
    refine ⟨?_, by rw [hx]; simpa using hlt⟩
    simp only [sized, hx, be_value hn, List.append_assoc]

end Hapteron
