import Hapteron.Bytes

/-!
# Trees of hashes

One hash stands for a whole list. Whoever shows an entry and the hashes along its way to the root proves
that the entry is in the list. The tree has the shape and the prefixes of RFC 9162: a leaf is hashed as
`0x00 ‖ data`, an inner node as `0x01 ‖ left ‖ right`.

Nothing is assumed about the hash function except that its outputs have one length. The theorems do not
say "there is a collision somewhere", which is true of every hash function and says nothing. They name the
two inputs, computed from the list and the proof that was shown.
-/

namespace Hapteron

structure HashFn where
  width : Nat
  run : Bytes → Bytes
  run_length : ∀ x, (run x).length = width

/-- Two different inputs with the same hash. -/
def Clash (h : HashFn) (x : Bytes × Bytes) : Prop := x.1 ≠ x.2 ∧ h.run x.1 = h.run x.2

inductive Tree
  | leaf (data : Bytes)
  | node (left right : Tree)
  deriving DecidableEq

namespace Tree

def leaves : Tree → List Bytes
  | leaf d => [d]
  | node l r => l.leaves ++ r.leaves

mutual
/-- What is hashed at the top of the tree. -/
def top (h : HashFn) : Tree → Bytes
  | leaf d => 0 :: d
  | node l r => 1 :: (l.root h ++ r.root h)
def root (h : HashFn) : Tree → Bytes
  | leaf d => h.run (0 :: d)
  | node l r => h.run (1 :: (l.root h ++ r.root h))
end

theorem root_eq (h : HashFn) (t : Tree) : t.root h = h.run (t.top h) := by
  cases t <;> simp [root, top]

theorem root_length (h : HashFn) (t : Tree) : (t.root h).length = h.width := by
  rw [root_eq]; exact h.run_length _

end Tree

/-- The way from the root down to an entry: at each node, whether to go right, and the hash of the other side. -/
abbrev Path := List (Bool × Bytes)

mutual
def climbTop (h : HashFn) (leaf : Bytes) : Path → Bytes
  | [] => 0 :: leaf
  | (false, s) :: rest => 1 :: (climb h leaf rest ++ s)
  | (true, s) :: rest => 1 :: (s ++ climb h leaf rest)
/-- The root that a leaf and a path lead to. -/
def climb (h : HashFn) (leaf : Bytes) : Path → Bytes
  | [] => h.run (0 :: leaf)
  | (false, s) :: rest => h.run (1 :: (climb h leaf rest ++ s))
  | (true, s) :: rest => h.run (1 :: (s ++ climb h leaf rest))
end

theorem climb_eq (h : HashFn) (leaf : Bytes) (p : Path) : climb h leaf p = h.run (climbTop h leaf p) := by
  match p with
  | [] => simp [climb, climbTop]
  | (false, s) :: rest => simp [climb, climbTop]
  | (true, s) :: rest => simp [climb, climbTop]

theorem climb_length (h : HashFn) (leaf : Bytes) (p : Path) : (climb h leaf p).length = h.width := by
  rw [climb_eq]; exact h.run_length _

/-- Whether `path` shows that `leaf` is under `root`. -/
def opens (h : HashFn) (root : Bytes) (path : Path) (leaf : Bytes) : Bool :=
  path.all (fun s => s.2.length == h.width) && climb h leaf path == root

/-- Go down the real tree along the path that was shown. The first place where the two differ. -/
def clash (h : HashFn) (leaf : Bytes) : Tree → Path → Bytes × Bytes
  | .node l r, (false, s) :: rest =>
    if climbTop h leaf ((false, s) :: rest) = (Tree.node l r).top h then clash h leaf l rest
    else (climbTop h leaf ((false, s) :: rest), (Tree.node l r).top h)
  | .node l r, (true, s) :: rest =>
    if climbTop h leaf ((true, s) :: rest) = (Tree.node l r).top h then clash h leaf r rest
    else (climbTop h leaf ((true, s) :: rest), (Tree.node l r).top h)
  | t, path => (climbTop h leaf path, t.top h)

/-- **An entry that opens is in the list, or here are two inputs with the same hash.** -/
theorem climb_sound (h : HashFn) (leaf : Bytes) (t : Tree) (path : Path)
    (hw : ∀ s ∈ path, s.2.length = h.width) (hr : climb h leaf path = t.root h) :
    leaf ∈ t.leaves ∨ Clash h (clash h leaf t path) := by
  induction t generalizing path with
  | leaf d =>
    rw [climb_eq, Tree.root_eq] at hr
    match path with
    | [] =>
      by_cases e : leaf = d
      · exact .inl (by simp [Tree.leaves, e])
      · exact .inr ⟨by simpa [clash, climbTop, Tree.top] using e, by simpa [clash] using hr⟩
    | (false, s) :: rest => exact .inr ⟨by simp [clash, climbTop, Tree.top], by simpa [clash] using hr⟩
    | (true, s) :: rest => exact .inr ⟨by simp [clash, climbTop, Tree.top], by simpa [clash] using hr⟩
  | node l r ihl ihr =>
    have hr' := hr
    rw [climb_eq, Tree.root_eq] at hr'
    match path with
    | [] => exact .inr ⟨by simp [clash, climbTop, Tree.top], by simpa [clash] using hr'⟩
    | (false, s) :: rest =>
      by_cases e : climbTop h leaf ((false, s) :: rest) = (Tree.node l r).top h
      · have e' := e
        simp only [climbTop, Tree.top, List.cons.injEq, true_and] at e'
        have hl := (List.append_inj e' (by rw [climb_length, Tree.root_length])).1
        rcases ihl rest (fun x hx => hw x (List.mem_cons_of_mem _ hx)) hl with hm | hc
        · exact .inl (by simp [Tree.leaves, hm])
        · exact .inr (by simpa [clash, e] using hc)
      · exact .inr (by rw [clash, ite_eq_right e]; exact ⟨e, hr'⟩)
    | (true, s) :: rest =>
      by_cases e : climbTop h leaf ((true, s) :: rest) = (Tree.node l r).top h
      · have e' := e
        simp only [climbTop, Tree.top, List.cons.injEq, true_and] at e'
        have hs : s.length = (l.root h).length := by
          rw [Tree.root_length]; exact hw (true, s) (List.mem_cons_self ..)
        have hl := (List.append_inj e' hs).2
        rcases ihr rest (fun x hx => hw x (List.mem_cons_of_mem _ hx)) hl with hm | hc
        · exact .inl (by simp [Tree.leaves, hm])
        · exact .inr (by simpa [clash, e] using hc)
      · exact .inr (by rw [clash, ite_eq_right e]; exact ⟨e, hr'⟩)

theorem opens_sound (h : HashFn) (leaf : Bytes) (t : Tree) (path : Path)
    (ho : opens h (t.root h) path leaf = true) : leaf ∈ t.leaves ∨ Clash h (clash h leaf t path) := by
  simp only [opens, Bool.and_eq_true, List.all_eq_true, beq_iff_eq] at ho
  exact climb_sound h leaf t path (fun s hs => ho.1 s hs) ho.2

/-- Every entry of the list can be shown. -/
theorem opens_complete (h : HashFn) (t : Tree) {leaf : Bytes} (hm : leaf ∈ t.leaves) :
    ∃ path, opens h (t.root h) path leaf = true := by
  suffices ∃ path : Path, (∀ s ∈ path, s.2.length = h.width) ∧ climb h leaf path = t.root h by
    obtain ⟨path, h1, h2⟩ := this
    refine ⟨path, ?_⟩
    simp only [opens, Bool.and_eq_true, List.all_eq_true, beq_iff_eq]
    exact ⟨h1, h2⟩
  induction t with
  | leaf d =>
    simp only [Tree.leaves, List.mem_singleton] at hm
    exact ⟨[], by simp, by simp [climb, Tree.root, hm]⟩
  | node l r ihl ihr =>
    simp only [Tree.leaves, List.mem_append] at hm
    rcases hm with hm | hm
    · obtain ⟨p, h1, h2⟩ := ihl hm
      refine ⟨(false, r.root h) :: p, ?_, by simp [climb, Tree.root, h2]⟩
      intro s hs
      rcases List.mem_cons.mp hs with rfl | hs
      · exact Tree.root_length h r
      · exact h1 s hs
    · obtain ⟨p, h1, h2⟩ := ihr hm
      refine ⟨(true, l.root h) :: p, ?_, by simp [climb, Tree.root, h2]⟩
      intro s hs
      rcases List.mem_cons.mp hs with rfl | hs
      · exact Tree.root_length h l
      · exact h1 s hs

/-- The largest power of two below `n`, for `n ≥ 2`: where RFC 9162 cuts a list in two. -/
def half (n : Nat) : Nat := 2 ^ (n - 1).log2

theorem half_bounds {n : Nat} (h : 2 ≤ n) : 0 < half n ∧ half n < n := by
  have := Nat.log2_self_le (n := n - 1) (by omega)
  exact ⟨Nat.two_pow_pos _, by unfold half; omega⟩

/-- The tree of a list, in the shape of RFC 9162. -/
def Tree.ofList (l : List Bytes) (first : Bytes) : Tree :=
  match h : l with
  | [] => .leaf first
  | [d] => .leaf d
  | a :: b :: rest =>
    .node (ofList ((a :: b :: rest).take (half (rest.length + 2))) first)
      (ofList ((a :: b :: rest).drop (half (rest.length + 2))) first)
termination_by l.length
decreasing_by
  · have := half_bounds (n := rest.length + 2) (by omega)
    simp only [List.length_take, List.length_cons]; omega
  · have := half_bounds (n := rest.length + 2) (by omega)
    simp only [List.length_drop, List.length_cons]; omega

/-- It holds exactly the entries of the list, in order. -/
theorem Tree.leaves_ofList (l : List Bytes) (first : Bytes) (hl : l ≠ []) : (Tree.ofList l first).leaves = l := by
  generalize hn : l.length = n
  induction n using Nat.strongRecOn generalizing l with
  | ind n ih =>
    match l with
    | [] => exact absurd rfl hl
    | [d] => simp [Tree.ofList, Tree.leaves]
    | a :: b :: rest =>
      have hb := half_bounds (n := rest.length + 2) (by omega)
      simp only [List.length_cons] at hn
      rw [Tree.ofList, Tree.leaves,
        ih _ (by simp only [List.length_take, List.length_cons]; omega) _ (by
          intro e; have := congrArg List.length e
          simp only [List.length_take, List.length_cons, List.length_nil] at this; omega) rfl,
        ih _ (by simp only [List.length_drop, List.length_cons]; omega) _ (by
          intro e; have := congrArg List.length e
          simp only [List.length_drop, List.length_cons, List.length_nil] at this; omega) rfl,
        List.take_append_drop]

/-! ## One root, one tree -/

/-- Where two trees with the same root first differ. -/
def Tree.clash (h : HashFn) : Tree → Tree → Bytes × Bytes
  | .node l r, .node l' r' =>
    if (Tree.node l r).top h = (Tree.node l' r').top h then
      if l = l' then Tree.clash h r r' else Tree.clash h l l'
    else ((Tree.node l r).top h, (Tree.node l' r').top h)
  | t, t' => (t.top h, t'.top h)

/-- **One hash stands for one list only.** -/
theorem Tree.root_inj (h : HashFn) (t t' : Tree) (e : t.root h = t'.root h) :
    t = t' ∨ Clash h (Tree.clash h t t') := by
  induction t generalizing t' with
  | leaf d =>
    rw [root_eq, root_eq] at e
    cases t' with
    | leaf d' =>
      by_cases hd : d = d'
      · exact .inl (by rw [hd])
      · exact .inr ⟨by simpa [Tree.clash, Tree.top] using hd, by simpa [Tree.clash] using e⟩
    | node l r => exact .inr ⟨by simp [Tree.clash, Tree.top], by simpa [Tree.clash] using e⟩
  | node l r ihl ihr =>
    have e' := e
    rw [root_eq, root_eq] at e'
    cases t' with
    | leaf d => exact .inr ⟨by simp [Tree.clash, Tree.top], by simpa [Tree.clash] using e'⟩
    | node l' r' =>
      by_cases ht : (Tree.node l r).top h = (Tree.node l' r').top h
      · have ht' := ht
        simp only [Tree.top, List.cons.injEq, true_and] at ht'
        obtain ⟨h1, h2⟩ := List.append_inj ht' (by rw [root_length, root_length])
        by_cases hl : l = l'
        · subst hl
          rcases ihr r' h2 with e | c
          · exact .inl (by rw [e])
          · refine .inr ?_
            rw [Tree.clash, ite_eq_left ht, ite_eq_left rfl]; exact c
        · rcases ihl l' h1 with e | c
          · exact absurd e hl
          · refine .inr ?_
            rw [Tree.clash, ite_eq_left ht, ite_eq_right hl]; exact c
      · refine .inr ?_
        rw [Tree.clash, ite_eq_right ht]; exact ⟨ht, e'⟩

/-! ## The way to an entry follows from its number -/

/-- Which way to go at each node, from the root down, to reach entry `i` of `n`. -/
def sides (i n : Nat) : List Bool :=
  if n ≤ 1 then []
  else if i < half n then false :: sides i (half n) else true :: sides (i - half n) (n - half n)
termination_by n
decreasing_by all_goals (have := half_bounds (n := n) (by omega); omega)

/-- The hashes of the other sides along the way. -/
def Tree.siblings (h : HashFn) : Tree → List Bool → List Bytes
  | .node l r, false :: s => r.root h :: l.siblings h s
  | .node l r, true :: s => l.root h :: r.siblings h s
  | _, _ => []

theorem opens_at_aux (h : HashFn) (first : Bytes) (n : Nat) : ∀ (l : List Bytes) (i : Nat) (hi : i < l.length), l.length = n →
    ((Tree.ofList l first).siblings h (sides i n)).length = (sides i n).length ∧
    (∀ s ∈ (sides i n).zip ((Tree.ofList l first).siblings h (sides i n)), s.2.length = h.width) ∧
    climb h l[i] ((sides i n).zip ((Tree.ofList l first).siblings h (sides i n))) = (Tree.ofList l first).root h := by
  induction n using Nat.strongRecOn with
  | ind n ih =>
    intro l i hi hn
    match l, hi, hn with
    | [d], hi, hn =>
      have h0 : i = 0 := by simp only [List.length_cons, List.length_nil] at hi; omega
      subst h0
      have hs : sides 0 n = [] := by
        rw [sides, ite_eq_left (by simp only [List.length_cons, List.length_nil] at hn; omega)]
      rw [hs]
      simp [Tree.ofList, Tree.siblings, climb, Tree.root]
    | a :: b :: rest, hi, hn =>
      have hlen : (a :: b :: rest).length = rest.length + 2 := rfl
      have hn' : n = rest.length + 2 := by rw [← hn, hlen]
      have hb := half_bounds (n := n) (by omega)
      have hs : sides i n = if i < half n then false :: sides i (half n) else true :: sides (i - half n) (n - half n) := by
        rw [sides, ite_eq_right (by omega)]
      have hT : Tree.ofList (a :: b :: rest) first =
          .node (Tree.ofList ((a :: b :: rest).take (half n)) first)
            (Tree.ofList ((a :: b :: rest).drop (half n)) first) := by rw [Tree.ofList, hn']
      have htl : ((a :: b :: rest).take (half n)).length = half n := by rw [List.length_take, hlen]; omega
      have hdl : ((a :: b :: rest).drop (half n)).length = n - half n := by rw [List.length_drop, hlen, hn']
      rw [hs, hT]
      by_cases hc : i < half n
      · rw [ite_eq_left hc]
        obtain ⟨h1, h2, h3⟩ := ih (half n) hb.2 ((a :: b :: rest).take (half n)) i (by rw [htl]; exact hc) htl
        refine ⟨by simp only [Tree.siblings, List.length_cons, h1], ?_, ?_⟩
        · intro s hs'
          simp only [Tree.siblings, List.zip_cons_cons, List.mem_cons] at hs'
          rcases hs' with rfl | hs'
          · exact Tree.root_length h _
          · exact h2 s hs'
        · simp only [Tree.siblings, List.zip_cons_cons, climb, Tree.root]
          rw [List.getElem_take] at h3
          rw [h3]
      · rw [ite_eq_right hc]
        have hlt : i - half n < ((a :: b :: rest).drop (half n)).length := by rw [hdl]; rw [hlen] at hi; omega
        obtain ⟨h1, h2, h3⟩ := ih (n - half n) (by omega) ((a :: b :: rest).drop (half n)) (i - half n) hlt hdl
        refine ⟨by simp only [Tree.siblings, List.length_cons, h1], ?_, ?_⟩
        · intro s hs'
          simp only [Tree.siblings, List.zip_cons_cons, List.mem_cons] at hs'
          rcases hs' with rfl | hs'
          · exact Tree.root_length h _
          · exact h2 s hs'
        · simp only [Tree.siblings, List.zip_cons_cons, climb, Tree.root]
          have hidx : half n + (i - half n) = i := by omega
          rw [List.getElem_drop] at h3
          simp only [hidx] at h3
          rw [h3]

/-- **Every entry can be shown under its number.** -/
theorem opens_at (h : HashFn) (l : List Bytes) (first : Bytes) {i : Nat} (hi : i < l.length) :
    ((Tree.ofList l first).siblings h (sides i l.length)).length = (sides i l.length).length ∧
      opens h ((Tree.ofList l first).root h)
        ((sides i l.length).zip ((Tree.ofList l first).siblings h (sides i l.length))) l[i] = true := by
  obtain ⟨h1, h2, h3⟩ := opens_at_aux h first _ l i hi rfl
  refine ⟨h1, ?_⟩
  simp only [opens, Bool.and_eq_true, List.all_eq_true, beq_iff_eq]
  exact ⟨h2, h3⟩

end Hapteron
