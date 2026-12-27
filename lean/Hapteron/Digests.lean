import Hapteron.Tree

/-!
# Hash functions that run

The theorems hold for any hash function. To compare the rules with a program on real bytes, the judge needs one that
runs. Nothing is proved about SHA-256 here; it is checked against known values. The other two exist only for tests:
their results have other lengths, and they go by a name instead of a number.
-/

namespace Hapteron

/-- Exactly `n` bytes. -/
def exactly (n : Nat) (b : Bytes) : Bytes := (b ++ List.replicate n 0).take n

theorem exactly_length (n : Nat) (b : Bytes) : (exactly n b).length = n := by
  simp [exactly, List.length_take]

namespace Sha256

def constants : Array UInt32 := #[
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]

def start : Array UInt32 := #[
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]

def rotr (x n : UInt32) : UInt32 := (x >>> n) ||| (x <<< (32 - n))

def block (h : Array UInt32) (data : ByteArray) (at_ : Nat) : Array UInt32 := Id.run do
  let mut w : Array UInt32 := (Array.range 16).map fun i =>
    (List.range 4).foldl (fun x j => (x <<< 8) ||| (data.get! (at_ + 4 * i + j)).toUInt32) 0
  for i in [16:64] do
    let a := w[i - 15]!
    let b := w[i - 2]!
    let s0 := rotr a 7 ^^^ rotr a 18 ^^^ (a >>> 3)
    let s1 := rotr b 17 ^^^ rotr b 19 ^^^ (b >>> 10)
    w := w.push (w[i - 16]! + s0 + w[i - 7]! + s1)
  let mut v := h
  for i in [0:64] do
    let e := v[4]!
    let a := v[0]!
    let t1 := v[7]! + (rotr e 6 ^^^ rotr e 11 ^^^ rotr e 25) + ((e &&& v[5]!) ^^^ (~~~e &&& v[6]!)) + constants[i]! + w[i]!
    let t2 := (rotr a 2 ^^^ rotr a 13 ^^^ rotr a 22) + ((a &&& v[1]!) ^^^ (a &&& v[2]!) ^^^ (v[1]! &&& v[2]!))
    v := #[t1 + t2, a, v[1]!, v[2]!, v[3]! + t1, e, v[5]!, v[6]!]
  return (Array.range 8).map fun i => h[i]! + v[i]!

def run (b : Bytes) : Bytes := Id.run do
  let mut data := b.toByteArray.push 0x80
  while data.size % 64 != 56 do
    data := data.push 0
  data := (be 8 (8 * b.length)).foldl ByteArray.push data
  let mut h := start
  for i in [0:data.size / 64] do
    h := block h data (64 * i)
  return h.toList.flatMap fun x => be 4 x.toNat

end Sha256

def sha256 : HashFn := ⟨32, fun b => exactly 32 (Sha256.run b), fun _ => exactly_length ..⟩

/-- The first 20 bytes of SHA-256. -/
def short : HashFn := ⟨20, fun b => exactly 20 (Sha256.run b), fun _ => exactly_length ..⟩

/-- 48 bytes from two runs of SHA-256. -/
def wide : HashFn := ⟨48, fun b => exactly 48 (Sha256.run (0 :: b) ++ Sha256.run (1 :: b)), fun _ => exactly_length ..⟩

end Hapteron
