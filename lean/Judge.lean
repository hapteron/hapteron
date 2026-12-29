import Hapteron

/-!
# The judge

`lake exe judge <file>` answers every line of a file by running the functions that the theorems are about. An
implementation is asked the same questions and has to give the same answers.

Signatures and tags are not checked here. A line lists those that are valid, each as the SHA-256 of what they cover.

    proof     direct digest domain now epochs statuses known valid authority message proof
    signers   digest domain now epochs statuses known valid authority message proof
    evidence  digest domain now epochs statuses known valid authority message frame
    stream    digest domain now epochs statuses known valid authority me invitation tag frame,frame,…

The answers are 1 or 0; the keys that signed, with commas between them, or - if the proof is not accepted; the position
or -; and one digit for each frame.

Between the frames of a stream, the world can change for all that follow. These entries get no digit:

    t5        now it is 5
    r…        the grant or the stream with this digest is revoked
    e…        the epoch of the authority with this hash is one higher

A frame has an even number of digits, and an entry that begins with e an odd one.
-/

open Hapteron

def hexDigit (c : Char) : UInt8 :=
  let n := c.toNat
  if n ≤ 57 then (n - 48).toUInt8 else (n - 87).toUInt8

def unhex (s : String) : Bytes :=
  let rec go : List Char → Bytes
    | a :: b :: rest => (hexDigit a * 16 + hexDigit b) :: go rest
    | _ => []
  if s == "-" then [] else go s.toList

def hex (b : Bytes) : String :=
  let digit (x : UInt8) : Char := if x < 10 then Char.ofNat (48 + x.toNat) else Char.ofNat (87 + x.toNat)
  String.ofList (b.flatMap fun x => [digit (x / 16), digit (x % 16)])

def items (s : String) : List String := if s == "-" then [] else s.splitOn ","

def pairs (s : String) : List (Bytes × String) :=
  (items s).filterMap fun x => match x.splitOn ":" with
    | [k, v] => some (unhex k, v)
    | _ => none

def hashes (r : Ref) : Option HashFn :=
  if r = Code.sha256 then some sha256
  else if r = .ext (text "short") then some short
  else if r = .ext (text "wide") then some wide
  else none

def isKey (r : Ref) : Bool :=
  r == .ext (text "key") || [Code.p256, Code.ed25519, Code.mlDsa44, Code.mlDsa65, Code.mlDsa87, Code.slhDsaSha2_128s].contains r

def seen (r : Ref) (k m x : Bytes) : Bytes := sha256.run (r.encode ++ (sized k ++ (sized m ++ sized x)))

def modules (now : Nat) (valid : List Bytes) : Modules where
  hash := hashes
  check r k m x := isKey r && valid.contains (seen r k m x)
  allow r k m x :=
    if r = Code.beginsWith then (beginsWith hashes).allow k m x
    else if r = Code.window then (window now).allow k m x
    else r == .ext (text "limit") && valid.contains (seen r k m x)

/-- Two seals for tests. One only authenticates. The other one also hides the content, in a way that is good enough here. -/
def tags (valid : List Bytes) (n : Nat) (hides : Bool) : Tags where
  length := n
  opened p before content tag :=
    if valid.contains (sha256.run (be 8 p ++ (sized before ++ (sized content ++ sized tag)))) then
      if hides then some ((sha256.run (be 8 p)).take 16, content.map (· ^^^ 0x5a)) else some ([], content)
    else none

def digestOf (s : String) : HashFn := if s == "short" then short else if s == "wide" then wide else sha256

def world (digest domain now epochs statuses valid : String) : World :=
  let epochs := pairs epochs
  let statuses := pairs statuses
  let now := now.toNat!
  { mods := modules now ((items valid).map unhex)
    domain := ⟨digestOf digest, unhex domain⟩
    now
    epoch := fun a => ((epochs.lookup a).map String.toNat!).getD 0
    status := fun g => match statuses.lookup g with
      | some "1" => .recorded
      | some "2" => .revoked
      | _ => .unknown }

def find (known : String) : Bytes → Option Bytes :=
  let known := pairs known
  fun a => (known.lookup a).map unhex

/-- The world after a change. A frame changes nothing. The modules look at the clock, too. -/
def change (valid : List Bytes) (w : World) (entry : String) : Option World :=
  let x := (entry.drop 1).toString
  match entry.front with
  | 't' => some { w with now := x.toNat!, mods := modules x.toNat! valid }
  | 'r' => some { w with status := put w.status (unhex x) .revoked }
  | 'e' =>
    if entry.length % 2 = 1 then some { w with epoch := put w.epoch (unhex x) (w.epoch (unhex x) + 1) } else none
  | _ => none

def follow (known : Bytes → Option Bytes) (valid : List Bytes) : World → Option Following → List String → String
  | _, _, [] => ""
  | w, s, x :: rest =>
    match change valid w x with
    | some w => follow known valid w s rest
    | none =>
      match s.bind (·.take w known (unhex x)) with
      | none => "0" ++ follow known valid w s rest
      | some s => "1" ++ follow known valid w (some s) rest

def answer (line : String) : String :=
  match line.splitOn " " with
  | ["proof", direct, digest, domain, now, epochs, statuses, known, valid, authority, message, proof] =>
    if judge (world digest domain now epochs statuses valid) (find known) (direct == "1") (unhex authority)
      (unhex message) (unhex proof) then "1" else "0"
  | ["signers", digest, domain, now, epochs, statuses, known, valid, authority, message, proof] =>
    let w := world digest domain now epochs statuses valid
    let (a, m) := (Authority.decode (unhex authority), unhex message)
    match readProof w (find known) depth a m (unhex proof) with
    | none => "-"
    | some p => if verify w depth false a m p then ",".intercalate ((signers depth a p).map (hex ·.encode)) else "-"
  | ["evidence", digest, domain, now, epochs, statuses, known, valid, authority, message, frame] =>
    match checkEvidence (world digest domain now epochs statuses valid) (find known) (unhex authority) (unhex message)
      (unhex frame) with
    | some s => toString s.position
    | none => "-"
  | ["stream", digest, domain, now, epochs, statuses, known, valid, authority, me, invitation, tag, frames] =>
    let w := world digest domain now epochs statuses valid
    let me := if me == "-" then [] else w.domain.id (Authority.decode (unhex me))
    let invited := if invitation == "-" then [] else w.domain.statement 5 (unhex invitation)
    let tag := match tag.splitOn "+" with
      | [n] => if n == "-" then none else some (tags ((items valid).map unhex) n.toNat! false)
      | n :: _ => some (tags ((items valid).map unhex) n.toNat! true)
      | [] => none
    match items frames with
    | [] => ""
    | first :: rest =>
      let s := openStream w (find known) (unhex authority) me invited tag (unhex first)
      (if s.isSome then "1" else "0") ++ follow (find known) ((items valid).map unhex) w s rest
  | _ => "?"

def main (args : List String) : IO UInt32 := do
  match args with
  | ["digests"] =>
    for n in [0, 1, 31, 32, 55, 56, 63, 64, 135, 136, 137, 300] do
      let b : Bytes := (List.range n).map fun i => (i * 7).toUInt8
      IO.println s!"{n} {hex (sha256.run b)}"
    return 0
  | [file] =>
    let lines := (← IO.FS.readFile file).splitOn "\n"
    for line in lines do
      if line != "" then IO.println (answer line)
    return 0
  | _ =>
    IO.eprintln "usage: judge <file> | judge digests"
    return 1
