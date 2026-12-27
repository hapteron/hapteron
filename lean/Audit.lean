import Hapteron

/-!
# What the theorems rest on

`lake build Audit` prints the axioms behind every result. Lean's own three are expected, and nothing else: no
`sorry`, no axiom about any hash function or signature algorithm.
-/

open Hapteron

-- one byte string for each authority, one authority for each byte string
#print axioms Authority.encode_decode
#print axioms Authority.encode_inj
#print axioms Authority.decode_encode
-- lists behind one hash
#print axioms opens_sound
#print axioms opens_complete
#print axioms opens_at
#print axioms Tree.leaves_ofList
#print axioms Tree.root_inj
-- an accepted proof is real, or one of its steps is a break
#print axioms sound
#print axioms judge_sound
-- every real authorisation has a proof
#print axioms complete
-- when an algorithm breaks
#print axioms no_impersonation
#print axioms both_need_one
#print axioms either_needs_both
-- adding and retiring algorithms
#print axioms verify_agree
#print axioms verify_set
#print axioms retired
-- statements
#print axioms Domain.kinds_apart
#print axioms Domain.domains_apart
#print axioms Domain.one_grant
-- remembering grants
#print axioms step_is_direct
#print axioms recorded_was_given
#print axioms revoked_forever
#print axioms epoch_never_falls
#print axioms refused_after_revoke
#print axioms recorded_has_evidence
#print axioms others_untouched
-- modules that come with the rules
#print axioms beginsWith_sound
#print axioms only_kind
#print axioms every_listed
#print axioms only_listed
-- streams
#print axioms one_history
#print axioms evidence_sound
#print axioms evidence_in_history
#print axioms evidence_unique
#print axioms salted_inj
#print axioms Reader.tagged
#print axioms Reader.signed
#print axioms Reader.ended_is_final
#print axioms Window.at_most_once
#print axioms tag_made_by_reader
