/- Replay/verification projection of LatticeBridgeBoundary.tla; see README.md for the manual map. -/
module
prelude
public import Init.Core
public import Init.NotationExtra
import Init.RCases

public section
set_option autoImplicit false

namespace ReplayProjection

universe u v w
variable {R : Type u} {K : Type v} {D : Type w}

structure Rules (R : Type u) (K : Type v) (D : Type w) where
  key : R → K                        -- one immutable replay namespace, independent of active epoch
  claimed : R → D
  selected : Nat → D                 -- provisioned by the verifier, not selected by the request
  allowed : R → Nat → Prop
  proofOK : R → Prop                 -- on this same immutable request
  approved : R → D → Prop            -- trusted input; does not implement signatures
  expiry : R → Nat

structure Stamp where
  epoch : Nat
  tick : Nat

structure Receipt (R : Type u) where
  request : R
  stamp : Stamp

structure Ledger (R : Type u) (K : Type v) where
  recorded : Receipt R → Prop
  spent : K → Prop

structure State (R : Type u) (K : Type v) where
  stamp : Stamp
  verified : R → Prop
  submitted : R → Prop
  ledger : Ledger R K

def initial : State R K := ⟨⟨1, 0⟩, fun _ => False, fun _ => False, ⟨fun _ => False, fun _ => False⟩⟩

def insertFact {α : Type u} (old : α → Prop) (a x : α) : Prop := x = a ∨ old x

def commit (s : State R K) (r : R) (k : K) : State R K :=
  { s with ledger := ⟨insertFact s.ledger.recorded ⟨r, s.stamp⟩, insertFact s.ledger.spent k⟩ }

structure Permitted (p : Rules R K D) (r : R) (stamp : Stamp) : Prop where
  descriptor : p.claimed r = p.selected stamp.epoch
  allowed : p.allowed r stamp.epoch
  approval : p.approved r (p.selected stamp.epoch)
  unexpired : stamp.tick ≤ p.expiry r

def Fence (p : Rules R K D) (s : State R K) (r : R) : Prop :=
  Permitted p r s.stamp ∧ ¬ s.ledger.spent (p.key r)

inductive Action (R : Type u) where
  | other | verify (r : R) | submit (r : R) | execute (r : R)

/-- `change` is arbitrary: even unrestricted stamp changes cannot replenish the ledger. -/
inductive Step (p : Rules R K D) (change : Stamp → Stamp → Prop) :
    State R K → Action R → State R K → Prop where
  | other {s : State R K} {v : Stamp} : change s.stamp v →
      Step p change s .other { s with stamp := v }
  | verify {s : State R K} {r : R} : p.proofOK r →
      Step p change s (.verify r) { s with verified := insertFact s.verified r }
  | submit {s : State R K} {r : R} : s.verified r → Fence p s r →
      Step p change s (.submit r) { s with submitted := insertFact s.submitted r }
  | execute {s : State R K} {r : R} : s.verified r → s.submitted r → Fence p s r →
      Step p change s (.execute r) (commit s r (p.key r))

inductive Prefix (p : Rules R K D) (change : Stamp → Stamp → Prop) (start : State R K) :
    State R K → Prop where
  | nil : Prefix p change start start
  | snoc {s t : State R K} {a : Action R} :
      Prefix p change start s → Step p change s a t → Prefix p change start t

variable {p : Rules R K D} {change : Stamp → Stamp → Prop} {s t : State R K} {a : Action R}

/-- Every predicate on the ledger sees identical inputs across a non-executing action. -/
theorem ledger_delta (h : Step p change s a t) (other : ∀ r, a ≠ .execute r) : t.ledger = s.ledger := by
  cases h with
  | other _ | verify _ | submit _ _ => rfl
  | execute _ _ _ => exact False.elim (other _ rfl)

theorem execute_delta {r : R} (h : Step p change s (.execute r) t) :
    (¬ s.ledger.spent (p.key r)) ∧
    (∀ k, t.ledger.spent k ↔ k = p.key r ∨ s.ledger.spent k) ∧
    (∀ q, t.ledger.recorded q ↔ q = ⟨r, s.stamp⟩ ∨ s.ledger.recorded q) := by
  cases h with
  | execute _ _ fence => exact ⟨fence.2, fun _ => Iff.rfl, fun _ => Iff.rfl⟩

structure Invariant (p : Rules R K D) (s : State R K) : Prop where
  verifiedSound : ∀ r, s.verified r → p.proofOK r
  submittedVerified : ∀ r, s.submitted r → s.verified r
  receiptSound : ∀ q, s.ledger.recorded q → s.verified q.request ∧ s.submitted q.request ∧
    p.proofOK q.request ∧ Permitted p q.request q.stamp
  spentExact : ∀ k, s.ledger.spent k ↔ ∃ q, s.ledger.recorded q ∧ p.key q.request = k
  uniqueReceipt : ∀ {x y}, s.ledger.recorded x → s.ledger.recorded y →
    p.key x.request = p.key y.request → x = y

private theorem initial_invariant : Invariant p initial := by
  constructor
  · intro _ h; exact False.elim h
  · intro _ h; exact False.elim h
  · intro _ h; exact False.elim h
  · intro k
    constructor
    · intro h; exact False.elim h
    · rintro ⟨_, h, _⟩; exact False.elim h
  · intro _ _ h; exact False.elim h

private theorem commit_invariant {r : R} (old : Invariant p s)
    (hv : s.verified r) (hs : s.submitted r) (f : Fence p s r) :
    Invariant p (commit s r (p.key r)) := by
  -- An old receipt with this key would contradict the *local* freshness fence.
  have conflict {q : Receipt R} (hq : s.ledger.recorded q) (eq : p.key q.request = p.key r) : False :=
    f.2 ((old.spentExact _).2 ⟨q, hq, eq⟩)
  refine ⟨old.verifiedSound, old.submittedVerified, ?_, ?_, ?_⟩
  · intro q hq
    rcases hq with h | h
    · subst q; exact ⟨hv, hs, old.verifiedSound r hv, f.1⟩
    · exact old.receiptSound q h
  · intro k
    constructor
    · rintro (h | h)
      · exact ⟨⟨r, s.stamp⟩, Or.inl rfl, h.symm⟩
      · obtain ⟨q, hq, eq⟩ := (old.spentExact k).1 h
        exact ⟨q, Or.inr hq, eq⟩
    · rintro ⟨q, hq, eq⟩
      rcases hq with h | h
      · subst q; exact Or.inl eq.symm
      · exact Or.inr ((old.spentExact k).2 ⟨q, h, eq⟩)
  · intro x y hx hy eq
    rcases hx with hx | hx
    · subst x
      rcases hy with hy | hy
      · exact hy.symm
      · exact False.elim (conflict hy eq.symm)
    · rcases hy with hy | hy
      · subst y; exact False.elim (conflict hx eq)
      · exact old.uniqueReceipt hx hy eq

private theorem step_invariant (old : Invariant p s) (h : Step p change s a t) : Invariant p t := by
  cases h with
  | other _ =>
    exact ⟨old.verifiedSound, old.submittedVerified, old.receiptSound, old.spentExact, old.uniqueReceipt⟩
  | verify proofOK =>
    refine ⟨?_, ?_, ?_, old.spentExact, old.uniqueReceipt⟩
    · intro r hr
      rcases hr with h | h
      · subst r; exact proofOK
      · exact old.verifiedSound r h
    · intro r h; exact Or.inr (old.submittedVerified r h)
    · intro q h
      obtain ⟨hv, hs, hp, hf⟩ := old.receiptSound q h
      exact ⟨Or.inr hv, hs, hp, hf⟩
  | submit verified _ =>
    refine ⟨old.verifiedSound, ?_, ?_, old.spentExact, old.uniqueReceipt⟩
    · intro r hr
      rcases hr with h | h
      · subst r; exact verified
      · exact old.submittedVerified r h
    · intro q h
      obtain ⟨hv, hs, hp, hf⟩ := old.receiptSound q h
      exact ⟨hv, Or.inr hs, hp, hf⟩
  | execute hv hs fence => exact commit_invariant old hv hs fence

/-- Every finite prefix from Init, without cardinality, decidability, or epoch bounds. -/
theorem reachable_invariant (trace : Prefix p change initial s) : Invariant p s := by
  induction trace with
  | nil => exact initial_invariant
  | snoc _ step ih => exact step_invariant ih step

theorem distinct_requests_different_keys {x y : Receipt R} (trace : Prefix p change initial s)
    (hx : s.ledger.recorded x) (hy : s.ledger.recorded y) (distinct : x.request ≠ y.request) :
    p.key x.request ≠ p.key y.request := fun same =>
  distinct (congrArg Receipt.request ((reachable_invariant trace).uniqueReceipt hx hy same))

private theorem spent_persists {k : K} (trace : Prefix p change s t) (used : s.ledger.spent k) :
    t.ledger.spent k := by
  induction trace with
  | nil => exact used
  | snoc _ step ih =>
    cases step with
    | other _ => exact ih
    | verify _ => exact ih
    | submit _ _ => exact ih
    | execute _ _ _ => exact Or.inr ih

/-- Any suffix, including arbitrary rotations: not even the same request may execute the key twice. -/
theorem no_later_execution {u v : R} {s' t' : State R K}
    (first : Step p change s (.execute u) s') (later : Prefix p change s' t)
    (sameKey : p.key v = p.key u) : ¬ Step p change t (.execute v) t' := by
  intro again
  have firstUsed := ((execute_delta first).2.1 (p.key u)).2 (Or.inl rfl)
  have stillUsed := spent_persists later firstUsed
  exact (execute_delta again).1 (Eq.mpr (congrArg t.ledger.spent sameKey) stillUsed)

/-- Non-vacuity: one passing request can traverse Verify, Submit, Execute from Init. -/
theorem admitting_prefix {r : R} (hp : p.proofOK r) (grant : Permitted p r ⟨1, 0⟩) :
    ∃ s t : State R K, Prefix p change initial s ∧ Step p change s (.execute r) t := by
  let start : State R K := initial
  let checked := { start with verified := insertFact start.verified r }
  let sent := { checked with submitted := insertFact checked.submitted r }
  have hv : checked.verified r := Or.inl rfl
  have f : Fence p checked r := ⟨grant, fun h => h⟩
  have a : Step p change start (.verify r) checked := .verify hp
  have b : Step p change checked (.submit r) sent := .submit hv f
  exact ⟨sent, commit sent r (p.key r), .snoc (.snoc .nil a) b, .execute hv (Or.inl rfl) f⟩

#print axioms reachable_invariant
#print axioms ledger_delta
#print axioms execute_delta
#print axioms distinct_requests_different_keys
#print axioms no_later_execution
#print axioms admitting_prefix

end ReplayProjection
