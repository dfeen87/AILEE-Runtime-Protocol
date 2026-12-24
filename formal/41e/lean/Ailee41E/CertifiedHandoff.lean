import Std
import Lean.Elab.Tactic.Omega
namespace Ailee41E

/-- Monograph Def. 6.2: nonempty compatible successor information sets,
one unique representation, every compatible successor viable, causal access.
Safety is about the old system until the handoff. -/
def CertifiedHandoff {S I R : Type} (oldSafe : S → Prop)
    (compatible : S → I → Prop) (representation : I → R)
    (viable : I → Prop) (accessible : S → R → Prop) (s : S) : Prop :=
  oldSafe s ∧ ∃ r, (∃ i, compatible s i) ∧
    (∀ i, compatible s i → representation i=r ∧ viable i) ∧ accessible s r

def ControlledPre {S A : Type} (enabled : S → A → Prop)
    (next : S → A → S → Prop) (P : S → Prop) (s : S) : Prop :=
  ∃ a, enabled s a ∧ (∃ t, next s a t) ∧ ∀ t, next s a t → P t

def Prep {S A : Type} (safe ready : S → Prop)
    (enabled : S → A → Prop) (next : S → A → S → Prop) : Nat → S → Prop
  | 0,s => ready s
  | n+1,s => ready s ∨ (safe s ∧ ControlledPre enabled next (Prep safe ready enabled next n) s)

/-- Inductive finite-depth causal strategy tree; empty successor sets forbidden. -/
inductive StrategyWithin {S A : Type} (safe ready : S → Prop)
    (enabled : S → A → Prop) (next : S → A → S → Prop) : Nat → S → Prop
  | finish (n : Nat) (s : S) (h : ready s) : StrategyWithin safe ready enabled next n s
  | prepare (n : Nat) (s : S) (a : A) (hs : safe s) (ha : enabled s a)
      (hne : ∃ t, next s a t)
      (all : ∀ t, next s a t → StrategyWithin safe ready enabled next n t) :
      StrategyWithin safe ready enabled next (n+1) s

theorem preparation_region_exact {S A : Type} (safe ready : S → Prop)
    (enabled : S → A → Prop) (next : S → A → S → Prop) (n : Nat) (s : S) :
    Prep safe ready enabled next n s ↔ StrategyWithin safe ready enabled next n s := by
  induction n generalizing s with
  | zero =>
    constructor
    · intro h
      exact .finish 0 s h
    · intro h
      cases h with
      | finish _ _ hh => exact hh
  | succ n ih =>
    constructor
    · intro h
      change ready s ∨ (safe s ∧ ControlledPre enabled next (Prep safe ready enabled next n) s) at h
      rcases h with hh|⟨hs,a,ha,hne,all⟩
      · exact .finish (n+1) s hh
      · exact .prepare n s a hs ha hne (fun t ht => (ih t).1 (all t ht))
    · intro h
      cases h with
      | finish _ _ hh => exact Or.inl hh
      | prepare _ _ a hs ha hne all =>
        exact Or.inr ⟨hs,a,ha,hne,fun t ht => (ih t).2 (all t ht)⟩

theorem no_finite_preparation_under_stutter {S A : Type} (safe ready : S → Prop)
    (enabled : S → A → Prop) (next : S → A → S → Prop) (s : S)
    (notReady : ¬ ready s) (stutter : ∀ a, enabled s a → next s a s) (n : Nat) :
    ¬ Prep safe ready enabled next n s := by
  induction n with
  | zero => exact notReady
  | succ n ih =>
    intro h
    change ready s ∨ (safe s ∧ ControlledPre enabled next (Prep safe ready enabled next n) s) at h
    rcases h with hr|⟨_,a,ha,_,all⟩
    · exact notReady hr
    · exact ih (all s (stutter a ha))

inductive PreparationStage where
  | quarantined | exitPendingPop | handoffReady
  deriving DecidableEq, Repr
def prepRank : PreparationStage → Nat
  | .quarantined => 2
  | .exitPendingPop => 1
  | .handoffReady => 0

inductive CleanPreparation : PreparationStage → PreparationStage → Prop
  | auth : CleanPreparation .quarantined .exitPendingPop
  | pop : CleanPreparation .exitPendingPop .handoffReady

theorem crash_free_preparation_descends {s t : PreparationStage}
    (h : CleanPreparation s t) : prepRank t+1=prepRank s := by
  cases h <;> rfl

theorem safe_stutter_no_finite_rank (n : Nat) :
    ¬ Prep (fun _ : PreparationStage => True) (fun s => s=.handoffReady)
       (fun (_ : PreparationStage) (_ : Unit) => True)
       (fun s _ t => t=s) n .quarantined := by
  apply no_finite_preparation_under_stutter
  · intro h; contradiction
  · intro _ _; rfl

end Ailee41E
