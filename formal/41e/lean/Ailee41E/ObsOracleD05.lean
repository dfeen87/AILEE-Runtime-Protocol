import Std
namespace Ailee41E

def SafePolicy {H O : Type} (Obs : H → O) (auth : H → Prop) (policy : O → Prop) : Prop :=
  ∀ h, policy (Obs h) → auth h

def Oracle {H O : Type} (Obs : H → O) (auth : H → Prop) (o : O) : Prop :=
  ∀ h, Obs h=o → auth h

theorem oracle_safe {H O : Type} (Obs : H → O) (auth : H → Prop) :
    SafePolicy Obs auth (Oracle Obs auth) := by
  intro h yes
  exact yes h rfl

theorem oracle_maximal {H O : Type} (Obs : H → O) (auth : H → Prop) (policy : O → Prop)
    (safe : SafePolicy Obs auth policy) (o : O) (yes : policy o) :
    Oracle Obs auth o := by
  intro h ho
  apply safe h
  rw [ho]
  exact yes

/-- CORC D05 zero-unsafe immediate decision under observation ambiguity. -/
theorem indistinguishable_opposite_requires_hold {H O : Type} (Obs : H → O) (auth : H → Prop)
    (policy : O → Prop) (safe : SafePolicy Obs auth policy)
    (bad good : H) (same : Obs bad=Obs good) (unauthorized : ¬ auth bad) :
    ¬ policy (Obs good) := by
  intro yes
  apply unauthorized
  apply safe bad
  rw [same]
  exact yes

/-- Observation refinement shrinks compatible history classes.
This is not a claim that refined classes imply full-node validity. -/
theorem observation_refinement_monotone {H O P : Type} (coarse : H → O) (fine : H → P)
    (project : P → O) (consistent : ∀ h, coarse h=project (fine h))
    (auth : H → Prop) (p : P) (ok : Oracle coarse auth (project p)) :
    Oracle fine auth p := by
  intro h hp
  apply ok h
  rw [consistent h,hp]

/-- Example: even if a header report is identical, a transaction-invalid
history can remain compatible; the full-validity oracle cannot allow it. -/
theorem header_only_not_full_validity :
    ¬ Oracle (fun _ : Bool => 0 : Bool → Nat) (fun b => b=true) 0 := by
  intro h
  have bad := h false rfl
  contradiction

end Ailee41E
