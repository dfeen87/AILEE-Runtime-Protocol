import Std
import Lean.Elab.Tactic.Omega
namespace Ailee41E

def AuthorizedAt (t deadline checkedEpoch currentEpoch : Nat) (stillEligible : Prop) : Prop :=
  t < deadline ∧ checkedEpoch = currentEpoch ∧ stillEligible

/-- D06 Remark 7.9: cached TTL shifts actual absolute cutoff by await delay. -/
theorem stale_timer_displacement (t₀ t₁ d : Nat) (h₀ : t₀ ≤ d) (h₁ : t₀ ≤ t₁) :
    t₁ + (d-t₀) = d + (t₁-t₀) := by omega

theorem stale_timer_unsafe_witness :
    3 < 5 ∧ 5 < 4+(5-3) ∧ ¬ AuthorizedAt 5 5 7 7 True := by
  unfold AuthorizedAt
  decide

theorem stale_epoch_witness :
    AuthorizedAt 1 5 7 7 True ∧ ¬ AuthorizedAt 2 5 7 8 True := by
  unfold AuthorizedAt
  decide

/-- An immediate effect guard prevents expiration and epoch drift. -/
theorem effect_guard_expiry_epoch (t deadline checked current : Nat) (eligible : Prop)
    (h : AuthorizedAt t deadline checked current eligible) :
    t < deadline ∧ current=checked ∧ eligible := by
  exact ⟨h.1,h.2.1.symm,h.2.2⟩

/-- Round cutoff is inclusive, separate from exclusive grant expiry. -/
def TimelyRoundVote (arrival cutoff : Nat) (signatureValid : Prop) : Prop :=
  signatureValid ∧ arrival≤cutoff

theorem valid_late_vote_excluded (arrival cutoff : Nat) (sig : Prop)
    (late : cutoff<arrival) : ¬ TimelyRoundVote arrival cutoff sig := by
  intro h
  exact Nat.not_le_of_lt late h.2

/-- CORC Theorem 6.1, abstract perfect proof soundness and semantic refinement. -/
theorem proof_relation_semantic {X Y W : Type} (R : X → Y → W → Prop)
    (f : X → Y) (accepted : X → Y → Prop)
    (sound : ∀ x y, accepted x y → ∃ w, R x y w)
    (refinement : ∀ x y w, R x y w → y=f x)
    (x : X) (y : Y) (ok : accepted x y) :
    y=f x := by
  obtain ⟨w,hw⟩ := sound x y ok
  exact refinement x y w hw

theorem d08_relation_countermodel :
    (∃ w : Nat, w=4*1+3) ∧ 3 ≠ (1+1)%4 := by
  exact ⟨⟨7,rfl⟩,by decide⟩

structure BridgeEvidence where
  aileeNative : Bool
  vcpNative : Bool
  rawRolesDistinct : Bool
  sharedBinding : Bool
  processClean : Bool
  outputDigestCorrect : Bool
  deriving DecidableEq, Repr

def Promote (e : BridgeEvidence) : Prop :=
  e.aileeNative=true ∧ e.vcpNative=true ∧ e.rawRolesDistinct=true ∧
  e.sharedBinding=true ∧ e.processClean=true ∧ e.outputDigestCorrect=true

theorem valid_signatures_broken_binding_hold (e : BridgeEvidence)
    (broken : e.sharedBinding=false) : ¬ Promote e := by
  intro h
  have hh := h.2.2.2.1
  rw [broken] at hh
  contradiction

theorem false_success_process_hold (e : BridgeEvidence)
    (broken : e.processClean=false) : ¬ Promote e := by
  intro h
  have hh := h.2.2.2.2.1
  rw [broken] at hh
  contradiction

theorem four_axis_counterexample :
    ¬ Promote ⟨true,true,true,false,true,true⟩ := by
  apply valid_signatures_broken_binding_hold
  rfl

end Ailee41E
