import Std
import Lean.Elab.Tactic.Omega
namespace Ailee41E

/-- L is total withholding loss c+f, not only honest outages. -/
def UniformValid (n C L q : Nat) : Prop :=
  0 < q ∧ q ≤ n ∧ C < q ∧ n + C < 2*q ∧ q + L ≤ n

theorem uniform_quorum_iff (n C L : Nat) :
    (∃ q, UniformValid n C L q) ↔ C + 2*L < n := by
  constructor
  · rintro ⟨q, h⟩
    unfold UniformValid at h
    omega
  · intro h
    refine ⟨n-L, ?_⟩
    unfold UniformValid
    omega

structure FaultScenario where
  compromised : Nat
  honestUnavailable : Nat
  deriving Repr, DecidableEq

def ScenarioValid (n : Nat) (s : FaultScenario) (q : Nat) : Prop :=
  UniformValid n s.compromised (s.compromised+s.honestUnavailable) q

/-- Independently attained maxima may occur in different scenarios. -/
theorem uniform_family_iff {I : Type} (s : I → FaultScenario) (n C L : Nat)
    (upper : ∀ i, (s i).compromised ≤ C ∧
      (s i).compromised+(s i).honestUnavailable ≤ L)
    (attainsC : ∃ i, (s i).compromised = C)
    (attainsL : ∃ i, (s i).compromised+(s i).honestUnavailable = L) :
    (∃ q, ∀ i, ScenarioValid n (s i) q) ↔ C+2*L<n := by
  constructor
  · rintro ⟨q, hq⟩
    obtain ⟨i, hi⟩ := attainsC
    obtain ⟨k, hk⟩ := attainsL
    have h1 := hq i
    have h2 := hq k
    unfold ScenarioValid UniformValid at h1 h2
    omega
  · intro h
    obtain ⟨q,hq⟩ := (uniform_quorum_iff n C L).2 h
    refine ⟨q, fun i => ?_⟩
    have hu := upper i
    unfold ScenarioValid UniformValid at *
    omega

theorem pointwise_quorum_iff (n c f : Nat) :
    (∃ q, ScenarioValid n ⟨c,f⟩ q) ↔ 3*c+2*f<n := by
  unfold ScenarioValid
  change (∃ q, UniformValid n c (c+f) q) ↔ _
  rw [uniform_quorum_iff]
  omega

def obstruction (i : Bool) : FaultScenario :=
  if i then ⟨2,0⟩ else ⟨0,3⟩

theorem n8_pointwise_but_not_uniform :
    (∀ i : Bool, ∃ q, ScenarioValid 8 (obstruction i) q) ∧
      ¬ (∃ q, ∀ i : Bool, ScenarioValid 8 (obstruction i) q) := by
  constructor
  · intro i
    cases i
    · exact ⟨5, by unfold ScenarioValid obstruction UniformValid; decide⟩
    · exact ⟨6, by unfold ScenarioValid obstruction UniformValid; decide⟩
  · rintro ⟨q,h⟩
    have h1 := h true
    have h2 := h false
    simp [ScenarioValid, obstruction, UniformValid] at h1 h2
    omega

end Ailee41E
