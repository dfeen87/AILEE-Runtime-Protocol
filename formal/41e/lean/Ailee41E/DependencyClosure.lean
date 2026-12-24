import Ailee41E.ResidualCutD02
namespace Ailee41E
structure Rule (V : Type) where
  premises : List V
  conclusion : V

def Closed {V : Type} (rules : List (Rule V)) (S : Pred V) : Prop :=
  ∀ r, r ∈ rules → (∀ u, u ∈ r.premises → S u) → S r.conclusion

/-- Least rule-closed superset; unlike fixed reachability, conjunctive premises
can produce emergent failures under combined seeds. -/
def Closure {V : Type} (rules : List (Rule V)) (F : Pred V) : Pred V :=
  fun u => ∀ S : Pred V, Subset F S → Closed rules S → S u

theorem closure_extensive {V : Type} (rules : List (Rule V)) (F : Pred V) :
    Subset F (Closure rules F) := by
  intro u h S sub _
  exact sub u h

theorem closure_closed {V : Type} (rules : List (Rule V)) (F : Pred V) :
    Closed rules (Closure rules F) := by
  intro r hr pre S sub closed
  exact closed r hr (fun u hu => pre u hu S sub closed)

theorem closure_mono {V : Type} (rules : List (Rule V)) {F G : Pred V}
    (h : Subset F G) : Subset (Closure rules F) (Closure rules G) := by
  intro u hu S hG hc
  exact hu S (fun y hy => hG y (h y hy)) hc

theorem closure_idempotent {V : Type} (rules : List (Rule V)) (F : Pred V) (u : V) :
    Closure rules (Closure rules F) u ↔ Closure rules F u := by
  constructor
  · intro h
    exact h (Closure rules F) (fun _ h => h) (closure_closed rules F)
  · intro h
    exact closure_extensive rules (Closure rules F) u h

def r01 : Rule Nat := ⟨[0,1],2⟩
def F0 : Pred Nat := fun x => x=0
def F1 : Pred Nat := fun x => x=1

theorem emergent_conjunctive_cascade :
    Closure [r01] (Union F0 F1) 2 ∧
      ¬ Closure [r01] F0 2 ∧ ¬ Closure [r01] F1 2 := by
  constructor
  · intro S sub closed
    apply closed r01 (by simp)
    intro u hu
    have hu' : u=0 ∨ u=1 := by simpa [r01] using hu
    exact sub u hu'
  · constructor
    · intro h
      have c : Closed [r01] F0 := by
        intro r hr pre
        have he : r=r01 := by simpa using hr
        subst r
        have h1 := pre 1 (by simp [r01])
        simp [F0] at h1
      have h2 := h F0 (fun _ hx => hx) c
      simp [F0] at h2
    · intro h
      have c : Closed [r01] F1 := by
        intro r hr pre
        have he : r=r01 := by simpa using hr
        subst r
        have h0 := pre 0 (by simp [r01])
        simp [F1] at h0
      have h2 := h F1 (fun _ hx => hx) c
      simp [F1] at h2

end Ailee41E
