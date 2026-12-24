import Std
namespace Ailee41E
abbrev Pred (V : Type) := V → Prop
def Subset {V : Type} (F G : Pred V) : Prop := ∀ u, F u → G u
def Union {V : Type} (F G : Pred V) : Pred V := fun u => F u ∨ G u

/-- CORC Def. 5.2: R u f means u reaches initiating root f
under the reflexive-transitive compromise relation, not availability edges. -/
def Blast {V : Type} (R : V → V → Prop) (F : Pred V) : Pred V :=
  fun u => ∃ f, R u f ∧ F f

theorem blast_extensive {V : Type} {R : V → V → Prop}
    (refl : ∀ u, R u u) (F : Pred V) : Subset F (Blast R F) := by
  intro u hu
  exact ⟨u,refl u,hu⟩

theorem blast_mono {V : Type} {R : V → V → Prop} {F G : Pred V}
    (h : Subset F G) : Subset (Blast R F) (Blast R G) := by
  rintro u ⟨f,hr,hf⟩
  exact ⟨f,hr,h f hf⟩

theorem blast_idempotent {V : Type} {R : V → V → Prop}
    (refl : ∀ u,R u u) (trans : ∀ a b c,R a b → R b c → R a c)
    (F : Pred V) (u : V) : Blast R (Blast R F) u ↔ Blast R F u := by
  constructor
  · rintro ⟨v,hu,⟨f,hv,hf⟩⟩
    exact ⟨f,trans u v f hu hv,hf⟩
  · intro h
    exact ⟨u,refl u,h⟩

theorem blast_union {V : Type} (R : V → V → Prop) (F G : Pred V) (u : V) :
    Blast R (Union F G) u ↔ Union (Blast R F) (Blast R G) u := by
  constructor
  · rintro ⟨f,hr,hf|hg⟩
    · exact Or.inl ⟨f,hr,hf⟩
    · exact Or.inr ⟨f,hr,hg⟩
  · rintro (⟨f,hr,hf⟩|⟨f,hr,hg⟩)
    · exact ⟨f,hr,Or.inl hf⟩
    · exact ⟨f,hr,Or.inr hg⟩

theorem blast_empty {V : Type} (R : V → V → Prop) (u : V) :
    ¬ Blast R (fun _ => False) u := by
  rintro ⟨_,_,h⟩
  exact h

def Additional {V : Type} (A F X : Pred V) : Prop :=
  ∀ x, X x → A x ∧ ¬ F x

def Cut {V : Type} (R : V → V → Prop) (A F T X : Pred V) : Prop :=
  Additional A F X ∧ Subset T (Blast R (Union F X))

def HitsResidual {V : Type} (R : V → V → Prop) (A F T X : Pred V) : Prop :=
  Additional A F X ∧ ∀ u, T u → ¬ Blast R F u →
    ∃ x, X x ∧ R u x ∧ A x ∧ ¬ F x

/-- CORC Theorem 5.11: equality of feasible initiating-root sets. -/
theorem residual_cut_iff_hitting {V : Type} (R : V → V → Prop) (A F T X : Pred V) :
    Cut R A F T X ↔ HitsResidual R A F T X := by
  classical
  constructor
  · rintro ⟨hx,ht⟩
    refine ⟨hx, ?_⟩
    intro u hu hnot
    obtain ⟨f,hr,hf|hf⟩ := ht u hu
    · exact False.elim (hnot ⟨f,hr,hf⟩)
    · exact ⟨f,hf,hr,hx f hf⟩
  · rintro ⟨hx,hh⟩
    refine ⟨hx, ?_⟩
    intro u hu
    by_cases h : Blast R F u
    · obtain ⟨f,hr,hf⟩ := h
      exact ⟨f,hr,Or.inl hf⟩
    · obtain ⟨x,xx,hr,_,_⟩ := hh u hu h
      exact ⟨x,hr,Or.inr xx⟩

/-- Equality of achievable cost spectra, for any cost functional (including
weighted costs), hence identical minimum and infeasibility conventions. -/
theorem residual_cost_spectrum {V Cost : Type} (R : V → V → Prop)
    (A F T : Pred V) (cost : Pred V → Cost) (k : Cost) :
    (∃ X, Cut R A F T X ∧ cost X = k) ↔
      (∃ X, HitsResidual R A F T X ∧ cost X = k) := by
  constructor
  · rintro ⟨X,h,hk⟩
    exact ⟨X,(residual_cut_iff_hitting R A F T X).1 h,hk⟩
  · rintro ⟨X,h,hk⟩
    exact ⟨X,(residual_cut_iff_hitting R A F T X).2 h,hk⟩

def MinimumCost {V : Type} (P : Pred (Pred V)) (cost : Pred V → Nat) (m : Nat) : Prop :=
  (∃ X, P X ∧ cost X=m) ∧ ∀ X, P X → m ≤ cost X

theorem residual_minimum_equiv {V : Type} (R : V → V → Prop) (A F T : Pred V)
    (cost : Pred V → Nat) (m : Nat) :
    MinimumCost (Cut R A F T) cost m ↔ MinimumCost (HitsResidual R A F T) cost m := by
  constructor
  · rintro ⟨⟨X,h,hc⟩,hl⟩
    exact ⟨⟨X,(residual_cut_iff_hitting R A F T X).1 h,hc⟩,
      fun Y hy => hl Y ((residual_cut_iff_hitting R A F T Y).2 hy)⟩
  · rintro ⟨⟨X,h,hc⟩,hl⟩
    exact ⟨⟨X,(residual_cut_iff_hitting R A F T X).2 h,hc⟩,
      fun Y hy => hl Y ((residual_cut_iff_hitting R A F T Y).1 hy)⟩

theorem residual_zero_additions_iff {V : Type} (R : V → V → Prop)
    (A F T : Pred V) :
    Cut R A F T (fun _ => False) ↔ Subset T (Blast R F) := by
  constructor
  · rintro ⟨_,h⟩ u hu
    obtain ⟨f,hr,hf|hf⟩ := h u hu
    · exact ⟨f,hr,hf⟩
    · exact False.elim hf
  · intro h
    refine ⟨fun _ hx => False.elim hx, ?_⟩
    intro u hu
    obtain ⟨f,hr,hf⟩ := h u hu
    exact ⟨f,hr,Or.inl hf⟩

/-- Target-family form of CORC Theorem 5.11. Empty targets are excluded;
an empty family has no feasible cost, matching the +∞ convention. -/
def FamilyCut {V : Type} (R : V → V → Prop) (A F : Pred V)
    (family : Pred (Pred V)) (X : Pred V) : Prop :=
  ∃ T, family T ∧ (∃ u, T u) ∧ Cut R A F T X

def FamilyHits {V : Type} (R : V → V → Prop) (A F : Pred V)
    (family : Pred (Pred V)) (X : Pred V) : Prop :=
  ∃ T, family T ∧ (∃ u, T u) ∧ HitsResidual R A F T X

theorem family_cut_iff_hitting {V : Type} (R : V → V → Prop) (A F : Pred V)
    (family : Pred (Pred V)) (X : Pred V) :
    FamilyCut R A F family X ↔ FamilyHits R A F family X := by
  constructor
  · rintro ⟨T,ht,nonempty,cut⟩
    exact ⟨T,ht,nonempty,(residual_cut_iff_hitting R A F T X).1 cut⟩
  · rintro ⟨T,ht,nonempty,hit⟩
    exact ⟨T,ht,nonempty,(residual_cut_iff_hitting R A F T X).2 hit⟩

theorem family_minimum_equiv {V : Type} (R : V → V → Prop) (A F : Pred V)
    (family : Pred (Pred V)) (cost : Pred V → Nat) (m : Nat) :
    MinimumCost (FamilyCut R A F family) cost m ↔
    MinimumCost (FamilyHits R A F family) cost m := by
  constructor
  · rintro ⟨⟨X,h,hc⟩,hl⟩
    exact ⟨⟨X,(family_cut_iff_hitting R A F family X).1 h,hc⟩,
      fun Y hy => hl Y ((family_cut_iff_hitting R A F family Y).2 hy)⟩
  · rintro ⟨⟨X,h,hc⟩,hl⟩
    exact ⟨⟨X,(family_cut_iff_hitting R A F family X).2 h,hc⟩,
      fun Y hy => hl Y ((family_cut_iff_hitting R A F family Y).1 hy)⟩

theorem family_infeasible_equiv {V : Type} (R : V → V → Prop) (A F : Pred V)
    (family : Pred (Pred V)) :
    (¬ ∃ X, FamilyCut R A F family X) ↔ (¬ ∃ X, FamilyHits R A F family X) := by
  constructor
  · rintro no ⟨X,h⟩
    exact no ⟨X,(family_cut_iff_hitting R A F family X).2 h⟩
  · rintro no ⟨X,h⟩
    exact no ⟨X,(family_cut_iff_hitting R A F family X).1 h⟩

/-- D14: a faithful two-channel joint-outcome counterexample. -/
abbrev Joint := List (Bool × Bool)
def supports (J : Joint) : Bool × Bool × Bool × Bool :=
  (J.any (fun a => a.1), J.any (fun a => !a.1),
   J.any (fun a => a.2), J.any (fun a => !a.2))
def parallelGuarantee (J : Joint) : Bool := J.all (fun a => a.1 || a.2)
def separated : Joint := [(false,true),(true,false)]
def shared : Joint := [(false,false),(true,true)]

theorem d14_equal_marginals_different_joint :
    supports separated = supports shared ∧
      parallelGuarantee separated = true ∧ parallelGuarantee shared = false := by decide

theorem d14_no_marginal_oracle :
    ¬ ∃ f : (Bool × Bool × Bool × Bool) → Bool,
      ∀ J : Joint, J ≠ [] → f (supports J) = parallelGuarantee J := by
  rintro ⟨f,h⟩
  have h1 := h separated (by decide)
  have h2 := h shared (by decide)
  have ⟨hs,ha,hb⟩ := d14_equal_marginals_different_joint
  rw [hs,ha] at h1
  rw [hb] at h2
  exact Bool.noConfusion (h1.symm.trans h2)

end Ailee41E
