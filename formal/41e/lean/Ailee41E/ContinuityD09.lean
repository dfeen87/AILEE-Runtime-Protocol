import Ailee41E.DriftAndBridgeD06D08
import Ailee41E.CertifiedHandoff
import Lean.Elab.Tactic.Omega
namespace Ailee41E

inductive Mode where
  | active | pendingCommit | quarantined | exitPendingPop | handoffReady
  deriving DecidableEq, Repr
inductive GrantStatus where
  | unused | intended | armed | verifiedSuccess | verifiedFailure | terminalHold
  deriving DecidableEq, Repr

/-- Dispatch delta and successful effect-commit delta are distinct.
A contained pre-GO interruption spends the grant with zero dispatch. -/
inductive GrantStep : GrantStatus → GrantStatus → Nat → Nat → Prop
  | consume : GrantStep .unused .intended 0 0
  | arm : GrantStep .intended .armed 1 0
  | success : GrantStep .armed .verifiedSuccess 0 1
  | failure : GrantStep .armed .verifiedFailure 0 0
  | holdPre : GrantStep .intended .terminalHold 0 0
  | holdActive : GrantStep .armed .terminalHold 0 0

theorem grant_spent_monotone {before after : GrantStatus} {d c : Nat}
    (step : GrantStep before after d c) : before ≠ .unused → after ≠ .unused := by
  cases step <;> simp

theorem grant_terminal_final {before after : GrantStatus} {d c : Nat}
    (step : GrantStep before after d c) : before = .terminalHold → after = .terminalHold := by
  cases step <;> simp

def CountInvariant (status : GrantStatus) (dispatches commits : Nat) : Prop :=
  dispatches ≤ 1 ∧ commits ≤ 1 ∧ commits ≤ dispatches ∧
  ((status=.unused ∨ status=.intended) → dispatches=0) ∧
  ((status=.armed ∨ status=.verifiedSuccess ∨ status=.verifiedFailure) → dispatches=1) ∧
  (status≠.verifiedSuccess → commits=0) ∧ (status=.verifiedSuccess → commits=1)

theorem grant_counts_preserved {before after : GrantStatus} {d c n m : Nat}
    (h : GrantStep before after d c) (hi : CountInvariant before n m) :
    CountInvariant after (n+d) (m+c) := by
  cases h <;> simp [CountInvariant] at hi ⊢ <;> omega

inductive LogEvent where
  | grant (id : Nat) (status : GrantStatus)
  | beginPublication | commitPublication | quarantine | crash
  | exitAuthorization | replacementPop | epochActivation
  deriving DecidableEq, Repr

structure State where
  mode : Mode
  epoch : Nat
  activeKey : Nat
  recoveryKey : Nat
  retiredKeys : List Nat
  pendingKey : Option Nat
  everQuarantined : Bool
  log : List LogEvent
  status : Nat → GrantStatus
  grantEpoch : Nat → Option Nat
  dispatches : Nat → Nat
  commits : Nat → Nat

/-- Explicit *model* obligations, not axioms establishing POSIX implementation
correspondence. A concrete refinement must discharge each independently. -/
structure Persistence where
  atomicConsume : Prop
  spentIntentDurableBeforeSpawn : Prop
  armedDurableBeforeGo : Prop
  resultDurableBeforeReceipt : Prop
  atomicRenameAndDirectorySync : Prop
  monotonicRecovery : Prop
  oldSafe : State → Prop
  compatible : State → Nat → Prop
  representation : Nat → Nat
  viable : Nat → Prop
  causalAccess : State → Nat → Prop
  recoveryAuthorized : State → Nat → Prop
  replacementPop : State → Nat → Prop
  publicationVerified : State → Prop
  effectEligible : State → Nat → Prop

def Persistence.Holds (p : Persistence) : Prop :=
  p.atomicConsume ∧ p.spentIntentDurableBeforeSpawn ∧ p.armedDurableBeforeGo ∧
  p.resultDurableBeforeReceipt ∧ p.atomicRenameAndDirectorySync ∧ p.monotonicRecovery

def initial : State :=
  ⟨.active,7,1,2,[],none,false,[],fun _=>.unused,fun _=>none,fun _=>0,fun _=>0⟩

def Spent (s : State) (g : Nat) : Prop := s.status g ≠ .unused
def PublicationBlocked (s : State) : Prop := s.mode ≠ .active
def FreshKey (s : State) (key : Nat) : Prop :=
  key ≠ s.activeKey ∧ key ≠ s.recoveryKey ∧ key ∉ s.retiredKeys

def updateGrant (s : State) (g : Nat) (after : GrantStatus) (d c : Nat) : State :=
  {s with status := fun x => if x=g then after else s.status x
          grantEpoch := fun x => if x=g ∧ after=.intended then some s.epoch else s.grantEpoch x
          dispatches := fun x => if x=g then s.dispatches x+d else s.dispatches x
          commits := fun x => if x=g then s.commits x+c else s.commits x
          log := s.log ++ [.grant g after]}

structure EffectContext where
  now : Nat
  deadline : Nat
  checkedEpoch : Nat
  eligibleAtEffect : Prop
  bridge : BridgeEvidence

def GrantGuard (p : Persistence) (s : State) (g : Nat) (a : GrantStatus) (o : EffectContext) : Prop :=
  ((a=.intended ∨ a=.armed ∨ a=.verifiedSuccess) →
    s.mode=.active ∧ AuthorizedAt o.now o.deadline o.checkedEpoch s.epoch (o.eligibleAtEffect ∧ p.effectEligible s g)) ∧
  ((a=.armed ∨ a=.verifiedSuccess) → s.grantEpoch g=some s.epoch) ∧
  (a=.verifiedSuccess → Promote o.bridge)

/-- The replacement key is the exact unique reachable representation in the
fixed environmental compatibility model, not a per-transition arbitrary fact. -/
def ReadyFor (p : Persistence) (s : State) (key : Nat) : Prop :=
  p.oldSafe s ∧ (∃ i, p.compatible s i) ∧
    (∀ i, p.compatible s i → p.representation i=key ∧ p.viable i) ∧
    p.causalAccess s key

theorem ready_for_certified {p : Persistence} {s : State} {key : Nat}
    (h : ReadyFor p s key) :
    CertifiedHandoff p.oldSafe p.compatible p.representation p.viable p.causalAccess s :=
  ⟨h.1,key,h.2.1,h.2.2.1,h.2.2.2⟩

/-- No grant transition can revive any final state; runtime transitions never
alter the grant map. Cryptographic and filesystem conditions are hypotheses. -/
inductive Step (p : Persistence) : State → State → Prop
  | grant (s : State) (g : Nat) (a : GrantStatus) (d c : Nat) (obs : EffectContext)
      (h : GrantStep (s.status g) a d c) (guard : GrantGuard p s g a obs)
      (durable : p.Holds) :
      Step p s (updateGrant s g a d c)
  | beginPublish (s : State) (active : s.mode=.active) (durable : p.Holds) :
      Step p s {s with mode:=.pendingCommit,log:=s.log++[.beginPublication]}
  | publish (s : State) (pending : s.mode=.pendingCommit) (hv : p.publicationVerified s)
      (durable : p.Holds) :
      Step p s {s with mode:=.active,log:=s.log++[.commitPublication]}
  | quarantine (s : State) (durable : p.Holds) :
      Step p s {s with mode:=.quarantined,pendingKey:=none,everQuarantined:=true,log:=s.log++[.quarantine]}
  | crash (s : State) (durable : p.Holds) :
      Step p s {s with mode:=.quarantined,pendingKey:=none,everQuarantined:=true,log:=s.log++[.crash]}
  | exitAuth (s : State) (key : Nat) (held : s.mode=.quarantined)
      (fresh : FreshKey s key) (auth : p.recoveryAuthorized s key) (durable : p.Holds) :
      Step p s {s with mode:=.exitPendingPop,pendingKey:=some key,log:=s.log++[.exitAuthorization]}
  | pop (s : State) (key : Nat) (pending : s.mode=.exitPendingPop)
      (bound : s.pendingKey=some key) (fresh : FreshKey s key)
      (popValid : p.replacementPop s key) (durable : p.Holds) :
      Step p s {s with mode:=.handoffReady,log:=s.log++[.replacementPop]}
  | rotate (s : State) (key : Nat) (ready : s.mode=.handoffReady)
      (bound : s.pendingKey=some key) (fresh : FreshKey s key) (cert : ReadyFor p s key) (durable : p.Holds) :
      Step p s {s with mode:=.active,epoch:=s.epoch+1,activeKey:=key,retiredKeys:=s.activeKey::s.retiredKeys,pendingKey:=none,log:=s.log++[.epochActivation]}

theorem spent_mono {p : Persistence} {s t : State} (h : Step p s t) (g : Nat) :
    Spent s g → Spent t g := by
  intro old
  cases h <;> try exact old
  case grant id a d c obs h guard durable =>
    unfold Spent at *
    by_cases eq : g=id
    · subst g
      simpa [updateGrant] using grant_spent_monotone h old
    · simpa [updateGrant,eq] using old

theorem terminal_hold_final {p : Persistence} {s t : State} (h : Step p s t) (g : Nat) :
    s.status g=.terminalHold → t.status g=.terminalHold := by
  intro old
  cases h <;> try exact old
  case grant id a d c obs h guard durable =>
    by_cases eq : g=id
    · subst g
      simpa [updateGrant] using grant_terminal_final h old
    · simpa [updateGrant,eq] using old

def StateCountsOK (s : State) : Prop := ∀ g, CountInvariant (s.status g) (s.dispatches g) (s.commits g)

theorem counts_init : StateCountsOK initial := by
  intro g
  simp [initial,CountInvariant]

theorem counts_step {p : Persistence} {s t : State} (h : Step p s t)
    (ok : StateCountsOK s) : StateCountsOK t := by
  intro g
  cases h <;> try exact ok g
  case grant id a d c obs h guard durable =>
    by_cases eq : g=id
    · subst g
      simpa [updateGrant] using grant_counts_preserved h (ok id)
    · simpa [updateGrant,eq] using ok g

inductive Reachable (p : Persistence) : State → Prop
  | init : Reachable p initial
  | step {s t} : Reachable p s → Step p s t → Reachable p t

theorem reachable_counts {p : Persistence} {s : State} (h : Reachable p s) :
    StateCountsOK s := by
  induction h with
  | init => exact counts_init
  | step _ st ih => exact counts_step st ih

/-- D09: every reachable grant has at most one authorized local dispatch
and at most one successful abstract effect commit. -/
theorem reachable_single_use {p : Persistence} {s : State} (h : Reachable p s) (g : Nat) :
    s.dispatches g ≤ 1 ∧ s.commits g ≤ 1 := by
  have hc := reachable_counts h g
  exact ⟨hc.1,hc.2.1⟩

theorem log_prefix_mono {p : Persistence} {s t : State} (h : Step p s t) :
    ∃ suffix, t.log=s.log++suffix := by
  cases h
  · exact ⟨[_],rfl⟩
  · exact ⟨[_],rfl⟩
  · exact ⟨[_],rfl⟩
  · exact ⟨[_],rfl⟩
  · exact ⟨[_],rfl⟩
  · exact ⟨[_],rfl⟩
  · exact ⟨[_],rfl⟩
  · exact ⟨[_],rfl⟩

theorem first_passage_mono {p : Persistence} {s t : State} (h : Step p s t) :
    s.everQuarantined=true → t.everQuarantined=true := by
  intro old
  cases h <;> simp [updateGrant,old]

theorem epoch_mono {p : Persistence} {s t : State} (h : Step p s t) :
    s.epoch ≤ t.epoch := by
  cases h <;> simp [updateGrant]

theorem retired_mono {p : Persistence} {s t : State} (h : Step p s t) (k : Nat) :
    k ∈ s.retiredKeys → k ∈ t.retiredKeys := by
  intro old
  cases h <;> try exact old
  exact List.mem_cons_of_mem _ old

theorem rotation_certified {p : Persistence} {s t : State} (h : Step p s t)
    (changed : s.epoch<t.epoch) :
    s.mode=.handoffReady ∧ t.mode=.active ∧ t.epoch=s.epoch+1 ∧
      s.activeKey ∈ t.retiredKeys ∧ FreshKey s t.activeKey ∧
      ReadyFor p s t.activeKey := by
  cases h <;> try (simp [updateGrant] at changed)
  case rotate key ready bound fresh cert durable =>
    exact ⟨ready,rfl,rfl,by simp,fresh,cert⟩

theorem key_separation_step {p : Persistence} {s t : State} (h : Step p s t)
    (hs : s.activeKey≠s.recoveryKey ∧ s.activeKey ∉ s.retiredKeys) :
    t.activeKey≠t.recoveryKey ∧ t.activeKey ∉ t.retiredKeys := by
  cases h <;> try exact hs
  case rotate key ready bound fresh cert durable =>
    exact ⟨fresh.2.1,by simp [fresh.1,fresh.2.2]⟩

theorem crash_preserves_authority (p : Persistence) (s : State) (h : p.Holds) :
    ∃ t, Step p s t ∧ PublicationBlocked t ∧
      t.everQuarantined=true ∧ (∀ g, t.status g=s.status g ∧
        t.commits g=s.commits g ∧ t.dispatches g=s.dispatches g) := by
  exact ⟨_, Step.crash s h, by simp [PublicationBlocked],rfl,fun _ => ⟨rfl,rfl,rfl⟩⟩

/-- Explicit non-vacuity witness: a valid abstract environment admits a crash
and a later certified rotation, without restoring grants or history. -/
def modelPersistence : Persistence :=
  { atomicConsume:=True,spentIntentDurableBeforeSpawn:=True,armedDurableBeforeGo:=True,
    resultDurableBeforeReceipt:=True,atomicRenameAndDirectorySync:=True,monotonicRecovery:=True,
    oldSafe:=fun _=>True,compatible:=fun _ i=>i=3,representation:=id,viable:=fun _=>True,
    causalAccess:=fun _ _=>True,recoveryAuthorized:=fun _ _=>True,replacementPop:=fun _ _=>True,
    publicationVerified:=fun _=>True,effectEligible:=fun _ _=>True }

theorem model_persistence_holds : modelPersistence.Holds := by trivial

theorem reachable_quarantine_exists : ∃ s, Reachable modelPersistence s ∧ s.mode=.quarantined := by
  exact ⟨_, Reachable.step Reachable.init (Step.crash initial model_persistence_holds),rfl⟩

theorem quarantine_no_direct_activation {p : Persistence} {s t : State}
    (h : Step p s t) (held : s.mode=.quarantined) :
    t.mode=.quarantined ∨ t.mode=.exitPendingPop := by
  cases h <;> simp_all [updateGrant]

theorem successful_effect_guard {p : Persistence} (s : State) (g : Nat) (obs : EffectContext)
    (h : GrantGuard p s g .verifiedSuccess obs) :
    s.mode=.active ∧ obs.now<obs.deadline ∧ obs.checkedEpoch=s.epoch ∧
    s.grantEpoch g=some s.epoch ∧ Promote obs.bridge := by
  have ha := h.1 (Or.inr (Or.inr rfl))
  exact ⟨ha.1,ha.2.1,ha.2.2.1,h.2.1 (Or.inr rfl),h.2.2 rfl⟩

inductive Steps (p : Persistence) : State → State → Prop
  | refl (s : State) : Steps p s s
  | append {s t u} : Steps p s t → Step p t u → Steps p s u

theorem spent_history {p : Persistence} {s t : State} (h : Steps p s t) (g : Nat)
    (old : Spent s g) : Spent t g := by
  induction h with
  | refl => exact old
  | append _ st ih => exact spent_mono st g ih

theorem terminal_hold_history {p : Persistence} {s t : State} (h : Steps p s t) (g : Nat)
    (old : s.status g=.terminalHold) : t.status g=.terminalHold := by
  induction h with
  | refl => exact old
  | append _ st ih => exact terminal_hold_final st g ih

theorem history_log_prefix {p : Persistence} {s t : State} (h : Steps p s t) :
    ∃ tail, t.log=s.log++tail := by
  induction h with
  | refl => exact ⟨[],by simp⟩
  | append _ st ih =>
      obtain ⟨a,ha⟩ := ih
      obtain ⟨b,hb⟩ := log_prefix_mono st
      exact ⟨a++b,by rw [hb,ha,List.append_assoc]⟩

theorem history_first_passage {p : Persistence} {s t : State} (h : Steps p s t)
    (old : s.everQuarantined=true) : t.everQuarantined=true := by
  induction h with
  | refl => exact old
  | append _ st ih => exact first_passage_mono st ih

theorem grant_delta_requires_active {before after : GrantStatus} {d c : Nat}
    (h : GrantStep before after d c) :
    d≠0 ∨ c≠0 → after=.armed ∨ after=.verifiedSuccess := by
  cases h <;> simp

theorem no_dispatch_or_commit_while_blocked {p : Persistence} {s t : State}
    (h : Step p s t) (blocked : PublicationBlocked s) (g : Nat) :
    t.dispatches g=s.dispatches g ∧ t.commits g=s.commits g := by
  cases h <;> try exact ⟨rfl,rfl⟩
  case grant id a d c obs trans guard durable =>
    have zero : ¬ (d≠0 ∨ c≠0) := by
      intro change
      exact blocked ((guard.1 (Or.inr (grant_delta_requires_active trans change))).1)
    have hd : d=0 := by
      by_cases hn : d=0
      · exact hn
      · exact False.elim (zero (Or.inl hn))
    have hc : c=0 := by
      by_cases hn : c=0
      · exact hn
      · exact False.elim (zero (Or.inr hn))
    simp [updateGrant,hd,hc]

def goodContext : EffectContext :=
  ⟨1,10,7,True,⟨true,true,true,true,true,true⟩⟩
def spent1 : State := updateGrant initial 5 .intended 0 0
def armed1 : State := updateGrant spent1 5 .armed 1 0
def held1 : State := updateGrant armed1 5 .terminalHold 0 0
def q1 : State := {held1 with mode:=.quarantined,pendingKey:=none,everQuarantined:=true,log:=held1.log++[.crash]}
def exit1 : State := {q1 with mode:=.exitPendingPop,pendingKey:=some 3,log:=q1.log++[.exitAuthorization]}
def pop1 : State := {exit1 with mode:=.handoffReady,log:=exit1.log++[.replacementPop]}
def rotated1 : State := {pop1 with mode:=.active,epoch:=pop1.epoch+1,activeKey:=3,retiredKeys:=pop1.activeKey::pop1.retiredKeys,pendingKey:=none,log:=pop1.log++[.epochActivation]}

theorem model_concrete_recovery_trace :
    Reachable modelPersistence rotated1 ∧
    rotated1.mode=.active ∧ rotated1.epoch=8 ∧ rotated1.status 5=.terminalHold ∧
    rotated1.dispatches 5=1 ∧ rotated1.commits 5=0 ∧ rotated1.everQuarantined=true := by
  have h1 : Step modelPersistence initial spent1 := Step.grant initial 5 .intended 0 0 goodContext
    GrantStep.consume (by simp [GrantGuard,AuthorizedAt,goodContext,modelPersistence,initial]) model_persistence_holds
  have h2 : Step modelPersistence spent1 armed1 := Step.grant spent1 5 .armed 1 0 goodContext
    GrantStep.arm (by simp [GrantGuard,AuthorizedAt,goodContext,modelPersistence,spent1,updateGrant,initial]) model_persistence_holds
  have h3 : Step modelPersistence armed1 held1 := Step.grant armed1 5 .terminalHold 0 0 goodContext
    GrantStep.holdActive (by simp [GrantGuard]) model_persistence_holds
  have h4 : Step modelPersistence held1 q1 := Step.crash held1 model_persistence_holds
  have h5 : Step modelPersistence q1 exit1 := Step.exitAuth q1 3 rfl
    (by simp [FreshKey,q1,held1,armed1,spent1,updateGrant,initial]) trivial model_persistence_holds
  have h6 : Step modelPersistence exit1 pop1 := Step.pop exit1 3 rfl rfl
    (by simp [FreshKey,exit1,q1,held1,armed1,spent1,updateGrant,initial]) trivial model_persistence_holds
  have hr : ReadyFor modelPersistence pop1 3 := by
    simp [ReadyFor,modelPersistence]
  have h7 : Step modelPersistence pop1 rotated1 := Step.rotate pop1 3 rfl rfl
    (by simp [FreshKey,pop1,exit1,q1,held1,armed1,spent1,updateGrant,initial]) hr model_persistence_holds
  exact ⟨Reachable.step (Reachable.step (Reachable.step (Reachable.step
    (Reachable.step (Reachable.step (Reachable.step Reachable.init h1) h2) h3) h4) h5) h6) h7,
    rfl,rfl,rfl,rfl,rfl,rfl⟩

end Ailee41E
