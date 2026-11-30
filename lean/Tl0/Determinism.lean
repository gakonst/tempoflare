/-
  Determinism of tl0's core semantics, independent of the evaluator's gas:
  more gas never changes a result that did not run out (mono), so a run
  that ends without .gas ends the same way at every larger gas, and the
  gas-free relation Terminates is a partial function (deterministic).
-/
import Tl0.Semantics

namespace Tl0

/-- r' extends r: r ran out of gas, or both are the same result. -/
def R.Ext {α : Type} (r r' : R α) : Prop := r = r' ∨ ∃ s, r = .halt .gas s

theorem R.Ext.refl {α : Type} (r : R α) : r.Ext r := Or.inl rfl

theorem R.Ext.gas {α : Type} (s : State) (r : R α) : (R.halt .gas s).Ext r := Or.inr ⟨s, rfl⟩

theorem R.Ext.bind {α β : Type} {r r' : R α} {f f' : α → State → R β}
    (h : r.Ext r') (hf : ∀ a s, (f a s).Ext (f' a s)) : (r.bind f).Ext (r'.bind f') := by
  rcases h with rfl | ⟨s, rfl⟩
  · cases r with
    | ok a s => exact hf a s
    | halt h s => exact R.Ext.refl _
  · exact R.Ext.gas s _

theorem R.Ext.scope {r r' : R Flow} (n : Nat) (h : r.Ext r') : (r.scope n).Ext (r'.scope n) := by
  rcases h with rfl | ⟨s, rfl⟩
  · exact R.Ext.refl _
  · exact R.Ext.gas s _

theorem R.Ext.leave {r r' : R Flow} (s0 : State) (h : r.Ext r') : (r.leave s0).Ext (r'.leave s0) := by
  rcases h with rfl | ⟨s, rfl⟩
  · exact R.Ext.refl _
  · exact R.Ext.gas s _

theorem R.Ext.ite {α : Type} {c : Prop} [Decidable c] {a a' b b' : R α}
    (h1 : c → a.Ext a') (h2 : ¬c → b.Ext b') : (if c then a else b).Ext (if c then a' else b') := by
  by_cases hc : c
  · simp only [hc, ite_true]; exact h1 hc
  · simp only [hc, ite_false]; exact h2 hc

theorem R.Ext.trans {α : Type} {a b c : R α} (h1 : a.Ext b) (h2 : b.Ext c) : a.Ext c := by
  rcases h1 with rfl | ⟨s, rfl⟩
  · exact h2
  · exact R.Ext.gas s _

/-- One more unit of gas extends every result. -/
theorem mono (E : Env) : ∀ g : Nat,
    (∀ e s, (evalExpr E g e s).Ext (evalExpr E (g + 1) e s)) ∧
    (∀ es s, (evalArgs E g es s).Ext (evalArgs E (g + 1) es s)) ∧
    (∀ f vs s, (callFn E g f vs s).Ext (callFn E (g + 1) f vs s)) ∧
    (∀ ss s, (execStmts E g ss s).Ext (execStmts E (g + 1) ss s)) ∧
    (∀ st s, (execStmt E g st s).Ext (execStmt E (g + 1) st s)) ∧
    (∀ c k b s, (execWhile E g c k b s).Ext (execWhile E (g + 1) c k b s)) := by
  intro g
  induction g with
  | zero =>
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩ <;> intros <;>
      first
      | (rw [evalExpr]; exact R.Ext.gas _ _)
      | (rw [evalArgs]; exact R.Ext.gas _ _)
      | (rw [callFn]; exact R.Ext.gas _ _)
      | (rw [execStmts]; exact R.Ext.gas _ _)
      | (rw [execStmt]; exact R.Ext.gas _ _)
      | (rw [execWhile]; exact R.Ext.gas _ _)
  | succ g ih =>
    obtain ⟨ihE, ihA, ihC, ihSs, ihS, ihW⟩ := ih
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
    · intro e s
      cases e with
      | num v => exact R.Ext.refl _
      | var x => exact R.Ext.refl _
      | index a i =>
        rw [evalExpr, evalExpr]
        exact R.Ext.bind (ihE _ _) fun _ _ => R.Ext.refl _
      | bin op a b =>
        cases op <;> rw [evalExpr, evalExpr] <;>
          first
          | (intro h; cases h)
          | exact R.Ext.bind (ihE _ _) fun _ _ => R.Ext.bind (ihE _ _) fun _ _ => R.Ext.refl _
          | exact R.Ext.bind (ihE _ _) fun _ _ =>
              R.Ext.ite (fun _ => R.Ext.refl _) (fun _ => R.Ext.bind (ihE _ _) fun _ _ => R.Ext.refl _)
      | lnot a =>
        rw [evalExpr, evalExpr]
        exact R.Ext.bind (ihE _ _) fun _ _ => R.Ext.refl _
      | call f args =>
        rw [evalExpr, evalExpr]
        exact R.Ext.bind (ihA _ _) fun _ _ => ihC _ _ _
      | intr i args =>
        rw [evalExpr, evalExpr]
        exact R.Ext.bind (ihA _ _) fun _ _ => R.Ext.refl _
      | write fd b o l =>
        rw [evalExpr, evalExpr]
        exact R.Ext.bind (ihA _ _) fun _ _ => R.Ext.refl _
      | addr a => exact R.Ext.refl _
    · intro es s
      cases es with
      | nil => rw [evalArgs, evalArgs]; exact R.Ext.refl _
      | cons e es =>
        rw [evalArgs, evalArgs]
        exact R.Ext.bind (ihE _ _) fun _ _ => R.Ext.bind (ihA _ _) fun _ _ => R.Ext.refl _
    · intro f vs s
      rw [callFn, callFn]
      split
      · exact R.Ext.refl _
      · exact R.Ext.ite (fun _ => R.Ext.refl _) fun _ =>
          R.Ext.ite (fun _ => R.Ext.refl _) fun _ => R.Ext.leave _ (ihSs _ _)
    · intro ss s
      cases ss with
      | nil => rw [execStmts, execStmts]; exact R.Ext.refl _
      | cons st rest =>
        rw [execStmts, execStmts]
        refine R.Ext.bind (ihS _ _) fun fl _ => ?_
        cases fl <;> first | exact ihSs _ _ | exact R.Ext.refl _
    · intro st s
      cases st with
      | decl x e => rw [execStmt, execStmt]; exact R.Ext.bind (ihE _ _) fun _ _ => R.Ext.refl _
      | assign x e => rw [execStmt, execStmt]; exact R.Ext.bind (ihE _ _) fun _ _ => R.Ext.refl _
      | store a i e =>
        rw [execStmt, execStmt]
        refine R.Ext.bind (ihE _ _) fun _ _ => ?_
        split
        · exact R.Ext.ite (fun _ => R.Ext.bind (ihE _ _) fun _ _ => R.Ext.refl _) fun _ => R.Ext.refl _
        · exact R.Ext.refl _
      | expr e => rw [execStmt, execStmt]; exact R.Ext.bind (ihE _ _) fun _ _ => R.Ext.refl _
      | ite c t f =>
        rw [execStmt, execStmt]
        exact R.Ext.bind (ihE _ _) fun _ _ =>
          R.Ext.ite (fun _ => R.Ext.scope _ (ihSs _ _)) fun _ => R.Ext.scope _ (ihSs _ _)
      | «while» c n b => rw [execStmt, execStmt]; exact ihW _ _ _ _
      | ret e =>
        cases e with
        | none => rw [execStmt, execStmt]; exact R.Ext.refl _
        | some e => rw [execStmt, execStmt]; exact R.Ext.bind (ihE _ _) fun _ _ => R.Ext.refl _
      | brk => rw [execStmt, execStmt]; exact R.Ext.refl _
      | cont => rw [execStmt, execStmt]; exact R.Ext.refl _
    · intro c k b s
      rw [execWhile, execWhile]
      refine R.Ext.bind (ihE _ _) fun _ _ => R.Ext.ite (fun _ => R.Ext.refl _) fun _ => ?_
      cases k with
      | zero => exact R.Ext.refl _
      | succ k =>
        refine R.Ext.bind (R.Ext.scope _ (ihSs _ _)) fun fl _ => ?_
        cases fl <;> first | exact ihW _ _ _ _ | exact R.Ext.refl _

theorem callFn_mono_le (E : Env) {g g' : Nat} (h : g ≤ g') (f : String) (vs : List Word) (s : State) :
    (callFn E g f vs s).Ext (callFn E g' f vs s) := by
  induction h with
  | refl => exact R.Ext.refl _
  | step _ ih => exact R.Ext.trans ih ((mono E _).2.2.1 f vs s)

theorem runWith_mono (E : Env) {g g' : Nat} (h : g ≤ g') (s : State)
    (hg : (runWith E g s).halt ≠ .gas) : runWith E g' s = runWith E g s := by
  have hx := callFn_mono_le E h "main" [] s
  unfold runWith at hg ⊢
  rcases hx with hx | ⟨s', hx⟩
  · rw [hx]
  · rw [hx] at hg; exact absurd rfl hg

/-- The gas-free semantics: a run ends with o for some gas, without running out. -/
def Terminates (E : Env) (s : State) (o : Outcome) : Prop :=
  ∃ g, runWith E g s = o ∧ o.halt ≠ .gas

/-- Determinism: a program from a state has at most one outcome. -/
theorem deterministic (E : Env) (s : State) (o₁ o₂ : Outcome)
    (h₁ : Terminates E s o₁) (h₂ : Terminates E s o₂) : o₁ = o₂ := by
  obtain ⟨g₁, r₁, n₁⟩ := h₁
  obtain ⟨g₂, r₂, n₂⟩ := h₂
  subst r₁ r₂
  rcases Nat.le_total g₁ g₂ with h | h
  · exact (runWith_mono E h s n₁).symm
  · exact runWith_mono E h s n₂

end Tl0
