/-
  Gas-free judgments over the evaluator, for proofs about tl0 code: an
  expression, call or statement list evaluates to a value and a state when
  some gas makes the evaluator say so (by mono, every larger gas then says
  the same). Compositional rules for the core's constructs, and the memory
  lemmas proofs about loads and stores need.
-/
import Tl0.Determinism

namespace Tl0

/-! Memory -/

theorem decide_and_of {p : Prop} [Decidable p] (b : Bool) (h : p) : (decide p && b) = b := by simp [h]

theorem concat_extract (v : Word) :
    v.extractLsb' 56 8 ++ v.extractLsb' 48 8 ++ v.extractLsb' 40 8 ++ v.extractLsb' 32 8 ++
      v.extractLsb' 24 8 ++ v.extractLsb' 16 8 ++ v.extractLsb' 8 8 ++ v.extractLsb' 0 8 = v := by
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_append, BitVec.getLsbD_extractLsb']
  repeat' split
  all_goals first
    | (rename_i h; simp only [h, decide_true, Bool.true_and]; congr 1; omega)
    | (rw [decide_and_of _ (by omega)]; congr 1; omega)

theorem Mem.read64_write64_same (m : Mem) (a : Nat) (v : Word) : (m.write64 a v).read64 a = v := by
  simp only [Mem.read64, Mem.write64, Mem.set]
  simp
  exact concat_extract v

theorem Mem.read64_write64_far (m : Mem) (a b : Nat) (v : Word) (h : a + 8 ≤ b ∨ b + 8 ≤ a) :
    (m.write64 a v).read64 b = m.read64 b := by
  simp only [Mem.read64, Mem.write64, Mem.set]
  simp (disch := omega) only [if_neg]

/-! Lifting results to more gas -/

theorem R.Ext.ok_eq {α : Type} {r r' : R α} {v : α} {s : State} (h : r.Ext r') (hr : r = .ok v s) :
    r' = .ok v s := by
  rcases h with rfl | ⟨s', rfl⟩
  · exact hr
  · cases hr

theorem evalExpr_le (E : Env) {g g' : Nat} (h : g ≤ g') {e s v s'} (hr : evalExpr E g e s = .ok v s') :
    evalExpr E g' e s = .ok v s' := by
  induction h with
  | refl => exact hr
  | step _ ih => exact R.Ext.ok_eq ((mono E _).1 e s) ih

theorem evalArgs_le (E : Env) {g g' : Nat} (h : g ≤ g') {es s vs s'} (hr : evalArgs E g es s = .ok vs s') :
    evalArgs E g' es s = .ok vs s' := by
  induction h with
  | refl => exact hr
  | step _ ih => exact R.Ext.ok_eq ((mono E _).2.1 es s) ih

theorem callFn_le (E : Env) {g g' : Nat} (h : g ≤ g') {f vs s v s'} (hr : callFn E g f vs s = .ok v s') :
    callFn E g' f vs s = .ok v s' := by
  induction h with
  | refl => exact hr
  | step _ ih => exact R.Ext.ok_eq ((mono E _).2.2.1 f vs s) ih

theorem execStmts_le (E : Env) {g g' : Nat} (h : g ≤ g') {ss s fl s'} (hr : execStmts E g ss s = .ok fl s') :
    execStmts E g' ss s = .ok fl s' := by
  induction h with
  | refl => exact hr
  | step _ ih => exact R.Ext.ok_eq ((mono E _).2.2.2.1 ss s) ih

theorem execStmt_le (E : Env) {g g' : Nat} (h : g ≤ g') {st s fl s'} (hr : execStmt E g st s = .ok fl s') :
    execStmt E g' st s = .ok fl s' := by
  induction h with
  | refl => exact hr
  | step _ ih => exact R.Ext.ok_eq ((mono E _).2.2.2.2.1 st s) ih

/-! Judgments -/

def EvE (E : Env) (e : Expr) (s : State) (v : Word) (s' : State) : Prop := ∃ g, evalExpr E g e s = .ok v s'
def EvA (E : Env) (es : List Expr) (s : State) (vs : List Word) (s' : State) : Prop :=
  ∃ g, evalArgs E g es s = .ok vs s'
def EvC (E : Env) (f : String) (vs : List Word) (s : State) (v : Word) (s' : State) : Prop :=
  ∃ g, callFn E g f vs s = .ok v s'
def EvSs (E : Env) (ss : List Stmt) (s : State) (fl : Flow) (s' : State) : Prop :=
  ∃ g, execStmts E g ss s = .ok fl s'
def EvS (E : Env) (st : Stmt) (s : State) (fl : Flow) (s' : State) : Prop :=
  ∃ g, execStmt E g st s = .ok fl s'

theorem EvE.num {E : Env} {v : Word} {s : State} : EvE E (.num v) s v s := ⟨1, by rw [evalExpr]⟩

theorem EvE.var {E : Env} {x : String} {s : State} {v : Word} (h : lookupLocal s.locals x = some v) :
    EvE E (.var x) s v s := ⟨1, by rw [evalExpr]; simp only [h]⟩

theorem EvE.bin {E : Env} {op : BinOp} {a b : Expr} {s sa sb sr : State} {va vb r : Word}
    (h1 : op ≠ .land) (h2 : op ≠ .lor) (ha : EvE E a s va sa) (hb : EvE E b sa vb sb)
    (hr : binop op va vb sb = .ok r sr) : EvE E (.bin op a b) s r sr := by
  obtain ⟨g1, h1'⟩ := ha
  obtain ⟨g2, h2'⟩ := hb
  refine ⟨max g1 g2 + 1, ?_⟩
  rw [evalExpr, evalExpr_le E (Nat.le_max_left g1 g2) h1', R.bind_ok, evalExpr_le E (Nat.le_max_right g1 g2) h2',
    R.bind_ok, hr] <;> assumption

theorem EvE.intr {E : Env} {i : Intr} {args : List Expr} {s s1 s2 : State} {vs : List Word} {v : Word}
    (ha : EvA E args s vs s1) (hr : intrinsic E i vs s1 = .ok v s2) : EvE E (.intr i args) s v s2 := by
  obtain ⟨g, h⟩ := ha
  exact ⟨g + 1, by rw [evalExpr, h, R.bind_ok, hr]⟩

theorem EvE.call {E : Env} {f : String} {args : List Expr} {s s1 s2 : State} {vs : List Word} {v : Word}
    (ha : EvA E args s vs s1) (hc : EvC E f vs s1 v s2) : EvE E (.call f args) s v s2 := by
  obtain ⟨g1, h1⟩ := ha
  obtain ⟨g2, h2⟩ := hc
  exact ⟨max g1 g2 + 1, by
    rw [evalExpr, evalArgs_le E (Nat.le_max_left g1 g2) h1, R.bind_ok, callFn_le E (Nat.le_max_right g1 g2) h2]⟩

theorem EvA.nil {E : Env} {s : State} : EvA E [] s [] s := ⟨1, by rw [evalArgs]⟩

theorem EvA.cons {E : Env} {e : Expr} {es : List Expr} {s s1 s2 : State} {v : Word} {vs : List Word}
    (h : EvE E e s v s1) (t : EvA E es s1 vs s2) : EvA E (e :: es) s (v :: vs) s2 := by
  obtain ⟨g1, h1⟩ := h
  obtain ⟨g2, h2⟩ := t
  exact ⟨max g1 g2 + 1, by
    rw [evalArgs, evalExpr_le E (Nat.le_max_left g1 g2) h1, R.bind_ok, evalArgs_le E (Nat.le_max_right g1 g2) h2,
      R.bind_ok]⟩

theorem EvC.mk {E : Env} {f : String} {fn : Fn} {vs : List Word} {s s1 : State} {fl : Flow}
    (hf : E.fn? f = some fn) (hn : fn.params.length = vs.length) (hd : s.depth + 1 ≤ maxDepth)
    (hb : EvSs E fn.body { s with locals := (fn.params.zip vs).reverse, depth := s.depth + 1 } fl s1) :
    EvC E f vs s fl.value { s1 with locals := s.locals, depth := s.depth } := by
  obtain ⟨g, h⟩ := hb
  refine ⟨g + 1, ?_⟩
  rw [callFn, hf]
  simp only [hn, ne_eq, not_true_eq_false, ite_false, show ¬ s.depth + 1 > maxDepth by omega, h, R.leave]

theorem EvSs.nil {E : Env} {s : State} : EvSs E [] s .normal s := ⟨1, by rw [execStmts]⟩

theorem EvSs.cons {E : Env} {st : Stmt} {rest : List Stmt} {s s1 s2 : State} {fl : Flow}
    (h : EvS E st s .normal s1) (t : EvSs E rest s1 fl s2) : EvSs E (st :: rest) s fl s2 := by
  obtain ⟨g1, h1⟩ := h
  obtain ⟨g2, h2⟩ := t
  exact ⟨max g1 g2 + 1, by
    rw [execStmts, execStmt_le E (Nat.le_max_left g1 g2) h1, R.bind_ok]
    exact execStmts_le E (Nat.le_max_right g1 g2) h2⟩

theorem EvSs.ret {E : Env} {st : Stmt} {rest : List Stmt} {s s1 : State} {v : Word}
    (h : EvS E st s (.ret v) s1) : EvSs E (st :: rest) s (.ret v) s1 := by
  obtain ⟨g, h⟩ := h
  exact ⟨g + 1, by rw [execStmts, h, R.bind_ok]⟩

theorem EvS.decl {E : Env} {x : String} {e : Expr} {s s1 : State} {v : Word} (h : EvE E e s v s1) :
    EvS E (.decl x e) s .normal { s1 with locals := (x, v) :: s1.locals } := by
  obtain ⟨g, h⟩ := h
  exact ⟨g + 1, by rw [execStmt, h, R.bind_ok]⟩

theorem EvS.assign {E : Env} {x : String} {e : Expr} {s s1 : State} {v : Word} {ls : List (String × Word)}
    (h : EvE E e s v s1) (hl : setLocal s1.locals x v = some ls) :
    EvS E (.assign x e) s .normal { s1 with locals := ls } := by
  obtain ⟨g, h⟩ := h
  exact ⟨g + 1, by rw [execStmt, h, R.bind_ok]; simp only [hl]⟩

theorem EvS.expr {E : Env} {e : Expr} {s s1 : State} {v : Word} (h : EvE E e s v s1) :
    EvS E (.expr e) s .normal s1 := by
  obtain ⟨g, h⟩ := h
  exact ⟨g + 1, by rw [execStmt, h, R.bind_ok]⟩

theorem EvS.ret {E : Env} {e : Expr} {s s1 : State} {v : Word} (h : EvE E e s v s1) :
    EvS E (.ret (some e)) s (.ret v) s1 := by
  obtain ⟨g, h⟩ := h
  exact ⟨g + 1, by rw [execStmt, h, R.bind_ok]⟩

/-! Intrinsics and operators that cannot fail -/

theorem intr_load64 {E : Env} {s : State} {a : Word} (h : E.valid s a.toNat 8 = true) :
    intrinsic E .load64 [a] s = .ok (s.mem.read64 a.toNat) s := by simp only [intrinsic, h, ite_true]

theorem intr_store64 {E : Env} {s : State} {a v : Word} (h : E.valid s a.toNat 8 = true) :
    intrinsic E .store64 [a, v] s = .ok v { s with mem := s.mem.write64 a.toNat v } := by
  simp only [intrinsic, h, ite_true]

theorem intr_wadd {E : Env} {s : State} {a b : Word} : intrinsic E .wadd [a, b] s = .ok (a + b) s := by
  simp only [intrinsic]

theorem binop_add {s : State} {a b : Word} (h : a.toNat + b.toNat < 2 ^ 64) : binop .add a b s = .ok (a + b) s := by
  simp only [binop, h, ite_true]

theorem binop_lt {s : State} {a b : Word} : binop .lt a b s = .ok (bool (a.toNat < b.toNat)) s := rfl
theorem binop_bor {s : State} {a b : Word} : binop .bor a b s = .ok (a ||| b) s := rfl

end Tl0
