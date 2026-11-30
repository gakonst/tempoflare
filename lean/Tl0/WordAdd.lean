/-
  A demonstration proof against the semantics: exec/word.tl's w_add_c_s
  (d = a + b mod 2^256, returning the carry out), as tl0c compiles it and
  the parser reads it (Tl0/WordAddAst.lean), computes the 256-bit sum: for
  32-byte words a, b, d in the arena (d may alias a or b), the call ends
  normally, d's four limbs hold (a + b) mod 2^256, the value is the carry
  (a + b) / 2^256, and the caller's locals, depth and events are untouched.
-/
import Tl0.Logic
import Tl0.WordAddAst

namespace Tl0.Examples
open Tl0

/-- The program's environment (Env.ofProgram wordAdd: no globals). -/
def E0 : Env := { fns := wordAdd.fns, globals := [], dataEnd := dataBase }

theorem E0_eq : E0 = Env.ofProgram wordAdd := rfl

/-- The 256-bit number of the four little-endian limbs at p. -/
def val (m : Mem) (p : Nat) : Nat :=
  (m.read64 p).toNat + 2 ^ 64 * (m.read64 (p + 8)).toNat + 2 ^ 128 * (m.read64 (p + 16)).toNat +
    2 ^ 192 * (m.read64 (p + 24)).toNat

theorem valid_of {st : State} {x : Nat} (h0 : st.arenaCur ≠ 0) (h1 : E0.arenaBase ≤ x)
    (h2 : x + 8 ≤ st.arenaCur) : E0.valid st x 8 = true := by
  simp [Env.valid, h0, h1, h2]

theorem toNat_add_k (p : Word) (k : Nat) (hk : k < 2 ^ 64) (h : p.toNat + k < 2 ^ 64) :
    (p + BitVec.ofNat 64 k).toNat = p.toNat + k := by
  rw [BitVec.toNat_add, BitVec.toNat_ofNat, Nat.mod_eq_of_lt hk, Nat.mod_eq_of_lt h]

/-! The limb arithmetic: four 64-bit adds with carries are one 256-bit add. -/

theorem toNat_bool (p : Bool) : (bool p).toNat = if p then 1 else 0 := by cases p <;> rfl
theorem bool_or (p q : Bool) : bool p ||| bool q = bool (p || q) := by cases p <;> cases q <;> rfl
theorem add_chain (a0 a1 a2 a3 b0 b1 b2 b3 : Word) :
    let r0 := a0 + b0
    let c0 := bool (decide (r0.toNat < a0.toNat))
    let s1 := a1 + b1
    let r1 := s1 + c0
    let c1 := bool (decide (s1.toNat < a1.toNat)) ||| bool (decide (r1.toNat < s1.toNat))
    let s2 := a2 + b2
    let r2 := s2 + c1
    let c2 := bool (decide (s2.toNat < a2.toNat)) ||| bool (decide (r2.toNat < s2.toNat))
    let s3 := a3 + b3
    let r3 := s3 + c2
    let c3 := bool (decide (s3.toNat < a3.toNat)) ||| bool (decide (r3.toNat < s3.toNat))
    let A := a0.toNat + 2 ^ 64 * a1.toNat + 2 ^ 128 * a2.toNat + 2 ^ 192 * a3.toNat
    let B := b0.toNat + 2 ^ 64 * b1.toNat + 2 ^ 128 * b2.toNat + 2 ^ 192 * b3.toNat
    r0.toNat + 2 ^ 64 * r1.toNat + 2 ^ 128 * r2.toNat + 2 ^ 192 * r3.toNat = (A + B) % 2 ^ 256 ∧
      c3.toNat = (A + B) / 2 ^ 256 := by
  intro r0 c0 s1 r1 c1 s2 r2 c2 s3 r3 c3 A B
  simp only [r0, c0, s1, r1, c1, s2, r2, c2, s3, r3, c3, A, B, bool_or, toNat_bool, BitVec.toNat_add]
  have := a0.isLt; have := a1.isLt; have := a2.isLt; have := a3.isLt
  have := b0.isLt; have := b1.isLt; have := b2.isLt; have := b3.isLt
  simp only [Bool.or_eq_true, decide_eq_true_eq]
  repeat' split
  all_goals omega

syntax "ev_step" : tactic
macro_rules
  | `(tactic| ev_step) => `(tactic| first
    | dsimp only [List.zip_cons_cons, List.zip_nil_left, List.zip_nil_right, List.reverse_cons, List.reverse_nil,
        List.nil_append, List.cons_append]
    | exact EvSs.nil
    | (apply EvSs.ret; apply EvS.ret)
    | apply EvSs.cons
    | apply EvS.decl
    | apply EvS.expr
    | apply EvS.assign
    | exact EvE.num
    | (apply EvE.var; rfl)
    | apply EvE.bin (by decide) (by decide)
    | apply EvE.intr
    | apply EvE.call
    | exact EvA.nil
    | apply EvA.cons
    | apply EvC.mk
    | exact intr_wadd
    | exact binop_lt
    | exact binop_bor
    | (apply binop_add; simp only [BitVec.toNat_ofNat, Nat.reducePow, Nat.reduceMod]; omega)
    | (apply intr_load64; apply valid_of <;> ((try dsimp only); first | assumption | omega))
    | (apply intr_store64; apply valid_of <;> ((try dsimp only); first | assumption | omega))
    | (show _ = _; rfl)
    | (show _ ≤ _; first | omega | ((try dsimp only); omega))
    | fail "ev: no rule applies")

/-- Applies the judgments' rules to the first goal until none applies: left to
right, depth first, without backtracking, so each intermediate state is known
before the next statement needs it. -/
syntax "ev" : tactic
macro_rules
  | `(tactic| ev) => `(tactic| repeat ev_step)

set_option maxHeartbeats 1000000 in
set_option maxRecDepth 100000 in
theorem w_add_c_s_runs (s : State) (d a b : Word)
    (hc : s.arenaCur ≠ 0) (hcur : s.arenaCur ≤ 2 ^ 64)
    (ha1 : E0.arenaBase ≤ a.toNat) (ha2 : a.toNat + 32 ≤ s.arenaCur)
    (hb1 : E0.arenaBase ≤ b.toNat) (hb2 : b.toNat + 32 ≤ s.arenaCur)
    (hd1 : E0.arenaBase ≤ d.toNat) (hd2 : d.toNat + 32 ≤ s.arenaCur)
    (hdep : s.depth + 3 ≤ maxDepth) :
    ∃ c s', EvC E0 "w_add_c_s" [d, a, b] s c s' := by
  have ta8 := toNat_add_k a 8 (by omega) (by omega)
  have ta16 := toNat_add_k a 16 (by omega) (by omega)
  have ta24 := toNat_add_k a 24 (by omega) (by omega)
  have tb8 := toNat_add_k b 8 (by omega) (by omega)
  have tb16 := toNat_add_k b 16 (by omega) (by omega)
  have tb24 := toNat_add_k b 24 (by omega) (by omega)
  have td8 := toNat_add_k d 8 (by omega) (by omega)
  have td16 := toNat_add_k d 16 (by omega) (by omega)
  have td24 := toNat_add_k d 24 (by omega) (by omega)
  apply Exists.intro
  apply Exists.intro
  ev

set_option maxHeartbeats 4000000 in
set_option maxRecDepth 100000 in
/-- w_add_c_s computes the 256-bit sum and its carry. -/
theorem w_add_c_s_correct (s : State) (d a b : Word)
    (hc : s.arenaCur ≠ 0) (hcur : s.arenaCur ≤ 2 ^ 64)
    (ha1 : E0.arenaBase ≤ a.toNat) (ha2 : a.toNat + 32 ≤ s.arenaCur)
    (hb1 : E0.arenaBase ≤ b.toNat) (hb2 : b.toNat + 32 ≤ s.arenaCur)
    (hd1 : E0.arenaBase ≤ d.toNat) (hd2 : d.toNat + 32 ≤ s.arenaCur)
    (hdep : s.depth + 3 ≤ maxDepth) :
    ∃ c s', EvC E0 "w_add_c_s" [d, a, b] s c s' ∧
      val s'.mem d.toNat = (val s.mem a.toNat + val s.mem b.toNat) % 2 ^ 256 ∧
      c.toNat = (val s.mem a.toNat + val s.mem b.toNat) / 2 ^ 256 ∧
      s'.locals = s.locals ∧ s'.depth = s.depth ∧ s'.events = s.events := by
  have ta8 := toNat_add_k a 8 (by omega) (by omega)
  have ta16 := toNat_add_k a 16 (by omega) (by omega)
  have ta24 := toNat_add_k a 24 (by omega) (by omega)
  have tb8 := toNat_add_k b 8 (by omega) (by omega)
  have tb16 := toNat_add_k b 16 (by omega) (by omega)
  have tb24 := toNat_add_k b 24 (by omega) (by omega)
  have td8 := toNat_add_k d 8 (by omega) (by omega)
  have td16 := toNat_add_k d 16 (by omega) (by omega)
  have td24 := toNat_add_k d 24 (by omega) (by omega)
  apply Exists.intro
  apply Exists.intro
  refine ⟨?run, ?sum, ?carry, ?loc, ?dep, ?ev⟩
  case run => ev
  case loc => rfl
  case dep => rfl
  case ev => rfl
  case sum =>
    dsimp only [Flow.value]
    simp only [val, ta8, ta16, ta24, tb8, tb16, tb24, td8, td16, td24]
    simp (disch := omega) only [Mem.read64_write64_same, Mem.read64_write64_far]
    exact (add_chain _ _ _ _ _ _ _ _).1
  case carry =>
    dsimp only [Flow.value]
    simp only [val, ta8, ta16, ta24, tb8, tb16, tb24]
    exact (add_chain _ _ _ _ _ _ _ _).2

end Tl0.Examples
