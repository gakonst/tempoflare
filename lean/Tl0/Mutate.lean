/-
  Mutants of real tl0 functions for the differential fuzzer: a corpus file
  (exec/word.tl, ...) is read leniently (items outside the core are
  skipped, and so are functions that call them), a target function is
  mutated (operators, constants, operand order, wrapping and checked
  arithmetic, statements, loop fuel), and a harness calls it on arena words
  with random limbs and edge values, writing the result and every word.
-/
import Tl0.Parse
import Tl0.Gen

namespace Tl0.Mutate
open Tl0.Parse Tl0.Gen

partial def skipItem : P Unit := do
  let mut depth : Nat := 0
  let mut opened := false
  repeat
    match ← peek with
    | .eof => break
    | .p "{" => depth := depth + 1; opened := true; adv
    | .p "}" => depth := depth - 1; adv; if depth == 0 then break
    | .p ";" => adv; if depth == 0 && !opened then break
    | _ => adv

partial def itemsLenient : P (Array Item) := do
  let mut acc := #[]
  repeat
    attrs
    if (← peek) == .eof then break
    let save ← get
    match item.run save with
    | .ok (it, s') => set s'; acc := acc.push it
    | .error _ => set save; skipItem
  return acc

structure Corpus where
  globals : List Global
  fns : List Fn
  /-- functions worth mutating and calling: take arguments, no arena_alloc -/
  targets : List String
  /-- per function, which parameters are addresses -/
  ptrParams : List (String × List Bool)

mutual
partial def exprHas (p : Expr → Bool) (e : Expr) : Bool :=
  p e || match e with
  | .index _ i => exprHas p i
  | .bin _ a b => exprHas p a || exprHas p b
  | .lnot a => exprHas p a
  | .call _ as | .intr _ as => as.any (exprHas p)
  | .write a _ b c => exprHas p a || exprHas p b || exprHas p c
  | _ => false
partial def stmtHas (p : Expr → Bool) : Stmt → Bool
  | .decl _ e | .assign _ e | .expr e | .ret (some e) => exprHas p e
  | .store _ i e => exprHas p i || exprHas p e
  | .ite c t f => exprHas p c || t.any (stmtHas p) || f.any (stmtHas p)
  | .while c _ b => exprHas p c || b.any (stmtHas p)
  | _ => false
end

def mentions (x : String) (e : Expr) : Bool := exprHas (fun e => e == .var x) e

/-- Parameters used as addresses: inside a load/store's address, or passed
where a callee takes an address. -/
def pointerParams (fns : List Fn) : List (String × List Bool) := Id.run do
  let mut tbl : List (String × List Bool) := fns.map fun f => (f.name, f.params.map fun _ => false)
  for _ in [0:6] do
    tbl := fns.map fun f =>
      (f.name, f.params.map fun x =>
        f.body.any (stmtHas fun e => match e with
          | .intr i (a :: _) => (i == .load8 || i == .load64 || i == .store8 || i == .store64) && mentions x a
          | .call g as =>
            let ps := (tbl.lookup g).getD []
            (List.range as.length).any fun k => ps.getD k false && as[k]! == .var x
          | _ => false))
  return tbl

def corpus (src : String) : Except String Corpus := do
  let toks ← lex src
  let (its, _) ← itemsLenient.run { toks }
  let mut consts : List (String × Nat) := []
  let mut globals : Array Global := #[]
  let mut raw : Array Fn := #[]
  for it in its do
    match it with
    | .const n e => match cval consts e with
      | .ok v => consts := consts ++ [(n, v)]
      | .error _ => pure ()
    | .var n t => match t with
      | .scalar s => globals := globals.push { name := n, ty := .scalar s }
      | .array s (.inl k) => globals := globals.push { name := n, ty := .array s k }
      | .array s (.inr k) => match consts.lookup k with
        | some v => globals := globals.push { name := n, ty := .array s v }
        | none => pure ()
    | .fn f => raw := raw.push f
  -- drop functions that do not resolve, until none is left to drop
  let mut keep := raw.toList
  let mut done := false
  let mut out : List Fn := []
  while !done do
    let ctx : Parse.Ctx := { consts, globals := globals.toList, fns := keep.map (·.name) }
    let res := keep.map fun f => (f, f.body.mapM (rstmt ctx))
    let ok := res.filterMap fun (f, r) => match r with | .ok b => some { f with body := b } | .error _ => none
    done := ok.length == keep.length
    keep := keep.filter fun f => ok.any (·.name == f.name)
    out := ok
  let isAlloc := fun (e : Expr) => match e with | .intr .arenaAlloc _ => true | _ => false
  let targets := out.filter (fun f => !f.params.isEmpty && !f.body.any (stmtHas isAlloc)) |>.map (·.name)
  return { globals := globals.toList, fns := out, targets, ptrParams := pointerParams out }

/-! Mutations -/

def exprCount : Expr → Nat
  | .index _ i => 1 + exprCount i
  | .bin _ a b => 1 + exprCount a + exprCount b
  | .lnot a => 1 + exprCount a
  | .call _ as | .intr _ as => 1 + (as.attach.map fun ⟨a, _⟩ => exprCount a).sum
  | .write a _ b c => 1 + exprCount a + exprCount b + exprCount c
  | _ => 1

def mutateNode (e : Expr) : GenM Expr := do
  match e with
  | .num v =>
    let k ← below 4
    if k == 0 then return .num (v + 1)
    if k == 1 then return .num (v - 1)
    return .num (BitVec.ofNat 64 (← pick edges))
  | .bin op a b =>
    let k ← below 5
    if k == 0 then return .bin op b a
    if k == 1 && op == .add then return .intr .wadd [a, b]
    if k == 1 && op == .sub then return .intr .wsub [a, b]
    if k == 1 && op == .mul then return .intr .wmul [a, b]
    if k == 2 then
      let cmp := [BinOp.lt, .le, .gt, .ge, .eq, .ne]
      if cmp.contains op then return .bin (← pick cmp) a b
    return .bin (← pick binops) a b
  | .intr .wadd [a, b] => return if ← chance 50 then .bin .add a b else .intr .wsub [a, b]
  | .intr .wsub [a, b] => return if ← chance 50 then .bin .sub a b else .intr .wadd [a, b]
  | .intr .wmul [a, b] => return if ← chance 50 then .bin .mul a b else .intr .mulhi [a, b]
  | .lnot a => return a
  | .var x => return if ← chance 50 then .bin .add (.var x) (.num 8) else .intr .wsub [.var x, .num 1]
  | e => return e

mutual
partial def mexpr (t : Nat) (f : Expr → GenM Expr) (e : Expr) : StateT Nat GenM Expr := do
  let k ← get
  set (k + 1)
  if k == t then return ← (f e : GenM Expr)
  match e with
  | .index g i => return .index g (← mexpr t f i)
  | .bin op a b => return .bin op (← mexpr t f a) (← mexpr t f b)
  | .lnot a => return .lnot (← mexpr t f a)
  | .call g as => return .call g (← as.mapM (mexpr t f))
  | .intr i as => return .intr i (← as.mapM (mexpr t f))
  | .write a b c d => return .write (← mexpr t f a) b (← mexpr t f c) (← mexpr t f d)
  | e => return e

partial def mstmt (t : Nat) (f : Expr → GenM Expr) : Stmt → StateT Nat GenM Stmt
  | .decl x e => return .decl x (← mexpr t f e)
  | .assign x e => return .assign x (← mexpr t f e)
  | .store g i e => return .store g (← mexpr t f i) (← mexpr t f e)
  | .expr e => return .expr (← mexpr t f e)
  | .ite c a b => return .ite (← mexpr t f c) (← a.mapM (mstmt t f)) (← b.mapM (mstmt t f))
  | .while c n b => return .while (← mexpr t f c) n (← b.mapM (mstmt t f))
  | .ret (some e) => return .ret (some (← mexpr t f e))
  | s => return s
end

mutual
partial def sexprs : Stmt → Nat
  | .decl _ e | .assign _ e | .expr e | .ret (some e) => exprCount e
  | .store _ i e => exprCount i + exprCount e
  | .ite c a b => exprCount c + (a.map sexprs).sum + (b.map sexprs).sum
  | .while c _ b => exprCount c + (b.map sexprs).sum
  | _ => 0
end

/-- Statement-level mutations: drop one, or lower a loop's fuel. -/
partial def mstmts (body : List Stmt) : GenM (List Stmt) := do
  if body.isEmpty then return body
  let k ← below body.length
  match body[k]! with
  | .while c n b =>
    if n > 0 then return body.set k (.while c (n - 1) b)
    return body
  | .ite c t f =>
    if ← chance 50 then return body.set k (.ite c f t)
    return body.set k (.ite c (← mstmts t) f)
  | .ret _ => return body
  | _ => if ← chance 30 then return body.eraseIdx k else return body

def mutateFn (f : Fn) : GenM Fn := do
  let n := (f.body.map sexprs).sum
  if (← chance 20) || n == 0 then return { f with body := ← mstmts f.body }
  let t ← below n
  let (b, _) ← (f.body.mapM (mstmt t mutateNode)).run 0
  return { f with body := b }

/-- A harness around a mutant of one target. -/
def mutant (c : Corpus) (seed : UInt64) : Program := Id.run do
  let gen : GenM Program := do
    let tname ← pick c.targets
    let some tf := c.fns.find? (·.name == tname) | return default
    let mut tf' := tf
    let nm ← below 3
    for _ in [0:nm + 1] do tf' := ← mutateFn tf'
    if ← chance 10 then tf' := tf
    let fns := c.fns.map fun f => if f.name == tname then tf' else f
    let ptrs := (c.ptrParams.lookup tname).getD (tf.params.map fun _ => false)
    let mut body : Array Stmt := #[]
    if c.fns.any (·.name == "w_init") then body := body.push (.decl "z0" (.call "w_init" []))
    let mut args : Array Expr := #[]
    let mut words : Array String := #[]
    for k in [0:tf.params.length] do
      if ptrs.getD k false then
        let p := s!"p{k}"
        body := body.push (.decl p (.intr .arenaAlloc [.num 1024]))
        for j in [0:4] do
          let v ← if ← chance 30 then pick edges else do pure (← next).toNat
          body := body.push (.expr (.intr .store64 [.bin .add (.var p) (.num (BitVec.ofNat 64 (8 * j))),
            .num (BitVec.ofNat 64 v)]))
        args := args.push (.var p)
        words := words.push p
      else
        let v ← if ← chance 50 then below 40 else pick edges
        args := args.push (.num (BitVec.ofNat 64 v))
    body := body.push (.decl "r" (.call tname args.toList))
    body := body.push (putCall (.var "r"))
    for p in words do
      for j in [0:4] do
        body := body.push (putCall (.intr .load64 [.bin .add (.var p) (.num (BitVec.ofNat 64 (8 * j)))]))
    body := body.push (.ret (some (.num 0)))
    -- globals that hold arena addresses are not written out
    let isPtrG := fun (g : String) => fns.any fun f => f.body.any (stmtHas fun e => match e with
      | .intr .arenaAlloc _ => true | _ => false) && f.body.any fun s => match s with
        | .assign x (.intr .arenaAlloc _) => x == g | _ => false
    let shown := c.globals.filter fun g => !isPtrG g.name
    let dumpFn : Fn := { name := "dump", params := [], body := dump shown ++ [.ret (some (.num 0))] }
    let mainFn : Fn := { name := "main", params := [], body := [
        .decl "r" (.call "body" []), .expr (.call "dump" []), .ret (some (.var "r"))] }
    return { globals := { name := "ob", ty := .array .u8 8 } :: c.globals,
             fns := putFn :: fns ++ [{ name := "body", params := [], body := body.toList }, dumpFn, mainFn] }
  return gen.run' seed

end Tl0.Mutate
