/-
  Random tl0 programs in the core subset, for the differential fuzzer.
  Grammar-based: globals, a few functions calling earlier ones, arena
  words, loops with fuel (sometimes too little), every operator and core
  intrinsic, values biased to small numbers and edge cases so checked
  arithmetic runs both ways. Each program observes its effects through
  writes: put(v) writes v's 8 bytes, and main dumps every global at the end.
  Arena addresses never reach an output (native code gets an mmap address).
-/
import Tl0.Syntax

namespace Tl0.Gen

/-- SplitMix64. -/
abbrev GenM := StateM UInt64

def next : GenM UInt64 := do
  let s := (← get) + 0x9e3779b97f4a7c15
  set s
  let z := (s ^^^ (s >>> 30)) * 0xbf58476d1ce4e5b9
  let z := (z ^^^ (z >>> 27)) * 0x94d049bb133111eb
  return z ^^^ (z >>> 31)

def below (n : Nat) : GenM Nat := do
  if n == 0 then return 0
  return (← next).toNat % n

def chance (pct : Nat) : GenM Bool := do return (← below 100) < pct

def pick {α} [Inhabited α] (xs : List α) : GenM α := do
  return xs[(← below xs.length)]!

def edges : List Nat :=
  [0, 1, 2, 3, 7, 8, 15, 16, 31, 32, 63, 64, 65, 127, 128, 255, 256, 65535, 65536,
   4294967295, 4294967296, 9223372036854775807, 9223372036854775808,
   18446744073709551614, 18446744073709551615]

def num : GenM Expr := do
  let r ← below 100
  let v ← if r < 65 then below 20
    else if r < 90 then pick edges
    else do pure (← next).toNat
  return .num (BitVec.ofNat 64 v)

/-- Values at a u8 store's bound. -/
def u8edge : GenM Expr := do
  return .num (BitVec.ofNat 64 (← pick [254, 255, 256, 257, 511, 4294967551]))

structure Ptr where
  name : String
  size : Nat
  deriving Inhabited

structure FnSig where
  name : String
  arity : Nat
  deriving Inhabited

structure Ctx where
  locals : List String := []
  ptrs : List Ptr := []
  globals : List Global := []
  callees : List FnSig := []
  inLoop : Bool := false
  fresh : Nat := 0
  /-- generate calldepth() (off by default: see lean/README.md, divergence D1) -/
  calldepth : Bool := false

abbrev CG := StateT Ctx GenM

def lift {α} (m : GenM α) : CG α := fun c => do return (← m, c)

def freshName (pre : String) : CG String := do
  let c ← get
  set { c with fresh := c.fresh + 1 }
  return s!"{pre}{c.fresh}"

def scalars (c : Ctx) : List String :=
  c.globals.filterMap fun g => match g.ty with | .scalar _ => some g.name | _ => none

def arrays (c : Ctx) : List (String × Nat) :=
  c.globals.filterMap fun g => match g.ty with | .array _ n => some (g.name, n) | _ => none

def u8arrays (c : Ctx) : List (String × Nat) :=
  c.globals.filterMap fun g => match g.ty with | .array .u8 n => some (g.name, n) | _ => none

def leaf : CG Expr := do
  let c ← get
  let r ← lift (below 100)
  if r < 2 && c.calldepth then return .intr .calldepth []
  if r < 3 then return .intr .prefetch [← lift num]
  if r < 35 || (c.locals.isEmpty && r < 60) then lift num
  else if r < 70 && !c.locals.isEmpty then return .var (← lift (pick c.locals))
  else if r < 80 && !(scalars c).isEmpty then return .var (← lift (pick (scalars c)))
  else if !(arrays c).isEmpty then
    let (g, n) ← lift (pick (arrays c))
    return .index g (.num (BitVec.ofNat 64 (← lift (below n))))
  else lift num

def binops : List BinOp :=
  [.add, .add, .add, .sub, .sub, .mul, .div, .mod, .band, .bor, .bxor, .shl, .shr,
   .eq, .ne, .lt, .le, .gt, .ge, .land, .lor]

def wordIntrs : List Intr :=
  [.wadd, .wsub, .wmul, .mulhi, .sar, .slt, .neg, .bnot, .rotl, .rotr, .bswap, .adc, .sbb, .carry]

partial def expr (d : Nat) : CG Expr := do
  if d == 0 then return ← leaf
  let c ← get
  let r ← lift (below 100)
  if r < 25 then leaf
  else if r < 60 then
    let op ← lift (pick binops)
    let a ← expr (d - 1)
    -- shift counts and divisors mostly in range
    let b ← if op == .shl || op == .shr then do
        if ← lift (chance 85) then pure (.num (BitVec.ofNat 64 (← lift (below 64)))) else expr (d - 1)
      else if op == .div || op == .mod then do
        let b ← expr (d - 1)
        if ← lift (chance 70) then pure (.bin .bor b (.num 1)) else pure b
      else expr (d - 1)
    return .bin op a b
  else if r < 64 then return .lnot (← expr (d - 1))
  else if r < 70 && !(arrays c).isEmpty then
    let (g, n) ← lift (pick (arrays c))
    let i ← expr (d - 1)
    -- mostly in bounds: i % n
    if ← lift (chance 80) then return .index g (.bin .mod i (.num (BitVec.ofNat 64 n)))
    return .index g i
  else if r < 78 && !c.callees.isEmpty then
    let f ← lift (pick c.callees)
    let mut args := #[]
    for _ in [0:f.arity] do args := args.push (← expr (d - 1))
    return .call f.name args.toList
  else if r < 92 then
    let i ← lift (pick wordIntrs)
    match i with
    | .carry => return .intr .carry []
    | .adc | .sbb =>
      let cin ← if ← lift (chance 85) then pure (.num (BitVec.ofNat 64 (← lift (below 2)))) else expr (d - 1)
      return .intr i [← expr (d - 1), ← expr (d - 1), cin]
    | .sar | .rotl | .rotr =>
      let k ← if ← lift (chance 85) then pure (.num (BitVec.ofNat 64 (← lift (below 64)))) else expr (d - 1)
      return .intr i [← expr (d - 1), k]
    | _ =>
      if i.arity == 1 then return .intr i [← expr (d - 1)]
      return .intr i [← expr (d - 1), ← expr (d - 1)]
  else if !c.ptrs.isEmpty then
    let p ← lift (pick c.ptrs)
    if (← lift (chance 50)) && p.size ≥ 8 then
      let off ← lift (below (p.size - 7))
      return .intr .load64 [.bin .add (.var p.name) (.num (BitVec.ofNat 64 off))]
    let off ← lift (below p.size)
    return .intr .load8 [.bin .add (.var p.name) (.num (BitVec.ofNat 64 off))]
  else leaf

def withScope {α} (m : CG α) : CG α := do
  let c ← get
  let a ← m
  modify fun c' => { c' with locals := c.locals, ptrs := c.ptrs, inLoop := c.inLoop }
  return a

def putCall (e : Expr) : Stmt := .expr (.call "put" [e])

mutual
partial def stmts (n d : Nat) : CG (List Stmt) := do
  let mut acc := #[]
  for _ in [0:n] do acc := acc ++ (← stmt d)
  return acc.toList

partial def stmt (d : Nat) : CG (List Stmt) := do
  let c ← get
  let r ← lift (below 100)
  if r < 18 then
    let x ← if !c.locals.isEmpty && (← lift (chance 10)) then lift (pick c.locals) else freshName "v"
    let e ← expr 3
    modify fun c => { c with locals := x :: c.locals }
    return [.decl x e]
  else if r < 28 && !c.locals.isEmpty then
    return [.assign (← lift (pick c.locals)) (← expr 3)]
  else if r < 33 && !(scalars c).isEmpty then
    return [.assign (← lift (pick (scalars c))) (← expr 2)]
  else if r < 42 && !(arrays c).isEmpty then
    let (g, n) ← lift (pick (arrays c))
    let i ← if ← lift (chance 85) then pure (.num (BitVec.ofNat 64 (← lift (below n)))) else expr 2
    let isU8 := c.globals.any fun gl => gl.name == g && gl.ty == .array .u8 n
    let v ← if isU8 && (← lift (chance 75)) then do pure (.bin .band (← expr 2) (.num 255))
      else if isU8 && (← lift (chance 50)) then lift u8edge
      else expr 2
    return [.store g i v]
  else if r < 50 then return [putCall (← expr 3)]
  else if r < 54 && !c.ptrs.isEmpty then
    let p ← lift (pick c.ptrs)
    if (← lift (chance 50)) && p.size ≥ 8 then
      let off ← lift (below (p.size - 7))
      return [.expr (.intr .store64 [.bin .add (.var p.name) (.num (BitVec.ofNat 64 off)), ← expr 2])]
    let off ← lift (below p.size)
    let v ← if ← lift (chance 75) then do pure (.bin .band (← expr 2) (.num 255))
      else if ← lift (chance 50) then lift u8edge
      else expr 2
    return [.expr (.intr .store8 [.bin .add (.var p.name) (.num (BitVec.ofNat 64 off)), v])]
  else if r < 57 then
    let x ← freshName "p"
    let sz := 8 * (1 + (← lift (below 8)))
    modify fun c => { c with ptrs := ⟨x, sz⟩ :: c.ptrs }
    return [.decl x (.intr .arenaAlloc [.num (BitVec.ofNat 64 sz)])]
  else if r < 70 && d > 0 then
    let cnd ← expr 2
    let t ← withScope (stmts (1 + (← lift (below 3))) (d - 1))
    let f ← if ← lift (chance 50) then withScope (stmts (1 + (← lift (below 3))) (d - 1)) else pure []
    return [.ite cnd t f]
  else if r < 82 && d > 0 then
    -- a counted loop: i < N fuel F, F mostly >= N
    let i ← freshName "i"
    let nIt ← lift (below 12)
    let fuel ← if ← lift (chance 90) then do pure (nIt + (← lift (below 3))) else lift (below (nIt + 1))
    let body ← withScope do
      modify fun c => { c with locals := i :: c.locals, inLoop := true }
      stmts (1 + (← lift (below 4))) (d - 1)
    modify fun c => { c with locals := i :: c.locals }
    return [.decl i (.num 0),
      .while (.bin .lt (.var i) (.num (BitVec.ofNat 64 nIt))) fuel
        (.assign i (.bin .add (.var i) (.num 1)) :: body)]
  else if r < 84 && !(u8arrays c).isEmpty then
    -- write(1, buf, off, len), sometimes past the buffer
    let (b, n) ← lift (pick (u8arrays c))
    let off ← lift (below (n + 1))
    let len ← if ← lift (chance 85) then lift (below (n - off + 1)) else lift (below (n + 3))
    return [.expr (.write (.num 1) b (.num (BitVec.ofNat 64 off)) (.num (BitVec.ofNat 64 len)))]
  else if r < 86 && d > 0 then
    -- a loop on any condition, small fuel
    let cnd ← expr 2
    let body ← withScope do
      modify fun c => { c with inLoop := true }
      stmts (1 + (← lift (below 3))) (d - 1)
    return [.while cnd (← lift (below 6)) body]
  else if r < 91 && c.inLoop then
    let g ← expr 2
    return [.ite g [if ← lift (chance 50) then .brk else .cont] []]
  else if r < 93 then
    return [.ite (← expr 2) [.ret (some (← expr 2))] []]
  else if r < 94 then
    return [.ite (← expr 2) [.expr (.intr .exit [← expr 1])] []]
  else
    return [putCall (← expr 2)]
end

/-- put(v): v's 8 bytes, little endian, on fd 1 (ob is the buffer). -/
def putFn : Fn :=
  { name := "put", params := ["v"], body := [
      .decl "j" (.num 0),
      .while (.bin .lt (.var "j") (.num 8)) 8 [
        .store "ob" (.var "j") (.bin .band (.bin .shr (.var "v") (.bin .mul (.num 8) (.var "j"))) (.num 255)),
        .assign "j" (.bin .add (.var "j") (.num 1))],
      .expr (.write (.num 1) "ob" (.num 0) (.num 8)),
      .ret (some (.num 0))] }

/-- rec(n): n deep, to reach the depth limit now and then. -/
def recFn : Fn :=
  { name := "rec", params := ["n"], body := [
      .ite (.bin .eq (.var "n") (.num 0)) [.ret (some (.num 0))] [],
      .ret (some (.bin .add (.call "rec" [.bin .sub (.var "n") (.num 1)]) (.num 1)))] }

/-- Write every global (the first 64 elements of a longer array). -/
def dump (gs : List Global) : List Stmt :=
  gs.foldr (fun g acc =>
    match g.ty with
    | .scalar _ => putCall (.var g.name) :: acc
    | .array _ n =>
      (List.range (min n 64)).map (fun k => putCall (.index g.name (.num (BitVec.ofNat 64 k)))) ++ acc) []

def globals : GenM (List Global) := do
  let mut gs := #[]
  let n ← below 4
  for k in [0:n + 1] do
    let s ← pick [Scalar.u64, .u64, .u8]
    gs := gs.push { name := s!"a{k}", ty := .array s (1 + (← below 8)) }
  for k in [0:(← below 3)] do
    let s ← pick [Scalar.u64, .u64, .u8]
    gs := gs.push { name := s!"g{k}", ty := .scalar s }
  return gs.toList

/-- A whole program from a seed. -/
def program (seed : UInt64) (calldepth : Bool := false) : Program := Id.run do
  let gen : GenM Program := do
    let gs ← globals
    let nf ← below 4
    let mut fns : Array Fn := #[]
    let mut sigs : List FnSig := []
    let useRec ← chance 3
    if useRec then sigs := [⟨"rec", 1⟩]
    for k in [0:nf] do
      let ar ← below 4
      let ps := (List.range ar).map (s!"x{·}")
      let ctx : Ctx := { locals := ps.reverse, globals := gs, callees := sigs, calldepth }
      let (body, _) ← (stmts (2 + (← below 6)) 2).run ctx
      let body := body ++ [.ret (some (← (expr 3).run' ctx))]
      fns := fns.push { name := s!"f{k}", params := ps, body }
      sigs := ⟨s!"f{k}", ar⟩ :: sigs
    let ctx : Ctx := { globals := gs, callees := sigs, calldepth }
    let (body, c') ← (stmts (3 + (← below 8)) 3).run ctx
    let r ← (expr 3).run' c'
    let body := body ++ [.ret (some r)]
    let mainFn : Fn := { name := "main", params := [], body := [
        .decl "r" (.call "body" []),
        .expr (.call "dump" []),
        .ret (some (.var "r"))] }
    let dumpFn : Fn := { name := "dump", params := [], body := dump gs ++ [.ret (some (.num 0))] }
    let pre := if useRec then [putFn, recFn] else [putFn]
    return { globals := { name := "ob", ty := .array .u8 8 } :: gs,
             fns := pre ++ fns.toList ++ [{ name := "body", params := [], body }, dumpFn, mainFn] }
  return (gen.run' seed)

end Tl0.Gen
