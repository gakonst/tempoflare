/-
  An executable, deterministic big-step semantics for tl0's core
  (Tl0/Syntax.lean), indexed by evaluation gas: every recursive step of
  the evaluator spends one unit, and running out is the outcome .gas, which
  is the evaluator's limit, not a tl0 behaviour (tl0 programs end: loops
  carry fuel and calls a depth limit). Everything else is tl0c's
  behaviour, read from src-tl/tl0c/gen.tl and src-tl/x86.tl:

  * arithmetic is unsigned 64-bit; + - * trap on carry, borrow and
    overflow, / % on a zero divisor, << >> on a count above 63; & | ^ and
    the comparisons (0 or 1) never trap; && || short-circuit to 0 or 1;
    operands run left to right;
  * u8 storage zero-extends on load and traps on a store above 255;
    g[i] traps when i >= the length, before the stored value runs;
  * while c fuel n: c runs before every iteration; the (n+1)-th entry
    into the body traps (a body may run at most n times);
  * a call runs its arguments left to right, then traps when the depth
    would pass 10000 (rt.tl's ASM_MAX_DEPTH; main runs at depth 1);
  * main's value is the exit status (the kernel keeps its low 8 bits);
    exit(c) ends the program; write(fd, buf, off, len) is an event;
  * every trap is one SIGILL (ud2) natively; here it carries its kind.

  What the native code does without a defined meaning is .ub with a
  reason: memory outside every object (a global or the part of the arena
  arena_alloc handed out), a write to an fd other than 1 or 2, a name the
  checker would reject. The differential fuzzer (Tl0/Diff.lean) never
  compares a .ub run; tl0c's checks (@total) prove each trap and .ub
  unreachable in the code they accept.
-/
import Tl0.Syntax

namespace Tl0

def maxDepth : Nat := 10000
def dataBase : Nat := 0x10000000
def arenaSize : Nat := 17179869184
/-- Where this semantics puts the arena; native code gets an mmap address,
so programs must not observe arena addresses themselves. -/
def defaultArenaBase : Nat := 0x7f0000000000

inductive Trap where
  | add | sub | mul | div | shift | bounds | u8 | fuel | depth | carryIn | arena | write
  deriving Repr, BEq, DecidableEq, Inhabited

inductive Halt where
  | exit (code : Word)
  | trap (t : Trap)
  | ub (why : String)
  | gas
  deriving Repr, BEq, DecidableEq, Inhabited

inductive Event where
  | write (fd : Word) (bytes : List (BitVec 8))
  deriving Repr, BEq, DecidableEq, Inhabited

/-- Bytes by address. Every byte no store wrote is 0 (globals and the
arena start zeroed). -/
abbrev Mem := Nat → BitVec 8

def Mem.zero : Mem := fun _ => 0

def Mem.set (m : Mem) (a : Nat) (b : BitVec 8) : Mem := fun x => if x = a then b else m x

def Mem.read8 (m : Mem) (a : Nat) : Word := (m a).zeroExtend 64

/-- Little endian, as x86. -/
def Mem.read64 (m : Mem) (a : Nat) : Word :=
  m (a + 7) ++ m (a + 6) ++ m (a + 5) ++ m (a + 4) ++ m (a + 3) ++ m (a + 2) ++ m (a + 1) ++ m a

def Mem.write64 (m : Mem) (a : Nat) (v : Word) : Mem :=
  ((((((((m.set a (v.extractLsb' 0 8)).set (a + 1) (v.extractLsb' 8 8)).set (a + 2) (v.extractLsb' 16 8)).set
    (a + 3) (v.extractLsb' 24 8)).set (a + 4) (v.extractLsb' 32 8)).set (a + 5) (v.extractLsb' 40 8)).set
    (a + 6) (v.extractLsb' 48 8)).set (a + 7) (v.extractLsb' 56 8))

def Mem.bytes (m : Mem) (a n : Nat) : List (BitVec 8) := (List.range n).map fun i => m (a + i)

structure State where
  mem : Mem := Mem.zero
  /-- innermost first; a block drops what it declared -/
  locals : List (String × Word) := []
  /-- adc/sbb's carry, carry()'s value -/
  carry : Bool := false
  /-- the arena's next free byte; 0 until the first arena_alloc maps it -/
  arenaCur : Nat := 0
  depth : Nat := 0
  /-- newest first -/
  events : List Event := []

structure GInfo where
  addr : Nat
  ty : Ty
  deriving Repr, BEq, Inhabited

structure Env where
  fns : List Fn
  globals : List (String × GInfo)
  /-- the end of the globals: [dataBase, dataEnd) is the data segment -/
  dataEnd : Nat
  arenaBase : Nat := defaultArenaBase

def roundUp8 (n : Nat) : Nat := (n + 7) / 8 * 8

/-- tl0c's size classes (parse.tl's layout_vars): 0 for at most 1 MiB, k for
(2^(k-1), 2^k] MiB. -/
def sizeClass (n : Nat) : Nat :=
  if n ≤ 1048576 then 0 else (List.range 21).foldl (fun c k => if n > 1048576 * 2 ^ k then k + 1 else c) 1

/-- tl0c's layout_vars for uninitialized globals: the small ones (at most
1 MiB) in declaration order, then each larger size class in declaration
order, each at the next 8-byte aligned offset of the RW segment at
0x10000000. -/
def layout (gs : List Global) : List (String × GInfo) × Nat :=
  let classes := (List.range 22).map fun c => gs.filter fun g => sizeClass g.ty.size == c
  let (acc, off) := classes.flatten.foldl (fun (acc, off) g =>
      let a := roundUp8 off
      ((g.name, { addr := dataBase + a, ty := g.ty }) :: acc, a + g.ty.size)) ([], 0)
  (acc.reverse, dataBase + off)

def Env.ofProgram (p : Program) (arenaBase : Nat := defaultArenaBase) : Env :=
  let (gl, e) := layout p.globals
  { fns := p.fns, globals := gl, dataEnd := e, arenaBase }

def Env.fn? (E : Env) (f : String) : Option Fn := E.fns.find? (·.name == f)
def Env.glob? (E : Env) (g : String) : Option GInfo := (E.globals.find? (·.1 == g)).map (·.2)

/-- [a, a + n) lies in the data segment or in the arena's handed-out part. -/
def Env.valid (E : Env) (s : State) (a n : Nat) : Bool :=
  (dataBase ≤ a && a + n ≤ E.dataEnd) || (s.arenaCur != 0 && E.arenaBase ≤ a && a + n ≤ s.arenaCur)

/-- An evaluation's result: a value and the state, or a halt and the state
it halted in (its events count). -/
inductive R (α : Type) where
  | ok (a : α) (s : State)
  | halt (h : Halt) (s : State)

@[inline] def R.bind {α β : Type} : R α → (α → State → R β) → R β
  | .ok a s, f => f a s
  | .halt h s, _ => .halt h s

@[simp] theorem R.bind_ok {α β : Type} (a : α) (s : State) (f : α → State → R β) :
    (R.ok a s).bind f = f a s := rfl
@[simp] theorem R.bind_halt {α β : Type} (h : Halt) (s : State) (f : α → State → R β) :
    (R.halt h s).bind f = R.halt h s := rfl

inductive Flow where
  | normal | brk | cont
  | ret (v : Word)
  deriving Repr, BEq, DecidableEq, Inhabited

def bool (b : Bool) : Word := if b then 1 else 0

/-- A function's value from how its body ended: a return's, else 0. -/
def Flow.value : Flow → Word
  | .ret v => v
  | _ => 0

def lookupLocal : List (String × Word) → String → Option Word
  | [], _ => none
  | (y, v) :: r, x => if y == x then some v else lookupLocal r x

def setLocal : List (String × Word) → String → Word → Option (List (String × Word))
  | [], _, _ => none
  | (y, w) :: r, x, v => if y == x then some ((y, v) :: r) else ((y, w) :: ·) <$> setLocal r x v

/-- A binary operator other than && and ||. -/
def binop (op : BinOp) (a b : Word) (s : State) : R Word :=
  match op with
  | .add => if a.toNat + b.toNat < 2 ^ 64 then .ok (a + b) s else .halt (.trap .add) s
  | .sub => if b.toNat ≤ a.toNat then .ok (a - b) s else .halt (.trap .sub) s
  | .mul => if a.toNat * b.toNat < 2 ^ 64 then .ok (a * b) s else .halt (.trap .mul) s
  | .div => if b = 0 then .halt (.trap .div) s else .ok (a / b) s
  | .mod => if b = 0 then .halt (.trap .div) s else .ok (a % b) s
  | .band => .ok (a &&& b) s
  | .bor => .ok (a ||| b) s
  | .bxor => .ok (a ^^^ b) s
  | .shl => if b.toNat ≤ 63 then .ok (a <<< b.toNat) s else .halt (.trap .shift) s
  | .shr => if b.toNat ≤ 63 then .ok (a >>> b.toNat) s else .halt (.trap .shift) s
  | .eq => .ok (bool (a == b)) s
  | .ne => .ok (bool (a != b)) s
  | .lt => .ok (bool (a.toNat < b.toNat)) s
  | .le => .ok (bool (a.toNat ≤ b.toNat)) s
  | .gt => .ok (bool (a.toNat > b.toNat)) s
  | .ge => .ok (bool (a.toNat ≥ b.toNat)) s
  | .land => .ok (bool (a != 0 && b != 0)) s
  | .lor => .ok (bool (a != 0 || b != 0)) s

def bswap64 (x : Word) : Word :=
  x.extractLsb' 0 8 ++ x.extractLsb' 8 8 ++ x.extractLsb' 16 8 ++ x.extractLsb' 24 8 ++
  x.extractLsb' 32 8 ++ x.extractLsb' 40 8 ++ x.extractLsb' 48 8 ++ x.extractLsb' 56 8

def intrinsic (E : Env) (i : Intr) (vs : List Word) (s : State) : R Word :=
  let bad : R Word := .halt (.ub s!"{i.name}: wrong number of arguments") s
  match i with
  | .load8 => match vs with
    | [a] => if E.valid s a.toNat 1 then .ok (s.mem.read8 a.toNat) s
        else .halt (.ub "load8 outside every object") s
    | _ => bad
  | .load64 => match vs with
    | [a] => if E.valid s a.toNat 8 then .ok (s.mem.read64 a.toNat) s
        else .halt (.ub "load64 outside every object") s
    | _ => bad
  | .store8 => match vs with
    | [a, v] =>
      if v.toNat > 255 then .halt (.trap .u8) s
      else if E.valid s a.toNat 1 then .ok v { s with mem := s.mem.set a.toNat (v.extractLsb' 0 8) }
      else .halt (.ub "store8 outside every object") s
    | _ => bad
  | .store64 => match vs with
    | [a, v] =>
      if E.valid s a.toNat 8 then .ok v { s with mem := s.mem.write64 a.toNat v }
      else .halt (.ub "store64 outside every object") s
    | _ => bad
  | .wadd => match vs with | [a, b] => .ok (a + b) s | _ => bad
  | .wsub => match vs with | [a, b] => .ok (a - b) s | _ => bad
  | .wmul => match vs with | [a, b] => .ok (a * b) s | _ => bad
  | .mulhi => match vs with | [a, b] => .ok (BitVec.ofNat 64 (a.toNat * b.toNat / 2 ^ 64)) s | _ => bad
  | .sar => match vs with
    | [a, k] => if k.toNat ≤ 63 then .ok (a.sshiftRight k.toNat) s else .halt (.trap .shift) s
    | _ => bad
  | .slt => match vs with | [a, b] => .ok (bool (a.slt b)) s | _ => bad
  | .neg => match vs with | [a] => .ok (-a) s | _ => bad
  | .bnot => match vs with | [a] => .ok (~~~a) s | _ => bad
  | .rotl => match vs with
    | [a, k] => if k.toNat ≤ 63 then .ok (a.rotateLeft k.toNat) s else .halt (.trap .shift) s
    | _ => bad
  | .rotr => match vs with
    | [a, k] => if k.toNat ≤ 63 then .ok (a.rotateRight k.toNat) s else .halt (.trap .shift) s
    | _ => bad
  | .bswap => match vs with | [a] => .ok (bswap64 a) s | _ => bad
  | .adc => match vs with
    | [a, b, c] =>
      if c.toNat > 1 then .halt (.trap .carryIn) s
      else .ok (a + b + c) { s with carry := decide (a.toNat + b.toNat + c.toNat ≥ 2 ^ 64) }
    | _ => bad
  | .sbb => match vs with
    | [a, b, c] =>
      if c.toNat > 1 then .halt (.trap .carryIn) s
      else .ok (a - b - c) { s with carry := decide (a.toNat < b.toNat + c.toNat) }
    | _ => bad
  | .carry => match vs with | [] => .ok (bool s.carry) s | _ => bad
  | .arenaAlloc => match vs with
    | [n] =>
      if n.toNat + 7 ≥ 2 ^ 64 then .halt (.trap .arena) s
      else
        let sz := (n.toNat + 7) / 8 * 8
        let cur := if s.arenaCur = 0 then E.arenaBase else s.arenaCur
        if cur + sz > E.arenaBase + arenaSize then .halt (.trap .arena) s
        else .ok (BitVec.ofNat 64 cur) { s with arenaCur := cur + sz }
    | _ => bad
  | .exit => match vs with | [c] => .halt (.exit c) s | _ => bad
  | .calldepth => match vs with | [] => .ok (BitVec.ofNat 64 s.depth) s | _ => bad
  | .prefetch => match vs with | [_] => .ok 0 s | _ => bad

/-- Drop the locals a block declared, keeping the first n. -/
def R.scope (n : Nat) : R Flow → R Flow
  | .ok f s => .ok f { s with locals := s.locals.drop (s.locals.length - n) }
  | .halt h s => .halt h s

/-- A call's end: its value (a return's, else 0) and the caller's locals and depth back. -/
def R.leave (s0 : State) : R Flow → R Word
  | .ok fl s' => .ok fl.value { s' with locals := s0.locals, depth := s0.depth }
  | .halt h s' => .halt h s'

mutual

def evalExpr (E : Env) : Nat → Expr → State → R Word
  | 0, _, s => .halt .gas s
  | g + 1, e, s =>
    match e with
    | .num v => .ok v s
    | .var x =>
      match lookupLocal s.locals x with
      | some v => .ok v s
      | none =>
        match E.glob? x with
        | some ⟨a, .scalar .u64⟩ => .ok (s.mem.read64 a) s
        | some ⟨a, .scalar .u8⟩ => .ok (s.mem.read8 a) s
        | _ => .halt (.ub s!"{x}: no local or global scalar") s
    | .index a i =>
      (evalExpr E g i s).bind fun iv s =>
        match E.glob? a with
        | some ⟨b, .array sc n⟩ =>
          if iv.toNat < n then
            match sc with
            | .u64 => .ok (s.mem.read64 (b + 8 * iv.toNat)) s
            | .u8 => .ok (s.mem.read8 (b + iv.toNat)) s
          else .halt (.trap .bounds) s
        | _ => .halt (.ub s!"{a}: no global array") s
    | .bin .land a b =>
      (evalExpr E g a s).bind fun av s =>
        if av = 0 then .ok 0 s else (evalExpr E g b s).bind fun bv s => .ok (bool (bv != 0)) s
    | .bin .lor a b =>
      (evalExpr E g a s).bind fun av s =>
        if av ≠ 0 then .ok 1 s else (evalExpr E g b s).bind fun bv s => .ok (bool (bv != 0)) s
    | .bin op a b =>
      (evalExpr E g a s).bind fun av s => (evalExpr E g b s).bind fun bv s => binop op av bv s
    | .lnot a => (evalExpr E g a s).bind fun v s => .ok (bool (v == 0)) s
    | .call f args => (evalArgs E g args s).bind fun vs s => callFn E g f vs s
    | .intr i args => (evalArgs E g args s).bind fun vs s => intrinsic E i vs s
    | .write fd buf off len =>
      (evalArgs E g [fd, off, len] s).bind fun vs s =>
        match vs, E.glob? buf with
        | [f, o, l], some ⟨b, .array .u8 n⟩ =>
          if o.toNat + l.toNat ≥ 2 ^ 64 ∨ o.toNat + l.toNat > n then .halt (.trap .write) s
          else if f = 1 ∨ f = 2 then
            .ok l { s with events := .write f (s.mem.bytes (b + o.toNat) l.toNat) :: s.events }
          else .halt (.ub "write to an fd other than 1 or 2") s
        | _, _ => .halt (.ub s!"write: {buf} is no global [u8; N]") s
    | .addr a =>
      match E.glob? a with
      | some gi => .ok (BitVec.ofNat 64 gi.addr) s
      | none => .halt (.ub s!"{a}: no global") s

def evalArgs (E : Env) : Nat → List Expr → State → R (List Word)
  | 0, _, s => .halt .gas s
  | _ + 1, [], s => .ok [] s
  | g + 1, e :: es, s =>
    (evalExpr E g e s).bind fun v s => (evalArgs E g es s).bind fun vs s => .ok (v :: vs) s

def callFn (E : Env) : Nat → String → List Word → State → R Word
  | 0, _, _, s => .halt .gas s
  | g + 1, f, vs, s =>
    match E.fn? f with
    | none => .halt (.ub s!"{f}: no function") s
    | some fn =>
      if fn.params.length ≠ vs.length then .halt (.ub s!"{f}: wrong number of arguments") s
      else if s.depth + 1 > maxDepth then .halt (.trap .depth) s
      else
        (execStmts E g fn.body { s with locals := (fn.params.zip vs).reverse, depth := s.depth + 1 }).leave s

def execStmts (E : Env) : Nat → List Stmt → State → R Flow
  | 0, _, s => .halt .gas s
  | _ + 1, [], s => .ok .normal s
  | g + 1, st :: rest, s =>
    (execStmt E g st s).bind fun fl s =>
      match fl with
      | .normal => execStmts E g rest s
      | fl => .ok fl s

def execStmt (E : Env) : Nat → Stmt → State → R Flow
  | 0, _, s => .halt .gas s
  | g + 1, st, s =>
    match st with
    | .decl x e => (evalExpr E g e s).bind fun v s => .ok .normal { s with locals := (x, v) :: s.locals }
    | .assign x e =>
      (evalExpr E g e s).bind fun v s =>
        match setLocal s.locals x v with
        | some ls => .ok .normal { s with locals := ls }
        | none =>
          match E.glob? x with
          | some ⟨a, .scalar .u64⟩ => .ok .normal { s with mem := s.mem.write64 a v }
          | some ⟨a, .scalar .u8⟩ =>
            if v.toNat > 255 then .halt (.trap .u8) s
            else .ok .normal { s with mem := s.mem.set a (v.extractLsb' 0 8) }
          | _ => .halt (.ub s!"{x}: no local or global scalar") s
    | .store a i e =>
      (evalExpr E g i s).bind fun iv s =>
        match E.glob? a with
        | some ⟨b, .array sc n⟩ =>
          if iv.toNat < n then
            (evalExpr E g e s).bind fun v s =>
              match sc with
              | .u64 => .ok .normal { s with mem := s.mem.write64 (b + 8 * iv.toNat) v }
              | .u8 =>
                if v.toNat > 255 then .halt (.trap .u8) s
                else .ok .normal { s with mem := s.mem.set (b + iv.toNat) (v.extractLsb' 0 8) }
          else .halt (.trap .bounds) s
        | _ => .halt (.ub s!"{a}: no global array") s
    | .expr e => (evalExpr E g e s).bind fun _ s => .ok .normal s
    | .ite c t f =>
      (evalExpr E g c s).bind fun cv s =>
        if cv ≠ 0 then (execStmts E g t s).scope s.locals.length
        else (execStmts E g f s).scope s.locals.length
    | .while c n body => execWhile E g c n body s
    | .ret none => .ok (.ret 0) s
    | .ret (some e) => (evalExpr E g e s).bind fun v s => .ok (.ret v) s
    | .brk => .ok .brk s
    | .cont => .ok .cont s

/-- The loop with k fuel left. -/
def execWhile (E : Env) : Nat → Expr → Nat → List Stmt → State → R Flow
  | 0, _, _, _, s => .halt .gas s
  | g + 1, c, k, body, s =>
    (evalExpr E g c s).bind fun cv s =>
      if cv = 0 then .ok .normal s
      else
        match k with
        | 0 => .halt (.trap .fuel) s
        | k + 1 =>
          ((execStmts E g body s).scope s.locals.length).bind fun fl s =>
            match fl with
            | .normal | .cont => execWhile E g c k body s
            | .brk => .ok .normal s
            | .ret v => .ok (.ret v) s

end

/-- What a run shows: how it ended and the events, oldest first. -/
structure Outcome where
  halt : Halt
  events : List Event
  deriving Repr, BEq, DecidableEq

def runWith (E : Env) (gas : Nat) (s : State := {}) : Outcome :=
  match callFn E gas "main" [] s with
  | .ok v s => ⟨.exit v, s.events.reverse⟩
  | .halt h s => ⟨h, s.events.reverse⟩

def run (p : Program) (gas : Nat := 100000000) : Outcome := runWith (Env.ofProgram p) gas

/-- The bytes written to fd 1, in order. -/
def Outcome.stdout (o : Outcome) : List (BitVec 8) :=
  o.events.foldr (fun e acc => match e with | .write f bs => if f = 1 then bs ++ acc else acc) []

end Tl0
