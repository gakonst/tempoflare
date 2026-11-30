/-
  tl0's core syntax: the subset of tl0 (docs/ARCHITECTURE.md, "tl0") this
  semantics covers. Values are u64 words; storage is u8 and u64 (scalars
  and fixed arrays as globals, raw bytes through load8/load64/store8/
  store64 in the arena); functions take and return words; loops carry
  fuel. Out of the core: structs, initialized globals, read/mmap/argv/
  mprotect/call2/syscall6/arena_reserve, consts (the parser folds them to
  numbers), and the Rust-style sugar (tl0c desugars it before codegen).
-/
namespace Tl0

/-- A tl0 value. BitVec 64, as Janus's W64, so x86 refinement proofs share it. -/
abbrev Word := BitVec 64

inductive Scalar where
  | u8
  | u64
  deriving Repr, BEq, DecidableEq, Inhabited

def Scalar.size : Scalar → Nat
  | .u8 => 1
  | .u64 => 8

/-- A global's type: a scalar or a fixed array of scalars. -/
inductive Ty where
  | scalar (s : Scalar)
  | array (s : Scalar) (n : Nat)
  deriving Repr, BEq, DecidableEq, Inhabited

def Ty.size : Ty → Nat
  | .scalar s => s.size
  | .array s n => n * s.size

inductive BinOp where
  | add | sub | mul | div | mod
  | band | bor | bxor | shl | shr
  | eq | ne | lt | le | gt | ge
  | land | lor
  deriving Repr, BEq, DecidableEq, Inhabited

/-- Intrinsics of the core (src-tl/tl0c/lex.tl's S_* names). -/
inductive Intr where
  | load8 | load64 | store8 | store64
  | wadd | wsub | wmul | mulhi | sar | slt | neg | bnot | rotl | rotr | bswap
  | adc | sbb | carry
  | arenaAlloc | exit | calldepth | prefetch
  deriving Repr, BEq, DecidableEq, Inhabited

def Intr.arity : Intr → Nat
  | .load8 | .load64 | .neg | .bnot | .bswap | .arenaAlloc | .exit | .prefetch => 1
  | .store8 | .store64 | .wadd | .wsub | .wmul | .mulhi | .sar | .slt | .rotl | .rotr => 2
  | .adc | .sbb => 3
  | .carry | .calldepth => 0

def Intr.name : Intr → String
  | .load8 => "load8" | .load64 => "load64" | .store8 => "store8" | .store64 => "store64"
  | .wadd => "wadd" | .wsub => "wsub" | .wmul => "wmul" | .mulhi => "mulhi"
  | .sar => "sar" | .slt => "slt" | .neg => "neg" | .bnot => "not"
  | .rotl => "rotl" | .rotr => "rotr" | .bswap => "bswap"
  | .adc => "adc" | .sbb => "sbb" | .carry => "carry"
  | .arenaAlloc => "arena_alloc" | .exit => "exit" | .calldepth => "calldepth"
  | .prefetch => "prefetch"

def Intr.all : List Intr :=
  [.load8, .load64, .store8, .store64, .wadd, .wsub, .wmul, .mulhi, .sar, .slt, .neg,
   .bnot, .rotl, .rotr, .bswap, .adc, .sbb, .carry, .arenaAlloc, .exit, .calldepth, .prefetch]

def Intr.ofName? (s : String) : Option Intr := Intr.all.find? (·.name == s)

inductive Expr where
  /-- a number (consts are folded to numbers by the parser) -/
  | num (v : Word)
  /-- a local, else a global scalar -/
  | var (x : String)
  /-- g[i] of a global array -/
  | index (g : String) (i : Expr)
  | bin (op : BinOp) (a b : Expr)
  /-- !e: 1 when e is 0, else 0 -/
  | lnot (e : Expr)
  | call (f : String) (args : List Expr)
  | intr (i : Intr) (args : List Expr)
  /-- write(fd, buf, off, len): buf names a global [u8; N]; an event -/
  | write (fd : Expr) (buf : String) (off len : Expr)
  /-- bufaddr(g), and a global array named as a call's argument: its address -/
  | addr (g : String)
  deriving Repr, BEq, Inhabited

inductive Stmt where
  /-- let x = e; -/
  | decl (x : String) (e : Expr)
  /-- x = e; for a local, else a global scalar -/
  | assign (x : String) (e : Expr)
  /-- g[i] = e; -/
  | store (g : String) (i e : Expr)
  /-- e; -/
  | expr (e : Expr)
  | ite (c : Expr) (t e : List Stmt)
  /-- while c fuel n { body } -/
  | while (c : Expr) (fuel : Nat) (body : List Stmt)
  | ret (e : Option Expr)
  | brk
  | cont
  deriving Repr, BEq, Inhabited

structure Fn where
  name : String
  params : List String
  body : List Stmt
  deriving Repr, BEq, Inhabited

structure Global where
  name : String
  ty : Ty
  deriving Repr, BEq, Inhabited

/-- A program: its globals and functions in source order (one file, or several
concatenated: the core has no priv). -/
structure Program where
  globals : List Global
  fns : List Fn
  deriving Repr, BEq, Inhabited

end Tl0
