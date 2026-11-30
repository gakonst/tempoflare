/-
  The core AST printed back as tl0 source tl0c compiles: binary operators
  with the fewest parentheses tl0c's precedence climbing (gen.tl's
  gen_binop levels) needs, so the two parsers' precedence is tested too.
-/
import Tl0.Syntax

namespace Tl0.Print

def BinOp.level : BinOp → Nat
  | .lor => 1 | .land => 2
  | .eq | .ne | .lt | .le | .gt | .ge => 3
  | .bor => 4 | .bxor => 5 | .band => 6 | .shl | .shr => 7
  | .add | .sub => 8 | .mul | .div | .mod => 9

def BinOp.tok : BinOp → String
  | .add => "+" | .sub => "-" | .mul => "*" | .div => "/" | .mod => "%"
  | .band => "&" | .bor => "|" | .bxor => "^" | .shl => "<<" | .shr => ">>"
  | .eq => "==" | .ne => "!=" | .lt => "<" | .le => "<=" | .gt => ">" | .ge => ">="
  | .land => "&&" | .lor => "||"

mutual
/-- e printed where an operand of level at least min is expected. -/
partial def expr (min : Nat) : Expr → String
  | .num v => toString v.toNat
  | .var x => x
  | .index g i => s!"{g}[{expr 1 i}]"
  | .bin op a b =>
    let lv := BinOp.level op
    let s := s!"{expr lv a} {BinOp.tok op} {expr (lv + 1) b}"
    if lv < min then s!"({s})" else s
  | .lnot a => s!"!{expr 10 a}"
  | .call f args => s!"{f}({args_ args})"
  | .intr i args => s!"{i.name}({args_ args})"
  | .write fd b o l => s!"write({expr 1 fd}, {b}, {expr 1 o}, {expr 1 l})"
  | .addr g => s!"bufaddr({g})"

partial def args_ (es : List Expr) : String := ", ".intercalate (es.map (expr 1))
end

/-- In a user call's arguments a global array is its name (tl0c passes its address). -/
def callArg : Expr → String
  | .addr g => g
  | e => expr 1 e

def expr' : Expr → String
  | .call f args => s!"{f}({", ".intercalate (args.map callArg)})"
  | e => expr 1 e

partial def ind (n : Nat) : String := String.ofList (List.replicate (4 * n) ' ')

mutual
partial def stmt (d : Nat) : Stmt → String
  | .decl x e => s!"{ind d}let {x} = {exprTop e};\n"
  | .assign x e => s!"{ind d}{x} = {exprTop e};\n"
  | .store g i e => s!"{ind d}{g}[{exprTop i}] = {exprTop e};\n"
  | .expr e => s!"{ind d}{exprTop e};\n"
  | .ite c t f => s!"{ind d}if {exprTop c} " ++ ifTail d t f
  | .while c n b => s!"{ind d}while {exprTop c} fuel {n} " ++ blk d b ++ "\n"
  | .ret none => s!"{ind d}return;\n"
  | .ret (some e) => s!"{ind d}return {exprTop e};\n"
  | .brk => s!"{ind d}break;\n"
  | .cont => s!"{ind d}continue;\n"

partial def ifTail (d : Nat) (t f : List Stmt) : String :=
  match f with
  | [] => blk d t ++ "\n"
  | [.ite c t2 f2] => blk d t ++ s!" else if {exprTop c} " ++ ifTail d t2 f2
  | _ => blk d t ++ " else " ++ blk d f ++ "\n"

partial def blk (d : Nat) (ss : List Stmt) : String :=
  "{\n" ++ String.join (ss.map (stmt (d + 1))) ++ ind d ++ "}"

/-- A user call's arguments print a global array by name, everywhere in e. -/
partial def exprTop (e : Expr) : String := exprU 1 e

partial def exprU (min : Nat) : Expr → String
  | .call f args => s!"{f}({", ".intercalate (args.map fun a => match a with | .addr g => g | a => exprU 1 a)})"
  | .bin op a b =>
    let lv := BinOp.level op
    let s := s!"{exprU lv a} {BinOp.tok op} {exprU (lv + 1) b}"
    if lv < min then s!"({s})" else s
  | .lnot a => s!"!{exprU 10 a}"
  | .index g i => s!"{g}[{exprU 1 i}]"
  | .intr i args => s!"{i.name}({", ".intercalate (args.map (exprU 1))})"
  | .write fd b o l => s!"write({exprU 1 fd}, {b}, {exprU 1 o}, {exprU 1 l})"
  | e => expr min e
end

def scalar : Scalar → String
  | .u8 => "u8" | .u64 => "u64"

def ty : Ty → String
  | .scalar s => scalar s
  | .array s n => s!"[{scalar s}; {n}]"

def fn (f : Fn) : String :=
  let ps := ", ".intercalate (f.params.map (· ++ ": u64"))
  s!"fn {f.name}({ps}) -> u64 " ++ blk 0 f.body ++ "\n"

def program (p : Program) : String :=
  "@legacy;\n" ++ String.join (p.globals.map fun g => s!"var {g.name}: {ty g.ty};\n") ++
    String.join (p.fns.map fn)

end Tl0.Print
