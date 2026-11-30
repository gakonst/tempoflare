/-
  A parser for tl0 source in the core subset (Tl0/Syntax.lean), the bridge
  from tl0 text to the Lean AST: the fuzzer gives tl0c and this parser the
  same text. Attributes (@total, @trusted(..), @span(..), @pre(..), ...),
  @legacy; and priv are read and dropped (attributes are checker input, not
  semantics; a @pre that a caller did not prove is a run-time check tl0c
  adds, which the core leaves out: drop @pre from code you run here).
  consts are folded to numbers. Anything outside the core is an error that
  names it.
-/
import Tl0.Semantics

namespace Tl0.Parse

inductive Tok where
  | ident (s : String)
  | num (v : Nat)
  | str (s : String)
  | p (s : String)
  | eof
  deriving Repr, BEq, Inhabited

def Tok.show : Tok → String
  | .ident s => s | .num v => toString v | .str s => s!"\"{s}\"" | .p s => s | .eof => "end of input"

def puncts : List String :=
  ["<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "->", "::",
   "(", ")", "{", "}", "[", "]", ",", ";", ":", "=", "<", ">", "+", "-", "*", "/", "%",
   "&", "|", "^", "!", ".", "@"]

def isIdStart (c : Char) : Bool := c.isAlpha || c == '_'
def isIdChar (c : Char) : Bool := c.isAlphanum || c == '_'

def escChar : Char → Option Nat
  | 'n' => some 10 | 't' => some 9 | 'r' => some 13 | '0' => some 0
  | '\\' => some 92 | '\'' => some 39 | '"' => some 34 | _ => none

partial def lex (s : String) : Except String (Array (Tok × Nat)) := do
  let cs := s.toList.toArray
  let n := cs.size
  let rec go (i line : Nat) (acc : Array (Tok × Nat)) : Except String (Array (Tok × Nat)) := do
    if i ≥ n then return acc.push (.eof, line)
    let c := cs[i]!
    if c == '\n' then go (i + 1) (line + 1) acc
    else if c.isWhitespace || c.toNat == 0x1c then go (i + 1) line acc
    else if c == '/' && i + 1 < n && cs[i+1]! == '/' then
      let mut j := i
      while j < n && cs[j]! != '\n' do j := j + 1
      go j line acc
    else if c == '/' && i + 1 < n && cs[i+1]! == '*' then
      let mut j := i + 2
      let mut l := line
      while j + 1 < n && !(cs[j]! == '*' && cs[j+1]! == '/') do
        if cs[j]! == '\n' then l := l + 1
        j := j + 1
      go (j + 2) l acc
    else if c.isDigit then
      let mut j := i
      let mut v := 0
      if c == '0' && i + 1 < n && (cs[i+1]! == 'x' || cs[i+1]! == 'X') then
        j := i + 2
        while j < n && (cs[j]!.isHexDigit || cs[j]! == '_') do
          let d := cs[j]!
          if d != '_' then
            v := v * 16 + (if d.isDigit then d.toNat - 48 else (d.toLower.toNat - 87))
          j := j + 1
      else
        while j < n && (cs[j]!.isDigit || cs[j]! == '_') do
          if cs[j]! != '_' then v := v * 10 + (cs[j]!.toNat - 48)
          j := j + 1
      go j line (acc.push (.num v, line))
    else if c == '\'' then
      if i + 2 < n && cs[i+1]! == '\\' then
        match escChar cs[i+2]! with
        | some v => if i + 3 < n && cs[i+3]! == '\'' then go (i + 4) line (acc.push (.num v, line))
                    else throw s!"line {line}: bad char literal"
        | none => throw s!"line {line}: bad escape"
      else if i + 2 < n && cs[i+2]! == '\'' then go (i + 3) line (acc.push (.num cs[i+1]!.toNat, line))
      else throw s!"line {line}: bad char literal"
    else if c == '"' then
      let mut j := i + 1
      let mut str := ""
      while j < n && cs[j]! != '"' do
        str := str.push cs[j]!
        j := j + 1
      go (j + 1) line (acc.push (.str str, line))
    else if isIdStart c then
      let mut j := i
      let mut id := ""
      while j < n && isIdChar cs[j]! do
        id := id.push cs[j]!
        j := j + 1
      go j line (acc.push (.ident id, line))
    else
      let two := if i + 1 < n then String.ofList [c, cs[i+1]!] else ""
      if puncts.contains two then go (i + 2) line (acc.push (.p two, line))
      else if puncts.contains (String.ofList [c]) then go (i + 1) line (acc.push (.p (String.ofList [c]), line))
      else throw s!"line {line}: unexpected character {c}"
  go 0 1 #[]

/-- Parser state: the tokens and the position. -/
structure PS where
  toks : Array (Tok × Nat)
  pos : Nat := 0

abbrev P := StateT PS (Except String)

def peek : P Tok := do let s ← get; return (s.toks[s.pos]?.map (·.1)).getD .eof
def peek2 : P Tok := do let s ← get; return (s.toks[s.pos + 1]?.map (·.1)).getD .eof
def line : P Nat := do let s ← get; return (s.toks[s.pos]?.map (·.2)).getD 0
def adv : P Unit := modify fun s => { s with pos := s.pos + 1 }
def fail {α} (msg : String) : P α := do
  let l ← line
  let t ← peek
  throw s!"line {l}: {msg} (at {t.show})"
def isP (x : String) : P Bool := do return (← peek) == .p x
def isKw (x : String) : P Bool := do return (← peek) == .ident x
def eatP (x : String) : P Bool := do if ← isP x then adv; return true else return false
def eatKw (x : String) : P Bool := do if ← isKw x then adv; return true else return false
def wantP (x : String) : P Unit := do unless ← eatP x do fail s!"expected {x}"
def ident : P String := do
  match ← peek with
  | .ident s => adv; return s
  | _ => fail "expected a name"

def keywords : List String :=
  ["const", "struct", "var", "fn", "let", "if", "else", "while", "fuel", "return", "break",
   "continue", "u64", "u8", "priv", "enum", "match", "unit", "sealed", "session", "for", "loop", "impl", "use"]

def binLevel : String → Option (Nat × BinOp)
  | "||" => some (1, .lor) | "&&" => some (2, .land)
  | "==" => some (3, .eq) | "!=" => some (3, .ne) | "<" => some (3, .lt)
  | "<=" => some (3, .le) | ">" => some (3, .gt) | ">=" => some (3, .ge)
  | "|" => some (4, .bor) | "^" => some (5, .bxor) | "&" => some (6, .band)
  | "<<" => some (7, .shl) | ">>" => some (7, .shr)
  | "+" => some (8, .add) | "-" => some (8, .sub)
  | "*" => some (9, .mul) | "/" => some (9, .div) | "%" => some (9, .mod)
  | _ => none

mutual
partial def expr (min : Nat) : P Expr := do
  let mut lhs ← unary
  repeat
    match ← peek with
    | .p o =>
      match binLevel o with
      | some (lv, op) =>
        if lv < min then break
        adv
        let rhs ← expr (lv + 1)
        lhs := .bin op lhs rhs
      | none => break
    | _ => break
  return lhs

partial def unary : P Expr := do
  if ← eatP "!" then return .lnot (← unary)
  let mut e ← primary
  repeat
    if ← isP "[" then
      adv
      let i ← expr 1
      wantP "]"
      match e with
      | .var g => e := .index g i
      | _ => fail "indexing something other than a global array (outside the core)"
    else if ← isP "." then fail "struct fields are outside the core"
    else break
  return e

partial def primary : P Expr := do
  match ← peek with
  | .num v =>
    adv
    if v ≥ 2 ^ 64 then fail "number does not fit in u64"
    return .num (BitVec.ofNat 64 v)
  | .p "(" => adv; let e ← expr 1; wantP ")"; return e
  | .ident n =>
    if keywords.contains n then fail s!"keyword {n} in an expression"
    adv
    if ← eatP "(" then
      let mut args := #[]
      unless ← eatP ")" do
        repeat
          args := args.push (← expr 1)
          if ← eatP ")" then break
          wantP ","
      return .call n args.toList
    return .var n
  | _ => fail "expected an expression"
end

mutual
partial def block : P (List Stmt) := do
  wantP "{"
  let mut ss := #[]
  while !(← eatP "}") do
    if (← peek) == .eof then fail "unclosed block"
    ss := ss.push (← stmt)
  return ss.toList

partial def ifRest : P Stmt := do
  let c ← expr 1
  let t ← block
  if ← eatKw "else" then
    if ← eatKw "if" then return .ite c t [← ifRest]
    return .ite c t (← block)
  return .ite c t []

partial def stmt : P Stmt := do
  if ← eatKw "let" then
    let x ← ident
    if ← eatP ":" then
      unless (← eatKw "u64") || (← eatKw "u8") do fail "a let's type must be u64 or u8"
    wantP "="
    let e ← expr 1
    wantP ";"
    return .decl x e
  if ← eatKw "if" then return ← ifRest
  if ← eatKw "while" then
    let c ← expr 1
    unless ← eatKw "fuel" do fail "expected fuel"
    let n ← match ← peek with
      | .num v => do adv; pure (Sum.inl v)
      | .ident c => do adv; pure (Sum.inr c)
      | _ => fail "expected the fuel"
    let body ← block
    match n with
    | .inl v => return .while c v body
    | .inr k => return .while (.call "__fuel" [.var k, c]) 0 body
  if ← eatKw "return" then
    if ← eatP ";" then return .ret none
    let e ← expr 1
    wantP ";"
    return .ret (some e)
  if ← eatKw "break" then wantP ";"; return .brk
  if ← eatKw "continue" then wantP ";"; return .cont
  for kw in ["match", "for", "loop"] do
    if ← isKw kw then fail s!"{kw} is outside the core"
  let lhs ← expr 1
  if ← eatP "=" then
    let rhs ← expr 1
    wantP ";"
    match lhs with
    | .var x => return .assign x rhs
    | .index g i => return .store g i rhs
    | _ => fail "assignment to something other than a name or g[i]"
  wantP ";"
  return .expr lhs
end

partial def skipParens : P Unit := do
  let mut depth := 0
  repeat
    match ← peek with
    | .p "(" => depth := depth + 1; adv
    | .p ")" => depth := depth - 1; adv; if depth == 0 then break
    | .eof => fail "unclosed attribute"
    | _ => adv

/-- Skip attributes; true for a file's @legacy; marker (consumed). -/
partial def attrs : P Unit := do
  while ← isP "@" do
    adv
    let _ ← ident
    if ← isP "(" then skipParens
    let _ ← eatP ";"

inductive Ty0 where
  | scalar (s : Scalar)
  | array (s : Scalar) (n : Sum Nat String)

partial def scalarTy : P Scalar := do
  if ← eatKw "u64" then return .u64
  if ← eatKw "u8" then return .u8
  fail "types other than u64, u8 and arrays of them are outside the core"

partial def ty : P Ty0 := do
  if ← eatP "[" then
    let s ← scalarTy
    wantP ";"
    let n ← match ← peek with
      | .num v => do adv; pure (Sum.inl v)
      | .ident c => do adv; pure (Sum.inr c)
      | _ => fail "expected an array length"
    wantP "]"
    return .array s n
  return .scalar (← scalarTy)

inductive Item where
  | const (name : String) (e : Expr)
  | var (name : String) (t : Ty0)
  | fn (f : Fn)

partial def item : P Item := do
  attrs
  let _ ← eatKw "priv"
  attrs
  if ← eatKw "const" then
    let n ← ident
    wantP "="
    let e ← expr 1
    wantP ";"
    return .const n e
  if ← eatKw "var" then
    let n ← ident
    wantP ":"
    let t ← ty
    if ← isP "=" then fail "initialized globals are outside the core"
    wantP ";"
    return .var n t
  if ← eatKw "fn" then
    let n ← ident
    wantP "("
    let mut ps := #[]
    unless ← eatP ")" do
      repeat
        ps := ps.push (← ident)
        wantP ":"
        let _ ← ty
        if ← eatP ")" then break
        wantP ","
    if ← eatP "->" then let _ ← ty
    let body ← block
    return .fn { name := n, params := ps.toList, body }
  fail "expected const, var or fn (structs, enums, units, sessions are outside the core)"

partial def items : P (Array Item) := do
  let mut acc := #[]
  repeat
    attrs
    if (← peek) == .eof then break
    acc := acc.push (← item)
  return acc

/-- Constant folding as tl0c's P::eval: a const that would trap is an error. -/
partial def cval (cs : List (String × Nat)) : Expr → Except String Nat
  | .num v => pure v.toNat
  | .var x => match cs.lookup x with
    | some v => pure v
    | none => throw s!"{x} is not a const"
  | .bin op a b => do
    let x ← cval cs a
    let y ← cval cs b
    let m := 2 ^ 64
    match op with
    | .add => if x + y < m then pure (x + y) else throw "const overflow"
    | .sub => if y ≤ x then pure (x - y) else throw "const underflow"
    | .mul => if x * y < m then pure (x * y) else throw "const overflow"
    | .div => if y = 0 then throw "const division by zero" else pure (x / y)
    | .mod => if y = 0 then throw "const division by zero" else pure (x % y)
    | .band => pure (x &&& y) | .bor => pure (x ||| y) | .bxor => pure (x ^^^ y)
    | .shl => if y ≤ 63 then pure ((x <<< y) % m) else throw "const shift"
    | .shr => if y ≤ 63 then pure (x >>> y) else throw "const shift"
    | _ => throw "comparison in a const"
  | _ => throw "not a constant expression"

structure Ctx where
  consts : List (String × Nat)
  globals : List Global
  fns : List String

def Ctx.isArray (c : Ctx) (x : String) : Bool :=
  c.globals.any fun g => g.name == x && match g.ty with | .array .. => true | _ => false

def Ctx.isU8Array (c : Ctx) (x : String) : Bool :=
  c.globals.any fun g => g.name == x && g.ty == .array .u8 (match g.ty with | .array _ n => n | _ => 0)

mutual
partial def rexpr (c : Ctx) : Expr → Except String Expr
  | .num v => pure (.num v)
  | .var x => match c.consts.lookup x with
    | some v => pure (.num (BitVec.ofNat 64 v))
    | none => pure (.var x)
  | .index g i => do pure (.index g (← rexpr c i))
  | .bin op a b => do pure (.bin op (← rexpr c a) (← rexpr c b))
  | .lnot a => do pure (.lnot (← rexpr c a))
  | .call f args => do
    if c.fns.contains f then
      let args ← args.mapM fun a => match a with
        | .var x => if c.isArray x && !(c.consts.lookup x).isSome then pure (.addr x) else rexpr c a
        | _ => rexpr c a
      return .call f args
    if f == "write" then
      match args with
      | [fd, .var b, o, l] =>
        if c.isU8Array b then return .write (← rexpr c fd) b (← rexpr c o) (← rexpr c l)
        else throw s!"write: {b} is no global [u8; N]"
      | _ => throw "write takes (fd, buf, off, len)"
    if f == "bufaddr" then
      match args with
      | [.var b] => if c.isU8Array b then return .addr b else throw s!"bufaddr: {b} is no global [u8; N]"
      | _ => throw "bufaddr takes one buffer"
    match Intr.ofName? f with
    | some i =>
      if args.length ≠ i.arity then throw s!"{f} takes {i.arity} arguments"
      return .intr i (← args.mapM (rexpr c))
    | none => throw s!"{f}: no such function in the core"
  | .intr i args => do pure (.intr i (← args.mapM (rexpr c)))
  | .write fd b o l => do pure (.write (← rexpr c fd) b (← rexpr c o) (← rexpr c l))
  | .addr g => pure (.addr g)

partial def rstmt (c : Ctx) : Stmt → Except String Stmt
  | .decl x e => do
    if (c.consts.lookup x).isSome then throw s!"let {x} shadows a const (error 117)"
    pure (.decl x (← rexpr c e))
  | .assign x e => do pure (.assign x (← rexpr c e))
  | .store g i e => do pure (.store g (← rexpr c i) (← rexpr c e))
  | .expr e => do pure (.expr (← rexpr c e))
  | .ite cnd t f => do pure (.ite (← rexpr c cnd) (← t.mapM (rstmt c)) (← f.mapM (rstmt c)))
  | .while (.call "__fuel" [.var k, cnd]) 0 body => do
    match c.consts.lookup k with
    | some v => pure (.while (← rexpr c cnd) v (← body.mapM (rstmt c)))
    | none => throw s!"fuel {k} is not a const"
  | .while cnd n body => do pure (.while (← rexpr c cnd) n (← body.mapM (rstmt c)))
  | .ret none => pure (.ret none)
  | .ret (some e) => do pure (.ret (some (← rexpr c e)))
  | .brk => pure .brk
  | .cont => pure .cont
end

def program (src : String) : Except String Program := do
  let toks ← lex src
  let (its, _) ← items.run { toks }
  let mut consts : List (String × Nat) := []
  let mut globals : Array Global := #[]
  let mut fns : Array Fn := #[]
  for it in its do
    match it with
    | .const n e =>
      let v ← cval consts e
      consts := consts ++ [(n, v)]
    | .var n t =>
      let t' ← match t with
        | .scalar s => pure (Ty.scalar s)
        | .array s (.inl k) => pure (Ty.array s k)
        | .array s (.inr k) => match consts.lookup k with
          | some v => pure (Ty.array s v)
          | none => throw s!"array length {k} is not an earlier const"
      globals := globals.push { name := n, ty := t' }
    | .fn f => fns := fns.push f
  let ctx : Ctx := { consts, globals := globals.toList, fns := fns.toList.map (·.name) }
  let fns' ← fns.toList.mapM fun f => do
    for p in f.params do
      if (consts.lookup p).isSome then throw s!"parameter {p} of {f.name} shadows a const (error 117)"
    pure { f with body := ← f.body.mapM (rstmt ctx) }
  return { globals := globals.toList, fns := fns' }

end Tl0.Parse
