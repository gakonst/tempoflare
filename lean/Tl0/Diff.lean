/-
  The differential driver: one program through this semantics and through
  tl0c's native ELF (run with ASLR off, so the arena's mmap address is
  fixed and this semantics uses the same base), compared on how it ends
  and every byte it writes. A divergence is minimised by greedy shrinking
  (drop a statement, splice a branch or loop body, replace an expression
  by an operand or a small number) while it diverges the same way.
-/
import Tl0.Semantics
import Tl0.Parse
import Tl0.Print

namespace Tl0.Diff

structure Native where
  /-- tl0c's message when it rejected the program -/
  rejected : Option String := none
  /-- exit status (0-255), 1000 + signal (1004 a trap's SIGILL), 124 on timeout -/
  status : Nat := 0
  stdout : List (BitVec 8) := []

def sh (cmd : String) (args : Array String := #[]) : IO IO.Process.Output :=
  IO.Process.output { cmd := "sh", args := #["-c", cmd, "sh"] ++ args }

/-- Compile src with tl0c (build0) in dir and run it. -/
def runNative (tl0c dir src : String) : IO Native := do
  IO.FS.writeFile s!"{dir}/p.tl" (src ++ "\n\x1c")
  let c ← sh "\"$1\" build0 < \"$2/p.tl\" > \"$2/p.elf\"" #[tl0c, dir]
  if c.exitCode != 0 then
    return { rejected := some ((c.stderr ++ c.stdout).trimAscii.toString.take 300 |>.toString) }
  -- python3 tells a signal (a negative returncode) from an exit status of 128 or more
  let r ← sh ("chmod +x \"$1/p.elf\"; python3 -I -c 'import subprocess, sys\n" ++
    "try:\n r = subprocess.run([\"setarch\", \"x86_64\", \"-R\", sys.argv[1]], stdout=open(sys.argv[2], \"wb\"), " ++
    "stderr=subprocess.DEVNULL, timeout=20).returncode\n" ++
    "except subprocess.TimeoutExpired:\n r = 124\n" ++
    "print(r if r >= 0 else 1000 - r)' \"$1/p.elf\" \"$1/p.out\"") #[dir]
  let status := r.stdout.trimAscii.toString.toNat?.getD 999
  let out ← IO.FS.readBinFile s!"{dir}/p.out"
  return { status, stdout := out.toList.map fun b => BitVec.ofNat 8 b.toNat }

inductive Verdict where
  /-- how it ended (exit, or the trap's kind) and how many bytes it wrote -/
  | agree (kind : String) (bytes : Nat)
  | ub (why : String)
  | gas
  | rejected (msg : String)
  | diverge (key : String) (detail : String)
  deriving Repr, Inhabited

def Halt.kind : Halt → String
  | .exit _ => "exit" | .trap t => s!"trap {repr t}" | .ub _ => "ub" | .gas => "gas"

def hex (bs : List (BitVec 8)) : String :=
  String.join (bs.map fun b =>
    let n := b.toNat
    let d := fun k => if k < 10 then Char.ofNat (48 + k) else Char.ofNat (87 + k)
    String.ofList [d (n / 16), d (n % 16)])

def classify (o : Outcome) (n : Native) : Verdict :=
  match n.rejected with
  | some m => .rejected m
  | none =>
    match o.halt with
    | .ub why => .ub why
    | .gas => .gas
    | h =>
      let want := match h with | .exit c => c.toNat % 256 | _ => 1004
      let so := o.stdout
      let nk := if n.status == 1004 then "SIGILL" else if n.status == 124 then "timeout"
        else if n.status > 1000 then s!"signal {n.status - 1000}" else "exit"
      if want == n.status && so == n.stdout then .agree (Halt.kind h) so.length
      else
        let key := s!"lean {Halt.kind h} / native {nk}" ++ (if so == n.stdout then "" else " / stdout")
        let detail := s!"lean: {repr h}, stdout {so.length} bytes {hex (so.take 64)}\n" ++
          s!"native: status {n.status}, stdout {n.stdout.length} bytes {hex (n.stdout.take 64)}"
        .diverge key detail

structure Cfg where
  tl0c : String
  dir : String
  arenaBase : Nat
  gas : Nat := 50000000

def check (cfg : Cfg) (p : Program) : IO (Verdict × String) := do
  let src := Print.program p
  -- the semantics runs what Parse reads back from the very text tl0c gets
  match Parse.program src with
  | .error e => return (.ub s!"parse: {e}", src)
  | .ok p' =>
    let o := runWith (Env.ofProgram p' cfg.arenaBase) cfg.gas
    let n ← runNative cfg.tl0c cfg.dir src
    return (classify o n, src)

/-! Shrinking -/

mutual
partial def shrinkExpr : Expr → List Expr
  | .num v => if v.toNat > 1 then [.num 0, .num 1] else []
  | .var _ => [.num 0]
  | .index g i => [.num 0] ++ (shrinkExpr i).map (.index g ·)
  | .bin op a b => [a, b, .num 0] ++ (shrinkExpr a).map (.bin op · b) ++ (shrinkExpr b).map (.bin op a ·)
  | .lnot a => [a, .num 0] ++ (shrinkExpr a).map .lnot
  | .call f args => [.num 0] ++ (shrinkList args).map (.call f ·)
  | .intr i args => args ++ [.num 0] ++ (shrinkList args).map (.intr i ·)
  | .write .. => [.num 0]
  | .addr _ => []

partial def shrinkList : List Expr → List (List Expr)
  | [] => []
  | e :: es => (shrinkExpr e).map (· :: es) ++ (shrinkList es).map (e :: ·)
end

mutual
partial def shrinkStmt : Stmt → List (List Stmt)
  | .decl x e => (shrinkExpr e).map fun e => [.decl x e]
  | .assign x e => (shrinkExpr e).map fun e => [.assign x e]
  | .store g i e => (shrinkExpr i).map (fun i => [.store g i e]) ++ (shrinkExpr e).map fun e => [.store g i e]
  | .expr e => (shrinkExpr e).map fun e => [.expr e]
  | .ite c t f => [t, f] ++ (shrinkExpr c).map (fun c => [.ite c t f]) ++
      (shrinkStmts t).map (fun t => [.ite c t f]) ++ (shrinkStmts f).map fun f => [.ite c t f]
  | .while c n b => [b] ++ (shrinkExpr c).map (fun c => [.while c n b]) ++
      (shrinkStmts b).map (fun b => [.while c n b]) ++ (if n > 0 then [[.while c (n - 1) b]] else [])
  | .ret (some e) => (shrinkExpr e).map fun e => [.ret (some e)]
  | _ => []

partial def shrinkStmts : List Stmt → List (List Stmt)
  | [] => []
  | s :: ss => [ss] ++ (shrinkStmt s).map (· ++ ss) ++ (shrinkStmts ss).map (s :: ·)
end

def shrinkProgram (p : Program) : List Program :=
  let fnVariants := (List.range p.fns.length).flatMap fun k =>
    let f := p.fns[k]!
    (shrinkStmts f.body).map fun b => { p with fns := p.fns.set k { f with body := b } }
  let dropFns := (List.range p.fns.length).map fun k => { p with fns := p.fns.eraseIdx k }
  dropFns ++ fnVariants

def size (p : Program) : Nat := (Print.program p).length

/-- Greedy shrinking while the verdict keeps the same key; at most budget checks. -/
partial def minimise (cfg : Cfg) (p : Program) (key : String) (budget : Nat := 3000) : IO Program := do
  let mut cur := p
  let mut left := budget
  let mut progress := true
  while progress && left > 0 do
    progress := false
    for q in shrinkProgram cur do
      if left == 0 then break
      if size q ≥ size cur then continue
      left := left - 1
      let (v, _) ← check cfg q
      match v with
      | .diverge k _ =>
        if k == key then
          cur := q
          progress := true
          break
      | _ => pure ()
  return cur

end Tl0.Diff
