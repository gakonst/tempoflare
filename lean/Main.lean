import Tl0
import Tl0.Parse
import Tl0.Print
import Tl0.Gen
import Tl0.Diff
import Tl0.Mutate

open Tl0

def usage : String :=
  "usage: tl0lean run FILE            evaluate a core tl0 program; print its outcome\n" ++
  "       tl0lean ast FILE            print its Lean AST (Tl0.Program)\n" ++
  "       tl0lean gen SEED            print the generated program for SEED\n" ++
  "       tl0lean mutant CORPUS.tl SEED  print the mutant harness for SEED\n" ++
  "       tl0lean fuzz TL0C N SEED OUT [--calldepth] [--min=CHECKS] [CORPUS.tl ...]\n" ++
  "                                   N programs from SEED (grammar), then mutants of\n" ++
  "                                   CORPUS functions; divergences minimised into OUT\n"

def showOutcome (o : Outcome) : String :=
  s!"{repr o.halt}\nstdout {Diff.hex o.stdout}"

/-- The arena base native code gets with ASLR off. -/
def probeArena (tl0c dir : String) : IO Nat := do
  let src := "@legacy;\nvar ob: [u8; 8];\nfn main() -> u64 { let p = arena_alloc(8); let j = 0; " ++
    "while j < 8 fuel 8 { ob[j] = (p >> (8 * j)) & 255; j = j + 1; } write(1, ob, 0, 8); return 0; }\n"
  let n ← Diff.runNative tl0c dir src
  if n.stdout.length != 8 then throw (IO.userError s!"arena probe failed: {repr n.rejected} {n.status}")
  return (List.range 8).foldl (fun acc k => acc + n.stdout[k]!.toNat * 256 ^ k) 0

structure Stats where
  total : Nat := 0
  agree : Nat := 0
  ub : Nat := 0
  gas : Nat := 0
  rejected : Nat := 0
  diverge : Nat := 0
  rejects : List (String × Nat) := []
  ubs : List (String × Nat) := []
  keys : List (String × Nat) := []
  kinds : List (String × Nat) := []
  bytes : Nat := 0

def bump (xs : List (String × Nat)) (k : String) : List (String × Nat) :=
  if xs.any (·.1 == k) then xs.map fun (a, n) => if a == k then (a, n + 1) else (a, n) else xs ++ [(k, 1)]

def countOf (xs : List (String × Nat)) (k : String) : Nat := (xs.lookup k).getD 0

def firstLine (s : String) : String := ((s.splitOn "\n").headD "").take 120 |>.toString

def record (cfg : Diff.Cfg) (out : String) (st : Stats) (label : String) (p : Program)
    (v : Diff.Verdict) (budget : Nat := 3000) : IO Stats := do
  let st := { st with total := st.total + 1 }
  match v with
  | .agree k b => return { st with agree := st.agree + 1, kinds := bump st.kinds k, bytes := st.bytes + b }
  | .ub why => return { st with ub := st.ub + 1, ubs := bump st.ubs (firstLine why) }
  | .gas => return { st with gas := st.gas + 1 }
  | .rejected m => return { st with rejected := st.rejected + 1, rejects := bump st.rejects (firstLine m) }
  | .diverge key _ =>
    let n := countOf st.keys key
    let st := { st with diverge := st.diverge + 1, keys := bump st.keys key }
    if n < 3 then
      let small ← Diff.minimise cfg p key budget
      let (v2, src2) ← Diff.check cfg small
      let d2 := match v2 with | .diverge _ d => d | _ => "(no longer diverges)"
      let idx := st.diverge
      let hdr := s!"// divergence {idx}: {key}\n// from {label}\n" ++
        String.join ((d2.splitOn "\n").map (s!"// " ++ · ++ "\n"))
      IO.FS.writeFile s!"{out}/div{idx}.tl" (hdr ++ src2)
      IO.FS.writeFile s!"{out}/div{idx}.orig.tl" (Print.program p)
      IO.println s!"DIVERGE {idx} {label}: {key} -> {out}/div{idx}.tl"
      (← IO.getStdout).flush
    return st

def summary (st : Stats) : String :=
  s!"programs {st.total}: agree {st.agree}, diverge {st.diverge}, ub (not compared) {st.ub}, " ++
  s!"gas {st.gas}, rejected by tl0c {st.rejected}\n" ++
  s!"  agreeing runs ended: {st.kinds}; {st.bytes} bytes of output compared\n" ++
  String.join (st.keys.map fun (k, n) => s!"  diverge {n}: {k}\n") ++
  String.join (st.rejects.map fun (k, n) => s!"  rejected {n}: {k}\n") ++
  String.join (st.ubs.map fun (k, n) => s!"  ub {n}: {k}\n")

def fuzz (tl0c : String) (count seed : Nat) (out : String) (args : List String) : IO UInt32 := do
  let cd := args.contains "--calldepth"
  -- --min=N: at most N checks to minimise each divergence (default 3000)
  let budget := ((args.find? (·.startsWith "--min=")).bind fun a => (a.drop 6).toString.toNat?).getD 3000
  let corpus := args.filter fun a => a != "--calldepth" && !a.startsWith "--min="
  IO.FS.createDirAll out
  let dir := s!"{out}/work"
  IO.FS.createDirAll dir
  let base ← probeArena tl0c dir
  IO.println s!"arena base (ASLR off): {base}"
  let cfg : Diff.Cfg := { tl0c, dir, arenaBase := base }
  let mut st : Stats := {}
  for i in [0:count] do
    let s := seed + i
    let p := Gen.program s.toUInt64 cd
    let (v, _) ← Diff.check cfg p
    st ← record cfg out st s!"grammar seed {s}" p v budget
    if (i + 1) % 1000 == 0 then
      IO.println s!"[{i + 1}] {firstLine (summary st)}"
      (← IO.getStdout).flush
  let gram := st
  -- mutants of real functions
  let mut mst : Stats := {}
  for path in corpus do
    let src ← IO.FS.readFile path
    match Mutate.corpus src with
    | .error e => IO.println s!"corpus {path}: {e}"
    | .ok c =>
      IO.println s!"corpus {path}: {c.fns.length} core functions, {c.targets.length} targets"
      let per := count / 4 / corpus.length
      for i in [0:per] do
        let s := seed + 1000000 + i
        let p := Mutate.mutant c s.toUInt64
        let (v, _) ← Diff.check cfg p
        mst ← record cfg out mst s!"{path} mutant seed {s}" p v budget
  IO.println s!"grammar: {summary gram}"
  (← IO.getStdout).flush
  IO.println s!"mutants: {summary mst}"
  return if gram.diverge + mst.diverge == 0 then 0 else 1

def main (args : List String) : IO UInt32 := do
  match args with
  | ["run", f] =>
    match Parse.program (← IO.FS.readFile f) with
    | .error e => IO.eprintln e; return 2
    | .ok p => IO.println (showOutcome (run p)); return 0
  | ["ast", f] =>
    match Parse.program (← IO.FS.readFile f) with
    | .error e => IO.eprintln e; return 2
    | .ok p => IO.println (toString (repr p)); return 0
  | ["mutant", f, s] =>
    match Mutate.corpus (← IO.FS.readFile f) with
    | .error e => IO.eprintln e; return 2
    | .ok c => IO.print (Print.program (Mutate.mutant c s.toNat!.toUInt64)); return 0
  | ["gen", s] => IO.print (Print.program (Gen.program s.toNat!.toUInt64)); return 0
  | "fuzz" :: tl0c :: n :: s :: out :: corpus => fuzz tl0c n.toNat! s.toNat! out corpus
  | _ => IO.eprint usage; return 2
