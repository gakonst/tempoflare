/-
  exec/word.tl's 256-bit add (w_add_c_s and the w_store4 it calls), as the
  parser reads lean/examples/word_add.tl (a verbatim copy). Generated with
  tl0lean ast examples/word_add.tl; the #guard checks it is still what the
  parser reads from the copy.
-/
import Tl0.Parse

namespace Tl0.Examples

def wordAddSrc : String := "@trusted(\"passes its 32-byte word cell\") fn w_store4(d: u64, l0: u64, l1: u64, l2: u64, l3: u64) -> u64 {\n    return w_store4_s(d, l0, l1, l2, l3);\n}\n@span(d, 32) fn w_store4_s(d: u64, l0: u64, l1: u64, l2: u64, l3: u64) -> u64 {\n    store64(d, l0);\n    store64(d + 8, l1);\n    store64(d + 16, l2);\n    store64(d + 24, l3);\n    return 0;\n}\n@trusted(\"passes its three 32-byte word cells\") fn w_add_c(d: u64, a: u64, b: u64) -> u64 {\n    return w_add_c_s(d, a, b);\n}\n@span(d, 32, a, 32, b, 32) fn w_add_c_s(d: u64, a: u64, b: u64) -> u64 {\n    let a0 = load64(a);\n    let a1 = load64(a + 8);\n    let a2 = load64(a + 16);\n    let a3 = load64(a + 24);\n    let b0 = load64(b);\n    let b1 = load64(b + 8);\n    let b2 = load64(b + 16);\n    let b3 = load64(b + 24);\n    let r0 = wadd(a0, b0);\n    let c = r0 < a0;\n    let s1 = wadd(a1, b1);\n    let c1 = s1 < a1;\n    let r1 = wadd(s1, c);\n    c = c1 | (r1 < s1);\n    let s2 = wadd(a2, b2);\n    let c2 = s2 < a2;\n    let r2 = wadd(s2, c);\n    c = c2 | (r2 < s2);\n    let s3 = wadd(a3, b3);\n    let c3 = s3 < a3;\n    let r3 = wadd(s3, c);\n    c = c3 | (r3 < s3);\n    w_store4(d, r0, r1, r2, r3);\n    return c;\n}\n"

def wordAdd : Program :=
{ globals := [],
  fns := [{ name := "w_store4",
            params := ["d", "l0", "l1", "l2", "l3"],
            body := [Tl0.Stmt.ret
                       (some (Tl0.Expr.call
                          "w_store4_s"
                          [Tl0.Expr.var "d",
                           Tl0.Expr.var "l0",
                           Tl0.Expr.var "l1",
                           Tl0.Expr.var "l2",
                           Tl0.Expr.var "l3"]))] },
          { name := "w_store4_s",
            params := ["d", "l0", "l1", "l2", "l3"],
            body := [Tl0.Stmt.expr (Tl0.Expr.intr (Tl0.Intr.store64) [Tl0.Expr.var "d", Tl0.Expr.var "l0"]),
                     Tl0.Stmt.expr
                       (Tl0.Expr.intr
                         (Tl0.Intr.store64)
                         [Tl0.Expr.bin (Tl0.BinOp.add) (Tl0.Expr.var "d") (Tl0.Expr.num 0x0000000000000008#64),
                          Tl0.Expr.var "l1"]),
                     Tl0.Stmt.expr
                       (Tl0.Expr.intr
                         (Tl0.Intr.store64)
                         [Tl0.Expr.bin (Tl0.BinOp.add) (Tl0.Expr.var "d") (Tl0.Expr.num 0x0000000000000010#64),
                          Tl0.Expr.var "l2"]),
                     Tl0.Stmt.expr
                       (Tl0.Expr.intr
                         (Tl0.Intr.store64)
                         [Tl0.Expr.bin (Tl0.BinOp.add) (Tl0.Expr.var "d") (Tl0.Expr.num 0x0000000000000018#64),
                          Tl0.Expr.var "l3"]),
                     Tl0.Stmt.ret (some (Tl0.Expr.num 0x0000000000000000#64))] },
          { name := "w_add_c",
            params := ["d", "a", "b"],
            body := [Tl0.Stmt.ret
                       (some (Tl0.Expr.call "w_add_c_s" [Tl0.Expr.var "d", Tl0.Expr.var "a", Tl0.Expr.var "b"]))] },
          { name := "w_add_c_s",
            params := ["d", "a", "b"],
            body := [Tl0.Stmt.decl "a0" (Tl0.Expr.intr (Tl0.Intr.load64) [Tl0.Expr.var "a"]),
                     Tl0.Stmt.decl
                       "a1"
                       (Tl0.Expr.intr
                         (Tl0.Intr.load64)
                         [Tl0.Expr.bin (Tl0.BinOp.add) (Tl0.Expr.var "a") (Tl0.Expr.num 0x0000000000000008#64)]),
                     Tl0.Stmt.decl
                       "a2"
                       (Tl0.Expr.intr
                         (Tl0.Intr.load64)
                         [Tl0.Expr.bin (Tl0.BinOp.add) (Tl0.Expr.var "a") (Tl0.Expr.num 0x0000000000000010#64)]),
                     Tl0.Stmt.decl
                       "a3"
                       (Tl0.Expr.intr
                         (Tl0.Intr.load64)
                         [Tl0.Expr.bin (Tl0.BinOp.add) (Tl0.Expr.var "a") (Tl0.Expr.num 0x0000000000000018#64)]),
                     Tl0.Stmt.decl "b0" (Tl0.Expr.intr (Tl0.Intr.load64) [Tl0.Expr.var "b"]),
                     Tl0.Stmt.decl
                       "b1"
                       (Tl0.Expr.intr
                         (Tl0.Intr.load64)
                         [Tl0.Expr.bin (Tl0.BinOp.add) (Tl0.Expr.var "b") (Tl0.Expr.num 0x0000000000000008#64)]),
                     Tl0.Stmt.decl
                       "b2"
                       (Tl0.Expr.intr
                         (Tl0.Intr.load64)
                         [Tl0.Expr.bin (Tl0.BinOp.add) (Tl0.Expr.var "b") (Tl0.Expr.num 0x0000000000000010#64)]),
                     Tl0.Stmt.decl
                       "b3"
                       (Tl0.Expr.intr
                         (Tl0.Intr.load64)
                         [Tl0.Expr.bin (Tl0.BinOp.add) (Tl0.Expr.var "b") (Tl0.Expr.num 0x0000000000000018#64)]),
                     Tl0.Stmt.decl "r0" (Tl0.Expr.intr (Tl0.Intr.wadd) [Tl0.Expr.var "a0", Tl0.Expr.var "b0"]),
                     Tl0.Stmt.decl "c" (Tl0.Expr.bin (Tl0.BinOp.lt) (Tl0.Expr.var "r0") (Tl0.Expr.var "a0")),
                     Tl0.Stmt.decl "s1" (Tl0.Expr.intr (Tl0.Intr.wadd) [Tl0.Expr.var "a1", Tl0.Expr.var "b1"]),
                     Tl0.Stmt.decl "c1" (Tl0.Expr.bin (Tl0.BinOp.lt) (Tl0.Expr.var "s1") (Tl0.Expr.var "a1")),
                     Tl0.Stmt.decl "r1" (Tl0.Expr.intr (Tl0.Intr.wadd) [Tl0.Expr.var "s1", Tl0.Expr.var "c"]),
                     Tl0.Stmt.assign
                       "c"
                       (Tl0.Expr.bin
                         (Tl0.BinOp.bor)
                         (Tl0.Expr.var "c1")
                         (Tl0.Expr.bin (Tl0.BinOp.lt) (Tl0.Expr.var "r1") (Tl0.Expr.var "s1"))),
                     Tl0.Stmt.decl "s2" (Tl0.Expr.intr (Tl0.Intr.wadd) [Tl0.Expr.var "a2", Tl0.Expr.var "b2"]),
                     Tl0.Stmt.decl "c2" (Tl0.Expr.bin (Tl0.BinOp.lt) (Tl0.Expr.var "s2") (Tl0.Expr.var "a2")),
                     Tl0.Stmt.decl "r2" (Tl0.Expr.intr (Tl0.Intr.wadd) [Tl0.Expr.var "s2", Tl0.Expr.var "c"]),
                     Tl0.Stmt.assign
                       "c"
                       (Tl0.Expr.bin
                         (Tl0.BinOp.bor)
                         (Tl0.Expr.var "c2")
                         (Tl0.Expr.bin (Tl0.BinOp.lt) (Tl0.Expr.var "r2") (Tl0.Expr.var "s2"))),
                     Tl0.Stmt.decl "s3" (Tl0.Expr.intr (Tl0.Intr.wadd) [Tl0.Expr.var "a3", Tl0.Expr.var "b3"]),
                     Tl0.Stmt.decl "c3" (Tl0.Expr.bin (Tl0.BinOp.lt) (Tl0.Expr.var "s3") (Tl0.Expr.var "a3")),
                     Tl0.Stmt.decl "r3" (Tl0.Expr.intr (Tl0.Intr.wadd) [Tl0.Expr.var "s3", Tl0.Expr.var "c"]),
                     Tl0.Stmt.assign
                       "c"
                       (Tl0.Expr.bin
                         (Tl0.BinOp.bor)
                         (Tl0.Expr.var "c3")
                         (Tl0.Expr.bin (Tl0.BinOp.lt) (Tl0.Expr.var "r3") (Tl0.Expr.var "s3"))),
                     Tl0.Stmt.expr
                       (Tl0.Expr.call
                         "w_store4"
                         [Tl0.Expr.var "d",
                          Tl0.Expr.var "r0",
                          Tl0.Expr.var "r1",
                          Tl0.Expr.var "r2",
                          Tl0.Expr.var "r3"]),
                     Tl0.Stmt.ret (some (Tl0.Expr.var "c"))] }] }

#guard (match Parse.program wordAddSrc with | .ok p => p == wordAdd | .error _ => false)

end Tl0.Examples
