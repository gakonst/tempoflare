#!/usr/bin/env python3
"""tests/jit_stores: the generated code that call2 runs stores no tl0
global. A driver (hash.tl, secp.tl, bls.tl, canary.tl) builds the JIT pages
and prints one "E ADDR NAME" line per call2 entry ("R LO HI NAME" for a
block whose address the code may hold as a constant), then "W", and waits;
this reads the pages from /proc/PID/mem and decodes every instruction
reachable from the entries (x86-64: legacy, REX, VEX and EVEX encodings).

Each general register is tracked as derived (from the call's arguments
rdi and rsi, from rsp, or from a declared block) or not, over the code's
control flow (jumps and calls inside the pages, a callee's written
registers and its returns' state at each return site; a join keeps what
holds on every path). A value loaded through a derived register other than
rsp counts as derived (the caller's data may hold its pointers); a value
popped or loaded from the stack does not. Every store must have a derived
base register (its index register, if any, offsets within what the base
reaches); loads are free. A rip-relative or absolute store, a scatter, an
indirect jump or call, a call or jump out of the pages, a syscall or an
encoding this file does not know fails the check.

usage: check.py DRIVER [--only NAME] [--expect-fail WORD]
"""
import re, subprocess, sys

RSP, RDI, RSI = 4, 7, 6
NOAL = 'no'                            # a slot that holds no stack address
ALL = frozenset(range(16))

class Fail(Exception):
    pass

class Insn:
    __slots__ = ('a', 'n', 'map', 'op', 'pfx', 'rex', 'w', 'vex', 'evex', 'pp', 'vvvv',
                 'mod', 'reg', 'rm', 'base', 'idx', 'rip', 'abs', 'imm', 'immsz', 'opsz16')

LEGACY = {0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65, 0x66, 0x67}

def m0_modrm(op):
    if op < 0x40:
        return (op & 7) < 4
    return op in (0x63, 0x69, 0x6B, 0xC0, 0xC1, 0xC6, 0xC7, 0xD0, 0xD1, 0xD2, 0xD3,
                  0xF6, 0xF7, 0xFE, 0xFF) or 0x80 <= op <= 0x8F

def m1_modrm(op):
    if op in (0x05, 0x06, 0x07, 0x08, 0x09, 0x0B, 0x0E, 0x77, 0xA0, 0xA1, 0xA2, 0xA8, 0xA9, 0xAA):
        return False
    if 0x30 <= op <= 0x37 or 0x80 <= op <= 0x8F or 0xC8 <= op <= 0xCF:
        return False
    return True

def decode(rd, a):
    i = Insn()
    i.a = a
    p = a
    pfx = set()
    b = rd(p, 1)[0]
    while b in LEGACY:
        pfx.add(b)
        p += 1
        b = rd(p, 1)[0]
    if 0x67 in pfx:
        raise Fail('address-size prefix at %#x' % a)
    rex = 0
    if 0x40 <= b <= 0x4F:
        rex = b
        p += 1
        b = rd(p, 1)[0]
    R = (rex >> 2) & 1
    X = (rex >> 1) & 1
    B = rex & 1
    i.w = (rex >> 3) & 1
    i.vex = i.evex = False
    i.pp = 0
    i.vvvv = None
    if b in (0xC4, 0xC5, 0x62):
        if rex:
            raise Fail('REX before VEX/EVEX at %#x' % a)
        if b == 0xC5:
            b1 = rd(p + 1, 1)[0]
            R = (~b1 >> 7) & 1; X = B = 0
            i.vvvv = (~b1 >> 3) & 15; i.pp = b1 & 3; mp = 1; i.w = 0
            p += 2
        elif b == 0xC4:
            b1, b2 = rd(p + 1, 2)
            R = (~b1 >> 7) & 1; X = (~b1 >> 6) & 1; B = (~b1 >> 5) & 1; mp = b1 & 31
            i.w = b2 >> 7; i.vvvv = (~b2 >> 3) & 15; i.pp = b2 & 3
            p += 3
        else:
            b0, b1, b2 = rd(p + 1, 3)
            R = (~b0 >> 7) & 1; X = (~b0 >> 6) & 1; B = (~b0 >> 5) & 1; mp = b0 & 7
            i.w = b1 >> 7; i.vvvv = (~b1 >> 3) & 15; i.pp = b1 & 3
            i.evex = True
            p += 4
        if mp not in (1, 2, 3):
            raise Fail('VEX/EVEX map %d at %#x' % (mp, a))
        i.vex = True
        i.map = mp
        i.op = rd(p, 1)[0]
        p += 1
        has_m = not (mp == 1 and i.op == 0x77 and not i.evex)
        immsz = 1 if (mp == 3 or (mp == 1 and (0x70 <= i.op <= 0x73 or i.op in (0xC2, 0xC4, 0xC5, 0xC6)))) else 0
    else:
        if b == 0x0F:
            b2 = rd(p + 1, 1)[0]
            if b2 == 0x38:
                i.map = 2; i.op = rd(p + 2, 1)[0]; p += 3
            elif b2 == 0x3A:
                i.map = 3; i.op = rd(p + 2, 1)[0]; p += 3
            else:
                i.map = 1; i.op = b2; p += 2
        else:
            i.map = 0; i.op = b; p += 1
        op = i.op
        if i.map == 0:
            has_m = m0_modrm(op)
        elif i.map == 1:
            has_m = m1_modrm(op)
        else:
            has_m = True
        immsz = 0
        o16 = 0x66 in pfx
        z = 2 if o16 else 4
        if i.map == 0:
            if op < 0x40 and (op & 7) == 4: immsz = 1
            elif op < 0x40 and (op & 7) == 5: immsz = z
            elif op in (0x6A, 0x6B, 0x80, 0x83, 0xA8, 0xC0, 0xC1, 0xC6, 0xCD, 0xEB) or 0x70 <= op <= 0x7F or 0xB0 <= op <= 0xB7 or 0xE0 <= op <= 0xE7:
                immsz = 1
            elif op in (0x68, 0x69, 0x81, 0xA9, 0xC7):
                immsz = z
            elif op in (0xE8, 0xE9):
                immsz = 4
            elif 0xB8 <= op <= 0xBF:
                immsz = 8 if i.w else z
            elif op == 0xC2:
                immsz = 2
            elif op == 0xC8:
                immsz = 3
        elif i.map == 1:
            if 0x70 <= op <= 0x73 or op in (0xA4, 0xAC, 0xBA, 0xC2, 0xC4, 0xC5, 0xC6):
                immsz = 1
            elif 0x80 <= op <= 0x8F:
                immsz = 4
        elif i.map == 3:
            immsz = 1
    i.pfx = pfx
    i.rex = rex
    i.opsz16 = 0x66 in pfx and not i.vex
    i.mod = i.reg = i.rm = i.base = i.idx = None
    i.rip = i.abs = False
    if has_m:
        m = rd(p, 1)[0]
        p += 1
        i.mod = m >> 6
        i.reg = ((m >> 3) & 7) | (R << 3)
        rm = m & 7
        if i.mod == 3:
            i.rm = rm | (B << 3)
        else:
            disp = 0
            if rm == 4:
                sib = rd(p, 1)[0]
                p += 1
                ix = ((sib >> 3) & 7) | (X << 3)
                i.idx = None if ix == 4 else ix
                if (sib & 7) == 5 and i.mod == 0:
                    i.abs = i.idx is None
                    i.base = None
                    disp = 4
                else:
                    i.base = (sib & 7) | (B << 3)
            elif rm == 5 and i.mod == 0:
                i.rip = True
                disp = 4
            else:
                i.base = rm | (B << 3)
            if i.mod == 1:
                disp = 1
            elif i.mod == 2:
                disp = 4
            if i.base is None and not i.rip and i.idx is not None:
                i.abs = True          # [index * scale + disp32]: no base
            p += disp
    if i.map == 0 and i.op in (0xF6, 0xF7) and i.reg is not None and (i.reg & 7) in (0, 1):
        immsz = 1 if i.op == 0xF6 else (2 if i.opsz16 else 4)
    i.immsz = immsz
    i.imm = int.from_bytes(rd(p, immsz), 'little') if immsz else 0
    p += immsz
    i.n = p - a
    if i.n > 15:
        raise Fail('instruction longer than 15 bytes at %#x' % a)
    return i

def sext(v, n):
    return v - (1 << (8 * n)) if v >> (8 * n - 1) else v

# ---- what an instruction does: memory operands, registers, control ----

VSTORE1 = {0x11, 0x13, 0x17, 0x29, 0x2B, 0x7F, 0xD6, 0xE7, 0xC3}
VSTORE2 = {0x2E, 0x2F, 0x8E, 0x8A, 0x8B, 0x63, 0xA0, 0xA1, 0xA2, 0xA3, 0xF1}
VSTORE3 = {0x14, 0x15, 0x16, 0x17, 0x19, 0x1B, 0x1D, 0x39, 0x3B, 0x7D}

def writes_mem(i):
    """Whether the instruction may write its ModRM memory operand."""
    op, mp = i.op, i.map
    if mp == 0:
        if op < 0x40 and (op & 7) in (0, 1):
            return (op >> 3) != 7
        if op in (0x80, 0x81, 0x83):
            return (i.reg & 7) != 7
        if op in (0x86, 0x87, 0x88, 0x89, 0x8C, 0x8F, 0xC0, 0xC1, 0xC6, 0xC7, 0xD0, 0xD1, 0xD2, 0xD3):
            return True
        if op in (0xF6, 0xF7):
            return (i.reg & 7) in (2, 3)
        if op in (0xFE, 0xFF):
            return (i.reg & 7) in (0, 1)
        return False
    if mp == 1:
        if 0x90 <= op <= 0x9F or op in (0xAB, 0xB3, 0xBB, 0xA4, 0xA5, 0xAC, 0xAD, 0xB0, 0xB1, 0xC0, 0xC1, 0xAE, 0xC7):
            return True
        if op == 0xBA:
            return (i.reg & 7) >= 5
        if op == 0x7E:
            return i.pp == 1 if i.vex else (0x66 in i.pfx)
        return op in VSTORE1
    if mp == 2:
        return op in VSTORE2
    return op in VSTORE3

NOACCESS = {(0, 0x8D), (1, 0x18), (1, 0x1F), (1, 0x0D)}

def gpr_dsts(i):
    """General registers the instruction may write (other than through the
    special cases in step), as a list."""
    op, mp, md = i.op, i.map, i.mod
    rmr = [i.rm] if md == 3 else []
    if i.vex:
        if mp == 1:
            if op in (0x50, 0xD7, 0xC5) or (op in (0x2C, 0x2D) and i.pp in (2, 3)) or op == 0x93:
                return [i.reg]
            if op == 0x7E and i.pp == 1:
                return rmr
            return []
        if mp == 2:
            if op in (0xF2, 0xF5, 0xF7):
                return [i.reg]
            if op == 0xF3:
                return [i.vvvv]
            if op == 0xF6:
                return [i.reg, i.vvvv]
            return []
        if op == 0xF0:
            return [i.reg]
        if 0x14 <= op <= 0x17:
            return rmr
        return []
    if mp == 1:
        if op in (0x50, 0xD7, 0xC5, 0xAF, 0xB6, 0xB7, 0xBE, 0xBF, 0xBC, 0xBD, 0xB8) or 0x40 <= op <= 0x4F:
            return [i.reg]
        if op in (0x2C, 0x2D) and (0xF2 in i.pfx or 0xF3 in i.pfx):
            return [i.reg]
        if op == 0x7E and 0x66 in i.pfx:
            return rmr
        if 0x90 <= op <= 0x9F or op in (0xAB, 0xB3, 0xBB, 0xA4, 0xA5, 0xAC, 0xAD):
            return rmr
        if op == 0xBA:
            return rmr if (i.reg & 7) >= 5 else []
        if op in (0xB0, 0xB1):
            return rmr + [0]
        if op in (0xC0, 0xC1):
            return rmr + [i.reg]
        if op == 0xC7:
            return rmr
        return []
    if mp == 2:
        if op in (0xF0, 0xF1) and 0xF2 in i.pfx:
            return [i.reg]
        if op == 0xF0:
            return [i.reg]
        if op == 0xF6 and (0x66 in i.pfx or 0xF3 in i.pfx):
            return [i.reg]
        return []
    if mp == 3:
        if 0x14 <= op <= 0x17:
            return rmr
        return []
    return None

class Page:
    def __init__(self, pid, maps):
        self.f = open('/proc/%d/mem' % pid, 'rb', buffering=0)
        self.maps = maps
        self.cache = {}

    def rd(self, a, n):
        for lo, hi, perm in self.maps:
            if lo <= a and a + n <= hi:
                if 'x' not in perm:
                    raise Fail('code at %#x is not executable' % a)
                if lo not in self.cache:
                    self.f.seek(lo)
                    self.cache[lo] = self.f.read(hi - lo)
                return self.cache[lo][a - lo:a - lo + n]
        raise Fail('code at %#x is outside the generated pages' % a)

def anon_x(maps):
    return [m for m in maps if 'x' in m[2]]

class Checker:
    def __init__(self, page, regions, jit):
        self.page = page
        self.regions = regions
        self.jit = jit                 # (lo, hi) of every generated page
        self.dec = {}
        self.fn_entry = {}             # function start -> entry state
        self.fn_w = {}                 # registers it (and its callees) may write
        self.fn_x = {}                 # state at its returns (meet)
        self.fn_cs = {}                # caller slots it may store (None: any)
        self.mems = set()
        self.stores = set()

    def insn(self, a):
        if a not in self.dec:
            self.dec[a] = decode(self.page.rd, a)
        return self.dec[a]

    def in_jit(self, a):
        return any(lo <= a < hi for lo, hi in self.jit)

    def derived_const(self, v):
        return any(lo <= v < hi for lo, hi, _ in self.regions)

    def mem_check(self, i, s, where):
        if i.mod is None or i.mod == 3 or (i.map, i.op) in NOACCESS and not i.vex:
            return
        self.mems.add(i.a)
        if not writes_mem(i):
            return                     # a load: it changes nothing
        self.stores.add(i.a)
        if i.vex and i.map == 2 and 0xA0 <= i.op <= 0xA3:
            raise Fail('scatter store at %#x (%s)' % (i.a, where))
        if i.rip:
            raise Fail('rip-relative store at %#x (%s)' % (i.a, where))
        if i.abs or i.base is None:
            raise Fail('store to an absolute address at %#x (%s)' % (i.a, where))
        if i.base not in s:
            raise Fail('store through r%d, not derived from the arguments, at %#x (%s)' % (i.base, i.a, where))

    def step(self, i, st, where):
        """The state (regs, stack, alias, ide) after i, its written
        registers, its control and the caller slots it may store (a set of
        slot indices above its return address, 0 first; None: any).
        stack: the (class, register whose entry value it holds or -1) of the
        8-byte slots this function pushed or allocated, top last, None when
        not known; alias: registers that point into the stack, each with
        its exact offset from the function's entry rsp (None: unknown);
        ide: registers still holding their entry value."""
        regs, stk, al, ide = st
        stk = list(stk) if stk is not None else None
        al = dict(al)
        ide = set(ide)
        clob = set()
        op, mp = i.op, i.map
        legacy0 = mp == 0 and not i.vex
        rb = (op & 7) | ((i.rex & 1) << 3)
        D = len(stk) if stk is not None else None
        st_mem = i.mod is not None and i.mod != 3 and writes_mem(i) and not i.rip and i.base is not None
        esc = st_mem and legacy0 and op == 0x89 and (i.reg in al or i.reg == RSP)
        if legacy0 and 0x50 <= op <= 0x57 and rb == RSP:
            raise Fail('rsp pushed at %#x (%s)' % (i.a, where))
        # stores into the stack update the slots they reach (a vector store
        # covers up to 64 bytes; an EVEX disp8 is scaled by an unknown N, so
        # every N is covered)
        if esc and not (i.base == RSP or i.base in al):
            raise Fail('a stack address stored to memory at %#x (%s)' % (i.a, where))
        if st_mem and (i.base == RSP or i.base in al):
            base_off = None
            if i.base == RSP and D is not None:
                base_off = -8 * D
            elif i.base in al:
                base_off = al[i.base]
            if base_off is None or i.idx is not None or stk is None:
                if esc:
                    raise Fail('a stack address stored to memory at %#x (%s)' % (i.a, where))
                stk = None
                clob = None
            else:
                one = legacy0 or (mp == 1 and not i.vex and 0x90 <= op <= 0x9F)
                ds = self.disps_of(i)
                exact = one and len(ds) == 1
                for d in ds:
                    rel = base_off + d + 8 * D          # from the current rsp
                    if rel < 0:
                        raise Fail('store below rsp at %#x (%s)' % (i.a, where))
                    span = 8 if one else 64
                    if esc and not (exact and rel % 8 == 0 and rel // 8 < D and i.w == 1 and i.reg != RSP):
                        raise Fail('a stack address stored to memory at %#x (%s)' % (i.a, where))
                    for k in range(rel // 8, (rel + span + 7) // 8):
                        if k < D:
                            whole = exact and rel % 8 == 0 and op == 0x89 and i.w == 1
                            stk[-1 - k] = (whole and i.reg in regs, -1, (al[i.reg] if i.reg in al else None) if whole and i.reg in al else NOAL)
                        elif k == D:
                            raise Fail('store to the return address at %#x (%s)' % (i.a, where))
                        else:
                            clob.add(k - D - 1)
        if legacy0 and (0x50 <= op <= 0x57 or op in (0x68, 0x6A, 0x9C) or (op == 0xFF and i.reg is not None and (i.reg & 7) == 6)):
            if stk is not None:
                pr = 0x50 <= op <= 0x57
                stk.append((pr and rb in regs, rb if pr and rb in ide else -1, al[rb] if pr and rb in al else NOAL))
            out, wr, ctl = self.step_regs(i, regs, where)
            return self.pack(out, stk, al, ide), wr, ctl, clob
        if legacy0 and (0x58 <= op <= 0x5F or op in (0x8F, 0x9D)):
            c, idr, alo = False, -1, NOAL
            if stk:
                c, idr, alo = stk.pop()
            out, wr, ctl = self.step_regs(i, regs, where)
            out = set(out)
            if 0x58 <= op <= 0x5F:
                out.discard(rb)
                if c:
                    out.add(rb)
                al.pop(rb, None)
                if alo is not NOAL:
                    al[rb] = alo
                ide.discard(rb)
                if idr == rb:
                    ide.add(rb)        # pop restores what the push saved
            elif op == 0x8F and i.mod == 3:
                al.pop(i.rm, None)
                ide.discard(i.rm)
            out.add(RSP)
            return self.pack(out, stk, al, ide), wr, ctl, clob
        out, wr, ctl = self.step_regs(i, regs, where)
        out = set(out)
        reload_al = NOAL
        # a load from the stack: the slot's class (through an alias of
        # unknown offset: not derived)
        if legacy0 and op == 0x8B and i.mod != 3 and not i.rip and i.base is not None and (i.base == RSP or i.base in al):
            c, alo = False, NOAL
            bo = -8 * D if (i.base == RSP and D is not None) else al.get(i.base)
            if bo is not None and i.idx is None and stk is not None and i.w == 1:
                disp = self.disp_of(i)
                if disp is not None:
                    rel = bo + disp + 8 * D
                    if rel % 8 == 0 and 0 <= rel // 8 < D:
                        c, _, alo = stk[-1 - rel // 8]
            out.discard(i.reg)
            if c:
                out.add(i.reg)
            reload_al = alo
        nal = {r: o for r, o in al.items() if r not in wr}
        if legacy0 and op == 0x8B and i.mod != 3 and not i.rip and i.base is not None and (i.base == RSP or i.base in al) and reload_al is not NOAL:
            nal[i.reg] = reload_al
        if RSP in wr:
            adj = None
            if legacy0 and op in (0x81, 0x83) and i.mod == 3 and i.rm == RSP and i.w == 1 and (i.reg & 7) in (0, 5):
                v = sext(i.imm, i.immsz)
                adj = v if (i.reg & 7) == 5 else -v
            if stk is not None and adj is not None and adj % 8 == 0 and (adj >= 0 or -adj // 8 <= len(stk)):
                if adj >= 0:
                    stk.extend([(False, -1, NOAL)] * (adj // 8))
                else:
                    del stk[len(stk) + adj // 8:]
            else:
                stk = None
            out.add(RSP)
        # registers that point into the stack, with their offsets
        D2 = D
        if legacy0 and op in (0x89, 0x8B) and i.mod == 3 and i.w == 1:
            src = i.reg if op == 0x89 else i.rm
            dst = i.rm if op == 0x89 else i.reg
            if src == RSP:
                nal[dst] = -8 * D2 if D2 is not None else None
            elif src in al:
                nal[dst] = al[src]
        if legacy0 and op == 0x8D and not i.rip and i.base is not None and (i.base == RSP or i.base in al):
            bo = (-8 * D2 if D2 is not None else None) if i.base == RSP else al[i.base]
            nal[i.reg] = None if (bo is None or i.idx is not None) else bo + self.disp_of(i)
        if legacy0 and op in (0x81, 0x83) and i.mod == 3 and i.rm in al and i.w == 1 and (i.reg & 7) in (0, 5):
            o = al[i.rm]
            v = sext(i.imm, i.immsz)
            nal[i.rm] = None if o is None else (o + v if (i.reg & 7) == 0 else o - v)
        for r in wr:
            if r in al and r not in nal and r in out:
                nal[r] = None          # still a pointer into the stack, offset unknown
        nal.pop(RSP, None)
        ide -= wr
        return self.pack(out, stk, nal, ide), wr, ctl, clob

    def pack(self, out, stk, al, ide):
        return (frozenset(out), tuple(stk) if stk is not None else None, frozenset(al.items()), frozenset(ide))

    def disps_of(self, i):
        """The displacements a ModRM operand may have: one, or for an
        EVEX disp8 the byte times each N."""
        d = self.disp_of(i)
        if d is not None:
            return [d]
        b8 = self.disp8_of(i)
        return sorted(set(b8 * n for n in (1, 2, 4, 8, 16, 32, 64)))

    def disp8_of(self, i):
        b = self.page.rd(i.a, i.n)
        j = 4 + 1                       # 62 P0 P1 P2, opcode
        m = b[j]
        j += 1
        if (m & 7) == 4:
            j += 1
        return sext(b[j], 1)

    def disp_of(self, i):
        """The displacement of a ModRM memory operand (None: EVEX disp8,
        scaled by the operand size)."""
        b = self.page.rd(i.a, i.n)
        j = 0
        while b[j] in LEGACY:
            j += 1
        if 0x40 <= b[j] <= 0x4F:
            j += 1
        if b[j] in (0xC4, 0xC5, 0x62):
            j += {0xC5: 2, 0xC4: 3, 0x62: 4}[b[j]]
        elif b[j] == 0x0F:
            j += 1
            if b[j] in (0x38, 0x3A):
                j += 1
        j += 1
        m = b[j]
        j += 1
        if (m & 7) == 4:
            j += 1
        mod = m >> 6
        if mod == 1:
            return None if i.evex else sext(b[j], 1)
        if mod == 2:
            return sext(int.from_bytes(b[j:j + 4], 'little'), 4)
        return 0

    def step_regs(self, i, s, where):
        """The register classes after i, its written registers, and its
        control: ('next',), ('jmp', t), ('jcc', t), ('call', t), ('ret',),
        ('stop',)."""
        op, mp = i.op, i.map
        w64 = i.w == 1
        self.mem_check(i, s, where)
        out = set(s)
        wr = set()
        def kill(r):
            out.discard(r); wr.add(r)
        def setc(r, ok):
            wr.add(r)
            if ok: out.add(r)
            else: out.discard(r)
        nxt = i.a + i.n
        if mp == 0 and not i.vex:
            alu = op < 0x40 and (op & 7) < 6
            if alu:
                row, form = op >> 3, op & 7
                if row == 7:
                    return out, wr, ('next',)
                pm = row in (0, 5) and w64     # add / sub keep a pointer
                # add: a pointer plus anything; sub: a pointer minus anything
                if form in (0, 1):
                    if i.mod == 3:
                        setc(i.rm, pm and form == 1 and (i.rm in s or (row == 0 and i.reg in s)))
                elif form in (2, 3):
                    srcd = i.mod == 3 and i.rm in s
                    setc(i.reg, pm and form == 3 and (i.reg in s or (row == 0 and srcd)))
                else:
                    setc(0, pm and form == 5 and 0 in s)
                return out, wr, ('next',)
            if op in (0x80, 0x81, 0x83):
                if (i.reg & 7) != 7 and i.mod == 3:
                    setc(i.rm, (i.reg & 7) in (0, 5) and w64 and i.rm in s)
                return out, wr, ('next',)
            if 0x50 <= op <= 0x57 or op in (0x68, 0x6A, 0x9C, 0x9D, 0x84, 0x85, 0xA8, 0xA9, 0x90 if not i.rex & 1 else -1, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD):
                return out, wr, ('next',)
            if 0x58 <= op <= 0x5F:
                kill((op & 7) | ((i.rex & 1) << 3))
                return out, wr, ('next',)
            if 0x91 <= op <= 0x97 or op == 0x90:
                r = (op & 7) | ((i.rex & 1) << 3)
                a0, ar = 0 in s, r in s
                setc(0, ar); setc(r, a0)
                return out, wr, ('next',)
            if op in (0x63, 0x69, 0x6B, 0x8A):
                kill(i.reg); return out, wr, ('next',)
            if op in (0x86, 0x87):
                if i.mod == 3:
                    a, b = i.reg in s, i.rm in s
                    setc(i.reg, b and w64); setc(i.rm, a and w64)
                else:
                    kill(i.reg)
                return out, wr, ('next',)
            if op == 0x88:
                if i.mod == 3: kill(i.rm)
                return out, wr, ('next',)
            if op == 0x89:
                if i.mod == 3: setc(i.rm, w64 and i.reg in s)
                return out, wr, ('next',)
            if op == 0x8B:
                if i.mod == 3:
                    setc(i.reg, w64 and i.rm in s)
                else:
                    setc(i.reg, w64 and not i.rip and i.base is not None and i.base != RSP and i.base in s)
                return out, wr, ('next',)
            if op == 0x8D:
                setc(i.reg, w64 and (i.rip or (i.base is not None and i.base in s) or (i.idx is not None and i.idx in s)))
                return out, wr, ('next',)
            if op == 0x8F:
                if i.mod == 3: kill(i.rm)
                return out, wr, ('next',)
            if op in (0x98, 0x99):
                kill(0 if op == 0x98 else 2); return out, wr, ('next',)
            if op in (0xA4, 0xA5, 0xAA, 0xAB):
                self.mems.add(i.a); self.stores.add(i.a)
                if RDI not in s:
                    raise Fail('string store through rdi, not derived, at %#x (%s)' % (i.a, where))
                if 0xF3 in i.pfx or 0xF2 in i.pfx: kill(1)
                return out, wr, ('next',)
            if op in (0xAC, 0xAD):
                kill(0)
                if 0xF3 in i.pfx: kill(1)
                return out, wr, ('next',)
            if 0xB0 <= op <= 0xB7:
                kill((op & 7) | ((i.rex & 1) << 3)); return out, wr, ('next',)
            if 0xB8 <= op <= 0xBF:
                setc((op & 7) | ((i.rex & 1) << 3), self.derived_const(i.imm))
                return out, wr, ('next',)
            if op in (0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3):
                if i.mod == 3: kill(i.rm)
                return out, wr, ('next',)
            if op in (0xC6, 0xC7):
                if i.mod == 3:
                    v = sext(i.imm, i.immsz) & ((1 << 64) - 1) if op == 0xC7 else -1
                    setc(i.rm, op == 0xC7 and w64 and self.derived_const(v))
                return out, wr, ('next',)
            if op in (0xC2, 0xC3):
                return out, wr, ('ret',)
            if op == 0xC9:
                kill(5); return out, wr, ('next',)
            if op in (0xCC, 0xF4):
                return out, wr, ('stop',)
            if op in (0xE8, 0xE9, 0xEB) or 0x70 <= op <= 0x7F or 0xE0 <= op <= 0xE3:
                t = (nxt + sext(i.imm, i.immsz)) & ((1 << 64) - 1)
                if not self.in_jit(t):
                    raise Fail('branch out of the generated pages at %#x' % i.a)
                if 0xE0 <= op <= 0xE2: kill(1)
                if op == 0xE8: return out, wr, ('call', t)
                if op in (0xE9, 0xEB): return out, wr, ('jmp', t)
                return out, wr, ('jcc', t)
            if op in (0xF6, 0xF7):
                g = i.reg & 7
                if g in (2, 3):
                    if i.mod == 3: kill(i.rm)
                elif g >= 4:
                    kill(0); kill(2)
                return out, wr, ('next',)
            if op in (0xFE, 0xFF):
                g = i.reg & 7
                if g in (0, 1):
                    if i.mod == 3: setc(i.rm, op == 0xFF and w64 and i.rm in s)
                    return out, wr, ('next',)
                if g == 6:
                    return out, wr, ('next',)
                raise Fail('indirect jump or call at %#x (%s)' % (i.a, where))
            raise Fail('unknown opcode %02x at %#x (%s)' % (op, i.a, where))
        if mp == 1 and not i.vex:
            if op == 0x05:
                raise Fail('syscall at %#x (%s)' % (i.a, where))
            if op == 0x0B:
                return out, wr, ('stop',)
            if op == 0x31:
                kill(0); kill(2); return out, wr, ('next',)
            if op == 0xA2:
                for r in (0, 1, 2, 3): kill(r)
                return out, wr, ('next',)
            if op == 0x01:
                if i.mod == 3 and (i.reg & 7) == 2 and (i.rm & 7) == 0:   # xgetbv
                    kill(0); kill(2); return out, wr, ('next',)
                raise Fail('0f 01 form at %#x (%s)' % (i.a, where))
            if 0x80 <= op <= 0x8F:
                t = (nxt + sext(i.imm, 4)) & ((1 << 64) - 1)
                if not self.in_jit(t):
                    raise Fail('branch out of the generated pages at %#x' % i.a)
                return out, wr, ('jcc', t)
            if 0xC8 <= op <= 0xCF:
                kill((op & 7) | ((i.rex & 1) << 3)); return out, wr, ('next',)
            if op in (0x06, 0x07, 0x08, 0x09, 0x0E, 0x30, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0xA0, 0xA1, 0xA8, 0xA9, 0xAA):
                raise Fail('0f %02x at %#x (%s)' % (op, i.a, where))
        d = gpr_dsts(i)
        if d is None:
            raise Fail('unknown encoding map %d op %02x at %#x (%s)' % (mp, op, i.a, where))
        for r in d:
            kill(r)
        return out, wr, ('next',)

    def run(self, roots):
        """Analyze from roots {addr: name}: call2 entries get rdi, rsi and
        rsp derived."""
        e0 = (frozenset((RDI, RSI, RSP)), (), frozenset(), ALL)
        for a in roots:
            self.fn_entry[a] = e0
        self.roots = roots
        changed = True
        it = 0
        while changed:
            it += 1
            if it > 200:
                raise Fail('no fixpoint')
            changed = False
            for f in list(self.fn_entry):
                w, x, calls, cs = self.intra(f, self.fn_entry[f], roots.get(f) or ('routine %#x' % f))
                if f in roots and (cs is None or cs):
                    raise Fail('%s may store into the frame of its tl0 caller (above its return address) at entry %#x' % (roots[f], f))
                if self.fn_w.get(f) != w or self.fn_x.get(f) != x or self.fn_cs.get(f) != cs:
                    self.fn_w[f] = w
                    self.fn_x[f] = x
                    self.fn_cs[f] = cs
                    changed = True
                for g, st in calls:
                    old = self.fn_entry.get(g)
                    new = st if old is None else meet(old, st)
                    if new != old:
                        self.fn_entry[g] = new
                        changed = True

    def intra(self, f, entry, where):
        regs0, _, al0, _ = entry
        state = {f: (regs0, (), al0, ALL)}
        ides = None
        work = [f]
        wr_all = set()
        xs = None
        calls = []
        cs = set()
        while work:
            a = work.pop()
            st = state[a]
            i = self.insn(a)
            out, wr, ctl, clob = self.step(i, st, where)
            if clob is None or cs is None:
                cs = None
            else:
                cs |= clob
            wr_all |= wr
            succ = []
            nxt = a + i.n
            k = ctl[0]
            if k == 'next':
                succ.append((nxt, out))
            elif k == 'jmp':
                succ.append((ctl[1], out))
            elif k == 'jcc':
                succ.append((ctl[1], out))
                succ.append((nxt, out))
            elif k == 'call':
                g = ctl[1]
                oregs, ostk, oal, oide = out
                D = len(ostk) if ostk is not None else None
                cal = frozenset((r, (o + 8 * D + 8) if (o is not None and D is not None) else None) for r, o in oal)
                calls.append((g, (frozenset(oregs | {RSP}), (), cal, ALL)))
                gw = self.fn_w.get(g, frozenset())
                gx = self.fn_x.get(g, ALL)
                gcs = self.fn_cs.get(g, frozenset())
                wr_all |= gw
                nstk = ostk
                if gcs is None or ostk is None:
                    if gcs is None or gcs:
                        nstk = None
                        cs = None
                else:
                    nstk = list(ostk)
                    for j in gcs:
                        if j < len(nstk):
                            nstk[-1 - j] = (False, -1, NOAL)
                        else:
                            jj = j - len(nstk) - 1
                            if jj < 0:
                                raise Fail('a call at %#x stores to its return address (%s)' % (a, where))
                            if cs is not None:
                                cs.add(jj)
                    nstk = tuple(nstk)
                rs = set()
                for r in range(16):
                    if r == RSP or (r in gw and r in gx) or (r not in gw and r in oregs):
                        rs.add(r)
                succ.append((nxt, (frozenset(rs), nstk, frozenset((r, o) for r, o in oal if r not in gw), frozenset(oide - gw))))
            elif k == 'ret':
                xs = set(out[0]) if xs is None else (xs & out[0])
                ides = set(out[3]) if ides is None else (ides & out[3])
            for t, st2 in succ:
                old = state.get(t)
                new = st2 if old is None else meet(old, st2)
                if new != old:
                    state[t] = new
                    work.append(t)
        # written: what no return leaves at its entry value (rsp aside)
        w = frozenset(r for r in range(16) if r != RSP and (ides is None or r not in ides))
        if ides is None:
            w = frozenset()
        return w, frozenset(xs if xs is not None else ALL), calls, (None if cs is None else frozenset(cs))

def meet(a, b):
    ra, sa, aa, ia = a
    rb, sb, ab, ib = b
    if sa is None or sb is None or len(sa) != len(sb):
        stk = None
    else:
        stk = tuple((x[0] and y[0], x[1] if x[1] == y[1] else -1, x[2] if x[2] == y[2] else (NOAL if x[2] is NOAL and y[2] is NOAL else None)) for x, y in zip(sa, sb))
    da, db = dict(aa), dict(ab)
    al = {}
    for r in set(da) | set(db):
        if r in da and r in db and da[r] != db[r]:
            al[r] = None
        else:
            al[r] = da.get(r, db.get(r))
    return (ra & rb, stk, frozenset(al.items()), ia & ib)

def read_maps(pid):
    maps = []
    with open('/proc/%d/maps' % pid) as m:
        for line in m:
            f = line.split()
            lo, hi = (int(x, 16) for x in f[0].split('-'))
            maps.append((lo, hi, f[1]))
    return maps

def main():
    args = sys.argv[1:]
    expect = None
    if '--expect-fail' in args:
        k = args.index('--expect-fail')
        expect = args[k + 1]
        del args[k:k + 2]
    only = None
    if '--only' in args:
        k = args.index('--only')
        only = args[k + 1]
        del args[k:k + 2]
    drv = args[0]
    p = subprocess.Popen([drv], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    roots, regions = {}, []
    for line in p.stdout:
        f = line.decode().split()
        if not f:
            continue
        if f[0] == 'W':
            break
        if f[0] == 'E' and (only is None or f[2] == only):
            roots[int(f[1])] = f[2]
        elif f[0] == 'R':
            regions.append((int(f[1]), int(f[2]), f[3]))
    else:
        print('jit_stores: %s ended before W' % drv)
        return 1
    maps = read_maps(p.pid)
    jit = [(lo, hi) for lo, hi, perm in maps if 'x' in perm and any(lo <= a < hi for a in roots)]
    bad = None
    ins = 0
    try:
        ck = Checker(Page(p.pid, maps), regions, jit)
        ck.run(roots)
        ins = len(ck.dec)
    except Fail as e:
        bad = str(e)
    except IndexError:
        bad = 'truncated instruction'
    p.stdin.close()
    p.wait()
    name = drv.rsplit('/', 1)[-1]
    if expect is not None:
        if bad is not None and expect in bad:
            print('jit_stores: %s caught as expected: %s' % (name, bad))
            return 0
        print('jit_stores: FAIL: %s not caught (%s)' % (name, bad or 'passed'))
        return 1
    if bad is not None:
        m = re.search(r'0x[0-9a-f]+', bad)
        if m:
            a = int(m.group(0), 16)
            near = max([r for r in roots if r <= a] or [a])
            lo = max([l for l, h in jit if l <= a] or [a])
            bad += ' [%s + %#x, page + %#x]' % (roots.get(near, '?'), a - near, a - lo)
        print('jit_stores: FAIL: %s: %s' % (name, bad))
        return 1
    print('jit_stores: %s: %d entries (%s), %d instructions, %d memory operands, %d stores, every store through a derived register' % (
        name, len(roots), ' '.join(sorted(roots.values())), ins, len(ck.mems), len(ck.stores)))
    return 0

if __name__ == '__main__':
    sys.exit(main())
