# classify.py BIN SYMS TRACE HEAD [--show N]: a tl0 single-step trace (steptrace's output) cut into
# iterations at HEAD (hex, or auto: the lowest address of the first traced function executed at least
# 10 times, the loop's head when the trace starts at the function's entry), and the mean instructions
# per iteration by class: span (an inlined xb_r64/xb_w64 guard), fuel (a loop's fuel counter and the
# source's duplicate bound), depth (the r10 call-depth counter), call (call/ret, prologue, epilogue,
# callee-saved saves and restores, stack arguments), pushpop (expression temporaries through the
# stack), bool (a comparison materialized as 0/1 then tested), dead (a value nobody reads: a store
# helper's return 0, xor eax after prefetch), const (arithmetic on constants), addr (an address formed
# in rax instead of [base + index * scale + disp]), spill / reload (locals in the frame), move
# (register-to-register moves through the accumulator), work (the rest). --show N prints iteration N.
# Used by scripts/engine/xe_cg.sh; docs/engine/xe_codegen_gap.md explains the classes.
import sys, subprocess, re, collections
binp, symp, trace, head = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
show = int(sys.argv[6]) if len(sys.argv) > 6 else -1
out = subprocess.run(['objdump','-D','-b','binary','-mi386:x86-64','-M','intel','--insn-width=15','--adjust-vma=0x400000',binp],capture_output=True,text=True).stdout
ins = {}
for l in out.splitlines():
    m = re.match(r'\s*([0-9a-f]+):\s*(?:[0-9a-f]{2} )+\s*(.*)$', l)
    if m: ins[int(m.group(1),16)] = re.sub(r'\s+', ' ', m.group(2).strip())
syms = sorted((int(a,16), n) for a, n in (l.split() for l in open(symp)))
starts = set(a for a, n in syms)
def fn(a):
    n = '?'
    for s, nm in syms:
        if s <= a: n = nm
        else: break
    return n
tr = [int(x,16) for x in open(trace).read().split()]
if head == 'auto':
    f0 = fn(tr[0])
    cnt = collections.Counter(a for a in tr if fn(a) == f0)
    head = min(a for a, k in cnt.items() if k >= 10)
else:
    head = int(head, 16)
idx = [i for i, a in enumerate(tr) if a == head]
CS = r'(rbx|r12|r13|r14|r15|r8|r9|r11)'
def classify(seq):
    t = [ins.get(a, '??') for a in seq]
    n = len(t); c = [None]*n
    def setc(i, k):
        if 0 <= i < n and c[i] is None: c[i] = k
    for i in range(n):
        # span check of an inlined xb_r64/xb_w64: [mov rcx,N] cmp O,N ; ja ; mov rax,N ; sub rax,O ; cmp rax,0x8 ; jae
        if t[i] == 'cmp rax,0x8' and i+1 < n and t[i+1].startswith('jae') and i >= 4 and t[i-1].startswith('sub rax,') and t[i-2].startswith('mov rax,') and t[i-3].startswith('ja ') and t[i-4].startswith('cmp '):
            for j in range(i-4, i+2): c[j] = 'span'
            if i >= 5 and t[i-5].startswith('mov rcx,') and 'rcx' in t[i-4]: c[i-5] = 'span'
    for i in range(n):
        s = t[i]
        if c[i]: continue
        if re.match(r'sub QWORD PTR \[rbp-0x[0-9a-f]+\],0x1$', s) and i+1 < n and re.match(r'jb 0x4000e', t[i+1]):
            c[i] = c[i+1] = 'fuel'
        elif re.match(r'cmp r\w+,0x10000000$', s) or re.match(r'cmp QWORD PTR \[rbp-0x[0-9a-f]+\],0x10000000$', s) or (s == 'movabs rcx,0x100000000' and i+1 < n and t[i+1].endswith(',rcx')):
            # the source-level duplicate bound (i < XB_MAXQ, it < XB_MAXC) next to the real condition
            c[i] = 'fuel'
            if s.startswith('movabs'): c[i+1] = 'fuel'; setc(i+2, 'fuel')
            else: setc(i+1, 'fuel')
    for i in range(n):
        s = t[i]
        if c[i]: continue
        if re.match(r'(inc|dec) r10$', s) or re.match(r'(add|sub) r10,0x1$', s) or re.match(r'cmp r10,', s):
            c[i] = 'depth'
            if s.startswith('cmp') and i+1 < n: c[i+1] = 'depth'
    for i in range(n):
        s = t[i]
        if c[i]: continue
        a = seq[i]
        if s.startswith('call ') or s == 'ret' or s == 'push rbp' or s == 'mov rbp,rsp' or s == 'pop rbp' or s == 'mov rsp,rbp' or re.match(r'sub rsp,0x', s):
            c[i] = 'call'
        elif re.match(r'mov QWORD PTR \[rbp-0x[0-9a-f]+\],' + CS + '$', s) and any(seq[j] in starts for j in range(max(0,i-12), i+1)):
            c[i] = 'call'   # callee-saved register saves in a prologue
        elif re.match(r'mov ' + CS + r',QWORD PTR \[rbp-0x[0-9a-f]+\]$', s) and any(t[j] == 'ret' for j in range(i, min(n, i+12))):
            c[i] = 'call'   # their restores in the epilogue
        elif re.match(r'mov \w+,QWORD PTR \[rbp\+0x[0-9a-f]+\]$', s) and any(seq[j] in starts for j in range(max(0,i-16), i+1)):
            c[i] = 'call'   # stack-passed arguments loaded in the prologue
        elif re.match(r'mov (rdi|rsi|r14|rcx|rax),(rax|rcx|rdi|rsi)$', s) and (i+1 < n and t[i+1].startswith('call') or i >= 1 and t[i-1].startswith('call') or any(seq[j] in starts for j in range(max(0,i-16), i))):
            c[i] = 'call'   # argument shuffles around a call
    for i in range(n):
        s = t[i]
        if c[i]: continue
        if s == 'push rax' or s == 'pop rax':
            c[i] = 'pushpop'
        elif s == 'mov rcx,rax' and i+1 < n and t[i+1] == 'pop rax':
            c[i] = 'pushpop'
    for i in range(n):
        s = t[i]
        if c[i]: continue
        if re.match(r'set\w+ (al|r11b)$', s) and i+1 < n and t[i+1] == 'movzx eax,al':
            c[i] = 'work'; c[i+1] = 'bool'
            if i+2 < n and t[i+2].startswith('jmp'): c[i+2] = 'bool'
        elif s == 'test rax,rax' and i >= 1 and (t[i-1].startswith('jmp') or t[i-1] == 'movzx eax,al' or c[i-1] == 'bool'):
            c[i] = 'bool'
        elif re.match(r'mov eax,0x[01]$', s) and i+1 < n and re.match(r'cmp rax,0x[01]$', t[i+1]):
            c[i] = 'bool'; c[i+1] = 'bool'
            if i+2 < n and t[i+2].startswith('j'): c[i+2] = 'bool'
    for i in range(n):
        s = t[i]
        if c[i]: continue
        if (s in ('mov eax,0x0', 'xor eax,eax')) and i+1 < n and re.match(r'(mov rax,|mov eax,|xor eax,eax)', t[i+1]) and 'rax' not in t[i+1].split(',',1)[1] if ',' in t[i+1] else False:
            c[i] = 'dead'
        elif s == 'xor eax,eax' and i >= 1 and t[i-1].startswith('prefetch'):
            c[i] = 'dead'
        elif s == 'mov eax,0x0' and i >= 1 and re.match(r'mov QWORD PTR \[rax\],', t[i-1]):
            c[i] = 'dead'   # a discarded store helper's return 0
    for i in range(n):
        s = t[i]
        if c[i]: continue
        if re.match(r'sub (rax|rcx),0x1$', s) and i >= 1 and re.match(r'(movabs|mov) (rax|rcx|eax|ecx),0x', t[i-1]) and t[i-1].split()[1][:2] in (s.split()[1][:2], 'e' + s.split()[1][1]):
            c[i] = 'const'
        elif re.match(r'or rax,0x', s) and i >= 1 and re.match(r'mov eax,0x', t[i-1]):
            c[i] = 'const'
        elif re.match(r'sub rax,rcx$', s) and i >= 2 and t[i-1] == 'sub rcx,0x1' and t[i-2].startswith('movabs rcx'):
            c[i] = 'const'
    for i in range(n):
        s = t[i]
        if c[i]: continue
        m = re.match(r'mov (rax|eax|QWORD PTR \[rax\]),(QWORD PTR \[rax\]|rcx|r\w+)$', s)
        if s in ('mov rax,QWORD PTR [rax]',) or s.startswith('movzx eax,BYTE PTR [rax]') or re.match(r'mov QWORD PTR \[rax\],', s):
            # base + offset formed in rax instead of [base + index*scale + disp]
            j = i - 1
            if s.startswith('mov QWORD PTR [rax],rcx') and j >= 0 and re.match(r'mov rcx,', t[j]) and c[j] is None:
                c[j] = 'addr'; j -= 1
            k = 0
            while j >= 0 and k < 2 and c[j] is None and re.match(r'(add rax,|mov rax,(?!QWORD PTR \[rax\]))', t[j]):
                if t[j].startswith('mov rax,') and k == 0 and not t[j+1].startswith('add') and not t[j+1].startswith('mov QWORD PTR [rax]') and not t[j+1].startswith('mov rax,QWORD PTR [rax]'): break
                c[j] = 'addr'; j -= 1; k += 1
                if t[j+1].startswith('mov rax,'): break
            c[i] = 'work'
    for i in range(n):
        s = t[i]
        if c[i]: continue
        # an offset + k materialized for an inlined accessor's argument
        if re.match(r'mov rax,r\w+$', s) and i+2 < n and re.match(r'add rax,0x', t[i+1]) and re.match(r'mov (r\w+|QWORD PTR \[rbp-0x[0-9a-f]+\]),rax$', t[i+2]) and any(c[j] == 'span' for j in range(i+3, min(n, i+6))):
            c[i] = 'addr'; c[i+1] = 'addr'; c[i+2] = 'addr'
    for i in range(n):
        s = t[i]
        if c[i]: continue
        if re.match(r'mov QWORD PTR \[rbp-0x[0-9a-f]+\],(rax|rcx|0x[0-9a-f]+)$', s):
            c[i] = 'spill'
        elif re.match(r'mov (rax|rcx|eax|ecx),(DWORD|QWORD) PTR \[rbp[-+]0x[0-9a-f]+\]$', s):
            c[i] = 'reload'
        elif re.match(r'mov (r\w+|rax|rcx),(r\w+|rax|rcx)$', s) or re.match(r'mov (r\w+d|eax),(r\w+d|eax)$', s) and not s.startswith('mov eax,DWORD'):
            # moves through the accumulator: x = f(...) goes rax -> its register
            c[i] = 'move'
        else:
            c[i] = 'work'
    return t, c
its = [tr[idx[k]:idx[k+1]] for k in range(len(idx)-1)]
tot = collections.Counter(); fns = collections.Counter()
for k, it in enumerate(its):
    t, c = classify(it)
    tot.update(c)
    for a in it: fns[fn(a)] += 1
    if k == show:
        for a, s, cl in zip(it, t, c): print('%x\t%-8s %-14s %s' % (a, cl, fn(a), s))
N = len(its)
print('# %s: head %x, %d iterations, %.1f instructions each' % (trace, head, N, sum(tot.values())/N))
for k, v in tot.most_common(): print('  %-8s %7.1f' % (k, v/N))
print('  by function:', ', '.join('%s %.1f' % (f, v/N) for f, v in fns.most_common()))
