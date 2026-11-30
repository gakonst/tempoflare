# The sender: sealing and socket writes off the consensus thread (TL_NSEND)

W6, 2026-11-30. docs/ENGINE.md section 10 budgets the network at 0.2 µs/tx
on the consensus thread. TL_NETPROF on AWS (4 x c6id.8xlarge, ~28k tx/s,
scripts/netbench/netprof.py) put the thread's network time at ~1.45 µs/tx:
seal ~0.24, open ~0.20 (after 88a9aedb's cipher), write(2) 0.13, read(2)
0.10, framing 0.08, gossip receive 0.09, plus channel 3 receive handling.
TL_NSEND moves every send's seal and write(2) to sender processes: the
consensus thread frames each message once into a shared ring and goes on.
On by default when the node has peers at start (a node without one starts
no sender); TL_NSEND=0 keeps the inline path (net/peers.tl np_send_framed
and its callers take one more branch on a global that is 0). The node
logs "node: nsend <senders> cpus <n> members <m> buf <bytes>" at start
(senders 0: none run).

## How tl runs concurrent work today

- **No CLONE_VM threads.** tl0c emits no atomics, fences or CAS, and the
  runtime's state is plain globals: the arena's bump pointer, the stdout
  and stderr buffers, every module's scratch (the cipher's JIT control
  block cp_jctl, stream.tl's ns_be, peers.tl's poll table). A thread
  sharing them would race on every helper the sender calls. store/r3.tl,
  r3_sys.tl and v3_rt.tl use fork(2), or clone(2) without CLONE_VM, with
  MAP_SHARED maps made before the fork, MADV_WIPEONFORK pages for
  handles a child must not inherit, and futex sleep and wake on shared
  words.
- **Forked processes over MAP_SHARED rings.** node/spv.tl's nd_fork (the
  mempool process), net/bstore.tl's block-store writer (fork, a bs_shm
  ring, futex), and xe (xe/xe_ring.tl: SPSC rings with roles and typed
  sessions, xe_sys.tl's JIT mfence, pinned processes). A process forked at
  start-up sees only the fds that existed then: the peer sockets are
  accepted and re-dialed later, so a forked sender would need SCM_RIGHTS
  for each, or would have to own dialing and the handshake.
- **clone(CLONE_FILES | SIGCHLD).** node/rpc_workers.tl's RPC workers and
  front workers: copy-on-write memory, one file table, so an fd the parent
  opens later is the same number in the child. tl0c proves such a clone
  (a constant flags word of CLONE_FILES, CLONE_PARENT and the exit signal:
  tl0c/safety.tl sf_sys_ok), so it needs no @trusted.
- **io_uring.** node/rpc_call.tl and the front workers' batched reads and
  sends (3c781b48). The kernel then does the write(2)s (0.13 µs/tx), but
  the cipher (0.24, the larger part) still runs on whoever submits, and
  each peer's sealed bytes still need a buffer and a completion path.

**Pick: processes cloned with CLONE_FILES | SIGCHLD, one MAP_SHARED ring.**
(a) The file table is shared, so every socket accepted or dialed later is
valid in each sender under the same number: no SCM_RIGHTS, and dialing and
handshakes stay where they are. (b) A sender owns each of its members'
connection's send direction: the handshake runs on the consensus thread as
before, which hands the established state (send key and 96-bit counter, in
the connection's NS_BYTES state) to the member's sender and never seals on
that connection again; the receive direction stays on the consensus
thread. (c) Memory is copy-on-write, so each sender has its own copy of
every global it touches (np_c, the poll table, the cipher's scratch); the
shared state is the one map (the ring, its header words, each written by
one side, and the members' buffers, each slice written by one process).
(d) The ring holds framed plaintext once per message, with the mask of the
members it goes to, so a broadcast costs the consensus thread one copy for
all peers whatever the number of senders; nq_build frames straight into
the ring, which replaces np_build's two copies (msg into npv_out, then
into np_txbuf) with one. (e) Drop, redial and shutdown are ring entries
and a getppid check (below).

## Design (net/peers.tl, "the sender")

    consensus thread                       sender s (of S): members i with i mod S == s
    np_send / np_bcast / ping              nq_run
      nq_build: frame into the ring  --->    nq_one: every entry in order, its own
      (np_take)  TAKE i gen fd state --->      cursor; entries for none of its
      (np_drop)  DROP i gen fd       --->      members stepped over
    np_poll: read, open (as before)          FRAME: np_send_framed per member of its
      nq_reap: drop members a        <---      (seal into its outbound buffer; full:
      sender gave up (dead words)              drop; NP_STUCK_MS: give up)
                                             TAKE: copy state, np_fd[i] = fd
                                             DROP: close(fd)
                                             nq_wall / nq_wait: write(2) as
                                               sockets take it (poll POLLOUT)

- **Map** (np_qmap, at npv_init, MAP_SHARED | MAP_NORESERVE, NP_SHALL =
  625 MiB of address space): NQ_HDR (8 KiB) of header words, the 64 MiB
  ring, then NP_MAX outbound buffers (NP_OCAP each), NP_MAX receive
  buffers (NP_RCAP each) and, at the next page (NP_XOFF), the consensus
  process's scratch slot (NP_XALL, 48 MiB: np_buf, npv_out and np_tx,
  NP_RCAP each a page apart; Static allocation below). Header: the head (bytes published; producer),
  one dead word per member (the generation of the connection its sender
  gave up), and per sender s a block at 4096 + 256 s: its cursor (bytes
  it consumed), its sleep word, its ready word and its counters. Each word
  has one writer. x86 keeps stores in order (TSO), so a publish is the
  entry's stores, then the head's.
- **Entries**: a 32-byte header (kind | member << 8 | members known << 16,
  length, mask or generation, fd) and the bytes, 32-byte aligned; a WRAP
  entry sends the readers to the ring's start when an entry does not fit
  before its end. FRAME (plaintext as np_build makes it, and the members'
  mask), TAKE (member, generation, fd and the connection's NS_BYTES state),
  DROP (member, generation, fd).
- **Members and senders**: member i belongs to sender i mod S for the
  whole run (np_qown), so one process seals and writes each member's
  records; every sender reads every entry and keeps the FRAME bits of its
  own members (np_qmine), and only the owner takes a TAKE or DROP. The
  producer reuses ring bytes once every sender's cursor is past them
  (nq_mintl, read only when the ring looks full), so the enqueue stays one
  copy per broadcast and one cursor per sender; a sender that stops holds
  the ring for all (the others go on with what they have).
- **Order**: entries are consumed in order, so each member's frames keep
  the order the consensus thread made them in, across every channel. A
  TAKE is queued right after the handshake (np_take), a DROP before
  (np_drop), so frames before a DROP go to the old connection and frames
  after a TAKE to the new one.
- **Hand-over**: TAKE carries the whole connection state; the owner copies
  it into its np_c[i] and seals with it from the counter the handshake
  left. The consensus thread keeps its copy for ns_open1 and never calls
  ns_seal on a handed-over connection (every send path checks np_nq
  first). np_nq_start drops a member that still has bytes queued here (a
  queue cannot move to a sender mid-record; at node start no member is
  connected yet).
- **Sockets**: past its TAKE the owner writes; on a drop the consensus
  thread forgets the fd and queues DROP, and the owner closes it after
  every frame queued before. Until then the number stays taken, so no
  socket accepted or dialed meanwhile reuses it while the sender may still
  write to it.
- **Backpressure**: each member's sealed records wait in its outbound
  buffer and go out as its socket takes them; the buffer is circular (a
  record that does not fit after the queued bytes goes to the buffer's
  start when it fits below them, np_ow marking the wrap, and the writes
  cross the wrap in two sendto(2)s), so queued bytes never move; a frame
  that fits neither place is a drop (np_qdrops), and a member without
  progress for NP_STUCK_MS is given up. A member its sender gives up
  (stuck, or a failed write) is named in its dead word and stops being
  written; np_poll drops it on the consensus thread (nq_reap), which
  queues the DROP. A frame the full ring refuses is a drop for each member
  it was for (np_qfull); NQ_RESV (1 MiB) of the ring is kept for TAKE and
  DROP, which wait about a second for room (NQ_YIELDS yields, then 1 ms
  naps) before the senders count as stuck.
- **Writes**: a sender seals a batch of entries (up to NQ_BATCH), then
  writes each of its members' queues (nq_wall), so several small records
  go out in one write(2); a record of NQ_BIG (64 KiB) or more is written
  as soon as it is sealed.
- **Wake-ups**: NQ_SPIN_US (50 µs) past its last entry a sender sets its
  sleep word, looks once more, and sleeps in poll(2) on its own eventfd
  and the sockets with queued bytes (POLLOUT); a publish writes the
  eventfd of each sleeping sender owning a member in the entry's mask
  (kicks), and a full ring wakes every sleeping sender behind the head once
  per head (nq_nudge). A kick costs the consensus thread a write(2) and the
  sender's wake-up, so a burst pays for one per sender. The reordering TSO
  allows (a load passing an earlier store) can lose a wake-up; poll's
  NQ_NAP (1 ms) timeout bounds it, and the sender counts it (lost: a
  timed-out sleep whose next batch had an entry of its members).
- **Shutdown and failure**: a sender exits (exit_group) when its parent is
  gone (getppid at every wake-up, at least each NQ_NAP). The consensus
  thread checks the senders at each ping round (wait4 WNOHANG, every
  NP_PING): one gone kills and reaps the others (before any socket they
  may write to closes), turns TL_NSEND off and drops every member, whose
  send state went with them, so they reconnect with fresh state and this
  thread seals again.
- **Start**: node/val_glue.tl vg_nsend in node_start, after the cipher's
  generated code (cp_use_jit) and TL_NETPROF, so the senders inherit both,
  and before the mempool process forks: the buffers' size (below), then S
  (below), then np_nq_start(S), which waits until every sender has faulted
  its memory in (its ready word) so no frame meets a ring held by a
  start-up.

## Sizing (lib/layout.tl, pool LY_NSEND)

The senders are one of layout's pools (lib/layout.tl, the "Counts" table):
layout computes the count from the machine it probed, node/val_glue.tl
vg_nsend passes in the members, which only the node knows:

    S = clamp(min((f - R) / k, ceil(m / M)), 1, m)      and at most NQ_SMAX (16)

- f: layout's pool CPUs (ly_pool, the same figure its front workers use):
  the CPUs of the affinity mask, at most cgroup v2's cpu.max (quota /
  period, rounded up), less the cores layout reserved for hot roles.
- R: the hot roles that want a core each (the consensus thread, the leader
  and the sealer), 3 (LY_NS_RES) less the cores ly_hot already reserved
  for them, since f excludes those: 3 in the validator, which reserves
  none today (only xe's intake pins itself), so neither do the senders:
  this only sizes. With all three reserved, R = 0.
- k = 4 (LY_NS_K): at most one sender per 4 spare CPUs.
- M = 4 (LY_NS_M): members per sender. On AWS a sender sealed and wrote
  ~0.37 µs/tx for 3 members (~0.12 per member), about 1% of a core at 28k
  tx/s. Four members are ~0.5 µs/tx, half a core at 1M tx/s *(est.)*.
  More senders than that only add wake-ups: on a 48-CPU box with 6 members,
  one sender per member (the first version of this formula) slept ~6x as
  often as one sender and lost 250 wake-ups a run against 5, with no gain.
- m: the node's members other than itself at start (np_n less itself),
  layout's ly_nsend(m); ly_count(LY_NSEND) is ly_nsend(0), the CPU part
  alone (no member cap), which the "layout:" line prints starred for a
  process that started none. None: no sender (TL_NSEND on or not), and no
  network buffer is faulted in.
- TL_NSEND_N=<n> sets S; TL_NSEND=0 turns the senders off. Either way the
  count that runs (0 when none) goes back through ly_use, so the startup
  line's nsend= is what runs; "node: nsend S cpus f members m buf B" says
  the same with f and m.
- Each sender narrows itself to layout's pool CPUs (ly_child) after its
  clone, as every pool worker does; with no core reserved that does
  nothing.

On this hosted Hand (4 CPUs, no cpu.max quota): f = 4, (4 - 3) / 4 = 0, so
S = 1. On a c6id.8xlarge (32 vCPUs, 3 members): min(7, 1) = 1. On a 48-CPU
box with 6 members: min(11, 2) = 2.

## Static allocation

Nothing the network uses is allocated or first faulted after start-up:

- npv_init maps the one shared map (address space only, NORESERVE): the
  ring and every member's buffers, NP_MAX of each, instead of the
  outbound and receive buffers np_take and the sender used to allocate
  (mem_alloc8) at a member's first connection.
- np_static (node start) faults in every receive buffer in the consensus
  process (a node with no other member faults in none: np_cap_set); np_static_ob does the outbound buffers when no sender runs.
  np_nq_start faults in the ring in the consensus process, and each sender
  faults in the ring (read) and its own members' outbound buffers before
  its first entry: a fork or clone copies no page tables of a shared
  mapping, so each process touches what it uses itself. The buffers are
  shared, not private, so a fork of the consensus process after start-up
  (the mempool process, builders) makes none of their pages copy-on-write.
- The consensus process's per-message scratch is in the shared map too:
  np_buf (each record's plaintext, ns_open1's output in np_read), npv_out
  and np_tx (np_build's payload and framed message, used without senders,
  and the inline pings) are its scratch slot (np_xsl; npv_init's only
  assignments of them, so they stay span globals), instead of three
  mem_alloc8 blocks, and node/val_glue.tl vg_nsend faults the slot in at
  start (node/hex.tl nd_prefault, MADV_POPULATE_WRITE) in that process,
  before any fork. A fork write-protects every private page of the parent,
  so a private buffer written after it takes one copy-on-write fault per
  4 KiB page however it was pre-faulted: a block's record (~3.4 MB, ~850
  pages) took ~850 in np_read after every fork of a validator. Only the
  consensus process writes the slot: the senders seal from the ring into
  their members' outbound buffers and never frame, open or build, and no
  child of the consensus process reads or sends (the ring and the receive
  buffers were shared already on that understanding). Small fixed buffers
  stay private (net/stream.tl ns_tmp and ns_hdr, the cipher states np_c
  of 4,608 bytes per member, the poll set): a page or two each after a
  fork.
- Not moved here: the resolver's block store (net/resolver.tl rv_sbuf: RV_NS
  = 64 slots of RV_BMAX = 8 MiB, which rv_store copies every block received
  or proposed into, on the validator's thread) is a private arena block,
  so a fork write-protects it and each block's copy then faults per page
  (~850 for a 3.4 MB block). A shared mapping (net/bstore.tl bs_shm,
  NORESERVE) removes that: measured below with that variant. It belongs to
  the block store's work and is left to it.
- Not moved (private, written per block, outside net/): node/val_glue.tl
  vga_bp_rx (18 MiB, TL_BP=1 and 2: the streamed parts' transactions as
  received), vga_bp_tx (2 MiB, the part going out), vga_iqa (16 MiB, the
  intake queue of channel 6 batches) and vga_seen (2 MiB): the speculative
  build child (node/propose.tl pr_fx_child) runs the proposal path in a
  fork, and which of them it writes is not established here; a shared
  copy written there would change the validator's, so they need that
  checked (or per-process slots) first.
- Size: np_ocap_for(the memory layout found: memory.max of the cgroup or any
  ancestor, or the RAM, the smaller; lib/layout.tl ly_mib). The prefaulted
  network memory is the ring
  (64 MiB), NP_MAX receive buffers (256 MiB) and NP_MAX outbound buffers
  (16 MiB + 64 KiB each, 257 MiB): ~577 MiB per node. When that is more
  than half of that, the per-member outbound capacity is
  reduced to fit, in whole pages, down to NP_OFLOOR (16 MiB + 4 KiB: a
  largest record, NP_CAP + 36, a page up); below that (a limit under
  ~1,152 MiB) the node stops at start with "node: the memory limit leaves
  no room for the peers' buffers; MiB, needed: <limit> <need>" (exit 76).
- Each sender counts its minor page faults (/proc/self/stat's minflt, the
  value getrusage's ru_minflt reports) from the end of its start-up, read
  once a second (NQ_FMS), and the stat line prints their sum ("nsend_
  senders/faults/wraps"); a steady state adds none (Measured, below).

## Copies

- The consensus thread's one plaintext copy per message: nq_build frames
  the message straight into the ring (pp_cpy of the payload after a header
  of at most 31 bytes), once for every member it goes to. The rest of its
  send path copies nothing: np_send0 / np_send / np_bcast_skip go to
  nq_send / nq_bcast before np_build when the senders run.
- In a sender, ring to outbound buffer is the cipher's own output: ns_seal
  reads the plaintext in the ring and writes the ciphertext into the
  member's buffer (ns_seal1 -> ns_cp_seal(key, nonce, pt, n, out)); no
  other copy, for records of 64 KiB or more as for small ones.
- The outbound buffers' compaction (np_enqueue's byte loop moving queued
  bytes to the buffer's start when a record did not fit after them) is
  gone: the buffer wraps instead. A record now needs its room in one place
  (after the tail, or below the head once wrapped); the old compaction
  needed only the total, so a queue of more than ~(16 MiB - record) can
  drop a record the old one would have taken after a copy.
- With TL_NSEND=0 (inline) the old np_build path stays as it was (two
  copies, msg into npv_out then into np_txbuf).

## Counters

On every stat line with senders: " nsend
drops/stuck/dead/full/sleeps/lost/kicks" (frames dropped by a full member
queue or the full ring, members dropped as stuck, members a sender gave
up, frames the full ring refused, the senders' sleeps, lost wake-ups, and
the wake-ups the consensus thread sent) and " nsend_senders/faults/wraps"
(the senders, their minor page faults since start-up, their outbound
buffers' wraps). With TL_NETPROF the netprof part adds " netflt rd/seal
<r>/<s>" (minor faults, /proc/self/stat's minflt: <r> over np_poll's
np_read calls in the consensus process, <s> over the senders' batches of
ring entries, the seals, summed; <s> is 0 without senders, whose seal runs
inside np_send_framed's budget), " netflt_store <n>" (drivers/
sx_validator.tl vd_on_block: over rv_store's copy of each block) and " nsend_us
seal/wr/enq" and " nsend_n seal/wr/enq" (the senders' seal and write
buckets summed, their own copies of NP_PF_SEAL and NP_PF_WR, and the
consensus thread's NP_PF_ENQ: framing into the ring) and " nsend_sealed";
excl seal, wr and frame on the consensus thread stay 0.
scripts/netbench/netprof.py prints them and counts enq with the thread's
exclusive buckets.

## Budgets and ratchets

- @insns (seed/tlc build0 insns): each budget is the largest bound over
  the full, disk3, disk3_xe and xe validator builds and every test list
  that links net/peers.tl (net_resolver's and net_bstore's are the
  largest for the first two), bound on main -> here, budget main -> here:
  np_send_framed 7,502,566,425 -> 7,065,147,782 (budget 8,032,446,184 ->
  7,065,147,782: np_enqueue's compaction loop is gone); np_seal_at
  7,081,497,439 -> 7,065,147,407 (7,560,848,927 -> 7,065,147,407);
  vg_gossip_send 133,865,126,176 -> 126,866,362,368 (143,618,270,501 ->
  126,866,362,368); vgb_bp_flush 133,866,357,787 -> 126,867,593,979
  (143,619,645,923 -> 126,867,593,979). nq_build sits inside those. ns_seal,
  ns_open, cp_seal, cp_open and bp_* are untouched. No @cost.
- @trusted: -2 functions (np_g_rb and np_g_ob: the buffers are slices of
  the shared map, a span global, so the checker proves them); np_qmap maps
  the larger map. No new @trusted, no @legacy. docs/scorecard.txt
  trusted_lines 7,517 -> 7,501, trusted_fns 833 -> 831; docs/
  ARCHITECTURE.md's trusted ratchet 1,099 -> 1,097 functions, 8,935 ->
  8,919 lines.
- Halts (halts_input, input-facing halt sites): no new one. The wrapping
  queue's order is checked once where a record goes in (np_send_framed)
  and once where it goes out (np_flush); np_oused (counters only) returns
  0 for a queue those refuse; np_static_ob and nq_kick return on an index
  no caller passes; nq_sw is a contract (@pre) rather than a check;
  np_flush no longer stops after 64 partial writes (the rest goes at the
  next POLLOUT); np_enqueue's site is gone with it. vg_nsend's stop at
  start (exit 76, the memory leaves no room) is the one new site:
  4,615 on main -> 4,614 here.

- The shared scratch (the change after the above): no
  @insns budget changes (the fault reads sit in np_poll, nq_run and
  vd_on_block, under no budget; np_send_framed, np_seal_at,
  vg_gossip_send and vgb_bp_flush keep theirs), @trusted unchanged, no new halt site, static_alloc unchanged (npv_init
  is start-up), no @legacy.

## Tests

- src-tl/tests/net_nsend (drivers), twice, each in a process of its own:
  one sender with the full outbound buffer, then two senders (member 2 on
  sender 0, members 1 and 3 on sender 1) with the floor buffer
  (NP_OFLOOR). Three members dial over loopback and decrypt their own
  records: 3,000 messages sent inline, then np_nq_start hands their
  connections over mid-stream (TAKE with each state's current counter);
  nq_build frames as np_build does on every channel and epoch size;
  20,000 messages interleaved over channels 0, 1, 2, 3, 5 and 6
  (broadcast, to one, to all but one; 9 B to 300 KB; the ring wraps) all
  arrive, in order, at every member they were for; with sender 0 stopped
  (SIGSTOP) the full ring refuses frames, counted, the other sender's
  members get every frame it took meanwhile, and every frame arrives in
  order after; a member that stops reading gets drops (counted) while the
  others get everything, and stays connected; a member that stops reading
  while 100 KB messages fill its buffer gets records placed below its
  queued bytes (wraps counted) and, reading again, every message in order
  across the wrap or counted as a drop; a member cut mid-stream (two
  senders: one member of each) is dropped and the others get everything;
  it redials with a fresh handshake and gets everything after, decrypted
  from its new state.
- tests/node/val_full: the 7-player validator's start line says "node:
  nsend <n>" with n >= 1 and members 6; a lone validator
  (tests/node/pipe_devnet's one-player genesis) says "node: nsend 0 ...
  members 0".
- GROUP=tlnet (five validators, the senders on by default), bp.sh with
  TL_BP=1, and the mixed devnet: see Measured.

## Measured

Hosted Hand (4 CPUs, shared, five validators): indicative only.

- tests/node/tlnet/bp.sh (TL_BP=1, TL_NETPROF=1, the senders on by
  default): each validator "node: nsend 1 cpus 4 members 6 buf 16842752";
  digests agree, every transfer included, every proposal verified (112),
  block-part hits 112 of 112, matches 112, mismatches 0.
- Minor faults: each sender takes ~66,800 at its start-up (the ring's 64
  MiB read and its members' outbound buffers, 16 x 16 MiB, written: 4 KiB
  pages), then 8-10 more over the first seconds (first writes to its own
  copy-on-write globals after the clone), and none after: its stat line's
  faults stayed at 9, 10, 10, 10 and 8 from the first stat line to the
  last (20 s apart) on the five validators, and /proc/<pid>/stat sampled
  every 5 s over 26 s of the run gave each sender +0. (The consensus
  processes took 20-27k minor faults in the same 26 s and their mempool
  processes ~48k: page faults outside the network buffers, which this
  change does not touch.)

- Page faults per block, the scratch slot shared (the block store's rows
  are from a variant that also shared it, not in this change)
  (TL_NETPROF's netflt counters; base: the same counters on the change
  before; per block of the tip, five validators, one run each unless
  given):
  - bp.sh (SPEC unset: a forked child per speculative build, ~28 blocks
    of up to ~3,000 transactions): np_read 11.6 and 11.6 (two runs) -> 0.7,
    0.7, 0.6 and 0.7; with NONCES=12000 (larger blocks) 42.3 -> 0.9.
  - bp.sh SPEC=0 (no fork): 4.9 and 5.0 -> 0.0 (the base's are np_buf's
    first touches, ~137 pages a node).
  - verify_net.sh (disk3, no build child): 5.9 and 6.2 -> 0.4.
  - The senders' batches: 0.26-0.30 a block in both (their start-up's
    first writes; none in a steady state).
  - The block store: its first lap is first touches either way (~20 a
    block over 28 blocks); past it (bp.sh with CHUNK=60 FEED_MS=1000
    NONCES=6000: 149 blocks, the stat lines from tip 77 to 149) 6.5-7.1
    -> 2.5-3.3 a block (a slot's larger block still touches new pages),
    np_read 2.9-3.8 -> 0.4-0.9 there.
  - The vx line's flt= (the whole process, per verified block) stays at
    ~820-890 on both: on this host's blocks the network's share is small
    next to what the node faults elsewhere (~650 a block with SPEC=0 and
    empty blocks). A 3.4 MB block is ~850 pages of np_buf and ~850 of the
    store per fork: AWS shows that share.

Earlier (one sender, TL_NSEND=1, before this change), AWS (4 x
c6id.8xlarge, 4 runs): the consensus thread's network time 0.8 -> ~0.4
µs/tx (seal, write and framing off it; enq 0.045), tx/s noise (mean
-0.6%), the sender ~0.37 µs/tx sealing and writing; bench-box A/B noise;
the mixed devnet with Rust tempo and zempo green.

## What is left for 0.2 us/tx (the receive side)

On AWS's 1.45 us/tx the sender takes seal (~0.24) and write(2) (~0.13) off
the thread and turns framing (0.08, two copies) into enq (one copy into the
ring, plus a wake-up when a sender sleeps): about 1.0 us/tx is left, of
which network: open ~0.20, read(2) ~0.10, gossip receive ~0.09, enq, and
poll(2). The mirror of this design takes the next 0.3-0.4: receiver
processes (also CLONE_FILES) owning each connection's receive state
(handed over at the same TAKE) and the reads, writing opened messages into
an SPSC ring this thread polls (an eventfd in np_poll's set, as np_xfd is),
and sending channel 6 transaction batches straight to the mempool
process's ring so gossip never reaches this thread. What remains then is
the ring reads, enq and channel 3's receive handling (not network). If
kicks show up on AWS, the producer can defer channel 6 kicks to the next
np_poll (the senders' 1 ms backstop bounds the rest).
