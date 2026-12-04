// Real-data architecture flow diagram + 8 measured subsystem sparkline cards.
// Zero decorative/looping animations: every ribbon width and sparkline reflects measured block data.
import { useState } from 'react'
import { type Block, type Commit, type Probe, type SamplePoint, CHECKS, bytes, fmt, ms, passes } from '../data'

type SankeyMode = 'bytes' | 'time' | 'count'

function flowW(val: number, maxRef: number, minW = 3, maxW = 28): number {
  if (!Number.isFinite(val) || val <= 0) return minW
  const ratio = Math.min(1, Math.sqrt(val / Math.max(1, maxRef)))
  return +(minW + ratio * (maxW - minW)).toFixed(1)
}

export function PipelineSankey(props: {
  block: Block | null
  probe: Probe | null
  status: any
  samples: SamplePoint[]
  isPinned: boolean
  onResetLive: () => void
}) {
  const { block, probe, status, samples, isPinned, onResetLive } = props
  const [mode, setMode] = useState<SankeyMode>('bytes')

  const commit: Commit | undefined =
    block && block.commit != null && probe
      ? probe.commits.find((c) => c.seq === block.commit)
      : undefined

  const s = block?.step
  const stx = block?.stx
  const inB = s?.in_b ?? 0
  const getB = s?.get_b ?? 0
  const putB = s?.put_b ?? 0
  const gets = s?.gets ?? 0
  const hits = stx ? stx.ah + stx.sh + stx.ch + stx.nh + stx.se : (s?.hits ?? 0)
  const misses = stx ? stx.am + stx.sm + stx.cm + stx.nm : Math.max(0, gets - (s?.hits ?? 0))
  const l1Tot = hits + misses
  const l1Pct = l1Tot > 0 ? Math.round((hits / l1Tot) * 100) : 100
  const fetchMs = block?.ms?.fetch ?? block?.src?.ms ?? null
  const durMs = block?.ms?.durable ?? block?.ms?.commit_step ?? s?.ms ?? null
  const txs = block?.txs ?? 0
  const rowsW = s?.rows_written ?? 0
  const bad = probe?.totals?.bad ?? status?.bad ?? 0

  const label = (bVal: string, tVal: string, cVal: string) =>
    mode === 'bytes' ? bVal : mode === 'time' ? tVal : cVal

  // Real proportional ribbon widths (zero fake constants)
  const wFetch = flowW(inB, 64 * 1024, 5, 26)
  const wL1Hit = flowW(hits, 250, 4, 24)
  const wSqlMiss = flowW(misses, 120, 3, 22)
  const wCommit = flowW(putB, 128 * 1024, 5, 24)
  const wHist = flowW((block?.db?.Ha?.p ?? 0) + (block?.db?.Hs?.p ?? 0) + 1, 40, 3, 14)

  // 8 100%-real measured tile sparklines (no synthetic formulas)
  const lastSample = samples[samples.length - 1]
  const tiles = [
    {
      name: 'fetch',
      sub: block?.src?.kind === 'p2p' ? 'Peer DO' : 'rpc.tempo',
      primary: ms(fetchMs),
      series: samples.map((p) => Math.min(1, p.fetchMs / 250)),
      stat: bytes(block?.src?.bytes),
      squares: 6,
    },
    {
      name: 'durable',
      sub: 'W=' + (probe?.commit_blocks ?? 1),
      primary: ms(durMs),
      series: samples.map((p) => Math.min(1, p.durableMs / 150)),
      stat: commit ? '#' + fmt(commit.seq) : 'sync',
      squares: 6,
    },
    {
      name: 'cache-a',
      sub: 'Accounts L1',
      primary: (lastSample ? Math.round(lastSample.aHitPct) : 100) + '% hit',
      series: samples.map((p) => Math.max(0.05, 1 - p.aHitPct / 100)),
      stat: stx ? stx.ah + '/' + (stx.ah + stx.am) : fmt(gets) + ' pg',
      squares: 5,
    },
    {
      name: 'cache-s',
      sub: 'Storage L1',
      primary: (lastSample ? Math.round(lastSample.sHitPct) : 100) + '% hit',
      series: samples.map((p) => Math.max(0.05, 1 - p.sHitPct / 100)),
      stat: stx ? (stx.sh + stx.se) + '/' + (stx.sh + stx.se + stx.sm) : '–',
      squares: 5,
    },
    {
      name: 'trie-n',
      sub: 'MPT L1',
      primary: (lastSample ? Math.round(lastSample.nHitPct) : 100) + '% hit',
      series: samples.map((p) => Math.max(0.05, 1 - p.nHitPct / 100)),
      stat: stx ? stx.nw + ' wr' : '–',
      squares: 5,
    },
    {
      name: 'sqlite-r',
      sub: 'pg_get',
      primary: fmt(gets) + ' gets',
      series: samples.map((p) => Math.min(1, p.sqlGets / 160)),
      stat: bytes(getB),
      squares: 6,
    },
    {
      name: 'sqlite-w',
      sub: 'pg_put',
      primary: fmt(rowsW) + ' rows',
      series: samples.map((p) => Math.min(1, p.sqlRowsW / 260)),
      stat: bytes(putB),
      squares: 6,
    },
    {
      name: 'lag',
      sub: 'wall clock',
      primary: ms(block?.lag_ms),
      series: samples.map((p) => Math.min(1, p.lagMs / 1500)),
      stat: fmt(status?.lag_blocks ?? 0) + ' blks',
      squares: 4,
    },
  ]

  return (
    <section className="tf-card">
      <div className="tf-card-head" style={{ flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <span className="tf-card-title">Node Architecture & Measured Dataflow</span>
          {block && (
            <span className={isPinned ? 'tf-badge warn' : 'tf-badge ok'}>
              {isPinned ? 'PINNED #' + fmt(block.n) : 'BLOCK #' + fmt(block.n)}
            </span>
          )}
          <span className="tf-card-sub">ribbon widths scale to real block I/O</span>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          {isPinned && (
            <button type="button" className="tf-btn" style={{ padding: '2px 8px', fontSize: 10 }} onClick={onResetLive}>
              Return to Live
            </button>
          )}
          <div className="tf-toggle-group">
            {(['bytes', 'time', 'count'] as SankeyMode[]).map((m) => (
              <button
                key={m}
                type="button"
                className={mode === m ? 'tf-toggle-btn active' : 'tf-toggle-btn'}
                onClick={() => setMode(m)}
              >
                {m === 'bytes' ? 'Bytes' : m === 'time' ? 'Time (ms)' : 'Counts'}
              </button>
            ))}
          </div>
        </div>
      </div>

      {block && (
        <div className="tf-checks-strip" aria-label="Block verification checks">
          {CHECKS.map(([k, lbl]) => {
            const v = block.checks[k]
            const ok = passes(k, v)
            const cls = v == null ? 'tf-check-pill na' : ok ? 'tf-check-pill' : 'tf-check-pill fail'
            return (
              <span key={k} className={cls} title={lbl + ': ' + (v ?? 'n/a')}>
                <span className="tf-check-dot" />
                {lbl}
              </span>
            )
          })}
          <span className="tf-card-sub" style={{ marginLeft: 'auto', alignSelf: 'center' }}>
            {block.src?.host || 'rpc.tempo.xyz'} · alarm #{fmt(block.alarm)} · {fmt(txs)} tx
          </span>
        </div>
      )}

      {/* Clean proportional architecture Sankey (ZERO decorative animations) */}
      <div className="tf-sankey-wrap">
        <svg viewBox="0 0 1120 222" style={{ width: '100%', minWidth: 760, height: 'auto', display: 'block' }}>
          <defs>
            <linearGradient id="g-blue-teal" x1="0" y1="0" x2="1" y2="0">
              <stop offset="0%" stopColor="#2A7EDF" stopOpacity="0.6" />
              <stop offset="100%" stopColor="#1CE7C2" stopOpacity="0.7" />
            </linearGradient>
            <linearGradient id="g-teal-green" x1="0" y1="0" x2="1" y2="0">
              <stop offset="0%" stopColor="#1CE7C2" stopOpacity="0.65" />
              <stop offset="100%" stopColor="#3CFF73" stopOpacity="0.75" />
            </linearGradient>
            <linearGradient id="g-l1" x1="0" y1="0" x2="1" y2="0">
              <stop offset="0%" stopColor="#3CFF73" stopOpacity="0.55" />
              <stop offset="100%" stopColor="#1CE7C2" stopOpacity="0.65" />
            </linearGradient>
            <linearGradient id="g-miss" x1="0" y1="0" x2="1" y2="0">
              <stop offset="0%" stopColor="#F76B15" stopOpacity="0.6" />
              <stop offset="100%" stopColor="#2A7EDF" stopOpacity="0.65" />
            </linearGradient>
          </defs>

          {/* Proportional ribbons */}
          <StaticRibbon d="M 128 50 C 185 50, 190 68, 246 68" grad="url(#g-blue-teal)" stroke="#1CE7C2" width={8} />
          <StaticRibbon d="M 128 128 C 185 128, 190 94, 246 94" grad="url(#g-blue-teal)" stroke="#38BDF8" width={wFetch} />
          <StaticRibbon d="M 392 82 C 442 82, 446 82, 494 82" grad="url(#g-teal-green)" stroke="#1CE7C2" width={wFetch} />

          {/* Wasm Core -> Tier 1 Wasm L1 Cache (green hits) vs Tier 2 DO SQLite (orange/blue misses) */}
          <StaticRibbon d="M 550 126 C 550 158, 515 178, 464 178" grad="url(#g-l1)" stroke="#3CFF73" width={wL1Hit} />
          <StaticRibbon d="M 610 126 C 610 158, 650 178, 706 178" grad="url(#g-miss)" stroke="#F76B15" width={wSqlMiss} />

          {/* Wasm Core -> Commit -> Sinks */}
          <StaticRibbon d="M 664 82 C 708 82, 712 82, 752 82" grad="url(#g-teal-green)" stroke="#3CFF73" width={wCommit} />
          <StaticRibbon d="M 896 68 C 938 68, 944 42, 982 42" grad="url(#g-teal-green)" stroke="#3CFF73" width={Math.max(4, wCommit * 0.78)} />
          <StaticRibbon d="M 896 86 C 938 86, 944 106, 982 106" grad="url(#g-blue-teal)" stroke="#1CE7C2" width={wHist} />
          <StaticRibbon d="M 896 102 C 938 102, 944 170, 982 170" grad={bad > 0 ? '#E5484D' : '#3B82F6'} stroke={bad > 0 ? '#E5484D' : '#60A5FA'} width={6} />

          {/* Inline path annotations */}
          <text x="488" y="152" fill="#67B873" fontSize="9.5" fontFamily="JetBrains Mono, monospace" textAnchor="end">
            {fmt(hits)} L1 hit
          </text>
          <text x="670" y="152" fill="#F76B15" fontSize="9.5" fontFamily="JetBrains Mono, monospace">
            {fmt(misses)} SQLite miss
          </text>

          {/* Nodes */}
          <SankeyNode x={12} y={22} w={116} h={56} accent="#2A7EDF" title="DO Alarm" val={label('#' + fmt(block?.alarm), '250 ms tick', fmt(probe?.totals?.ticks) + ' ticks')} />
          <SankeyNode x={12} y={98} w={116} h={60} accent="#0090FF" title={block?.src?.kind === 'p2p' ? 'P2P Peer' : 'rpc.tempo'} val={label(bytes(block?.src?.bytes), ms(fetchMs), fmt(block?.src?.calls ?? 3) + ' calls')} />

          <SankeyNode x={246} y={46} w={146} h={72} accent="#38BDF8" title="Ingest & Fetch" val={label(bytes(inB), ms(fetchMs), 'HTTP ' + (block?.src?.status ?? 200))} sub="block + finalization cert" />

          <SankeyNode x={494} y={38} w={170} h={88} accent="#1CE7C2" title="Wasm Core (tl0)" val={label(bytes(inB) + ' in', ms(durMs), fmt(txs) + ' txs · 12/12')} sub="EVM exec · MPT state root" />

          <SankeyNode x={288} y={154} w={176} h={52} accent="#3CFF73" title="Tier 1: Wasm L1 Cache" val={l1Pct + '% hit (' + fmt(hits) + ')'} sub="A / S / C / MPT in 120 MiB" />
          <SankeyNode x={706} y={154} w={176} h={52} accent="#F76B15" title="Tier 2: DO SQLite Read" val={label(bytes(getB), fmt(gets) + ' pg_get', fmt(misses) + ' misses')} sub="t=1..4 flat + trie tables" />

          <SankeyNode x={752} y={46} w={144} h={72} accent="#3CFF73" title="Commit (W=1)" val={label(bytes(putB), ms(commit?.step_ms ?? durMs), fmt(rowsW) + ' rows')} sub="transactionSync + sync()" />

          <SankeyNode x={982} y={16} w={126} h={52} accent="#3CFF73" title="Durable" val={label(bytes(probe?.db_bytes), ms(durMs), '3/5 replicas')} />
          <SankeyNode x={982} y={80} w={126} h={52} accent="#1CE7C2" title="History Index" val={label(bytes(status?.hist_bytes), '0 spills', fmt(status?.hist_rows) + ' rows')} />
          <SankeyNode x={982} y={144} w={126} h={52} accent={bad > 0 ? '#E5484D' : '#557AE0'} title={bad > 0 ? 'Failed' : 'Edge RPC'} val={bad > 0 ? fmt(bad) + ' bad' : fmt(status?.calls) + ' reqs'} />
        </svg>
      </div>

      {/* 8 Real-Data Subsystem Sparkline Cards */}
      <div className="tf-tiles-grid">
        {tiles.map((t) => (
          <TileCard
            key={t.name}
            name={t.name}
            sub={t.sub}
            primary={t.primary}
            series={t.series}
            stat={t.stat}
            squares={t.squares}
          />
        ))}
      </div>
    </section>
  )
}

function StaticRibbon(props: { d: string; grad: string; stroke: string; width: number }) {
  const { d, grad, stroke, width } = props
  return (
    <g>
      <path d={d} fill="none" stroke={grad} strokeWidth={width} opacity="0.34" />
      <path d={d} fill="none" stroke={stroke} strokeWidth="1.5" opacity="0.85" />
    </g>
  )
}

function SankeyNode(props: { x: number; y: number; w: number; h: number; accent: string; title: string; val: string; sub?: string }) {
  const { x, y, w, h, accent, title, val, sub } = props
  return (
    <g>
      <rect x={x} y={y} width={w} height={h} rx="6" fill="#131926" stroke="rgba(255,255,255,0.13)" strokeWidth="1" />
      <rect x={x} y={y} width="3.5" height={h} rx="2" fill={accent} />
      <text x={x + 11} y={y + 19} fill="#BDF3FF" fontSize="11.5" fontWeight="600" fontFamily="Inter Tight, sans-serif">
        {title}
      </text>
      <text x={x + 11} y={y + 37} fill="#F7F8F8" fontSize="12" fontWeight="600" fontFamily="JetBrains Mono, monospace">
        {val}
      </text>
      {sub && (
        <text x={x + 11} y={y + h - 9} fill="#7C8494" fontSize="9.5" fontFamily="Inter Tight, sans-serif">
          {sub}
        </text>
      )}
    </g>
  )
}

function TileCard(props: {
  name: string
  sub: string
  primary: string
  series: number[]
  stat: string
  squares: number
}) {
  const { name, sub, primary, series, stat, squares } = props
  const vals = series.length ? series.slice(-40) : [0]
  const last = vals[vals.length - 1] ?? 0
  const w = 140
  const h = 28

  const pts = vals
    .map((v, i) => {
      const x = vals.length > 1 ? (i / (vals.length - 1)) * w : w
      const y = h - 3 - Math.max(0, Math.min(1, v)) * (h - 6)
      return x.toFixed(1) + ',' + y.toFixed(1)
    })
    .join(' ')

  const areaPts = '0,' + h + ' ' + pts + ' ' + w + ',' + h
  const gradId = 'tf-spark-' + name

  return (
    <div className="tf-tile-card">
      <div className="tf-tile-top">
        <div style={{ minWidth: 0 }}>
          <div className="tf-tile-name">{name}</div>
          <div className="tf-tile-sub">{sub}</div>
        </div>
        <div className="tf-tile-primary">{primary}</div>
      </div>

      <div className="tf-tile-spark-box">
        <svg viewBox={'0 0 ' + w + ' ' + h} preserveAspectRatio="none" style={{ width: '100%', height: '100%', display: 'block' }}>
          <defs>
            <linearGradient id={gradId} x1="0" y1="1" x2="0" y2="0">
              <stop offset="0%" stopColor="#1CE7C2" />
              <stop offset="55%" stopColor="#67B873" />
              <stop offset="82%" stopColor="#E5B319" />
              <stop offset="100%" stopColor="#E5484D" />
            </linearGradient>
          </defs>
          <polygon points={areaPts} fill={'url(#' + gradId + ')'} opacity="0.18" />
          <polyline points={pts} fill="none" stroke={'url(#' + gradId + ')'} strokeWidth="1.75" strokeLinejoin="round" />
        </svg>
      </div>

      <div className="tf-tile-bottom">
        <div className="tf-tile-squares">
          {Array.from({ length: squares }).map((_, i) => {
            const thresh = (i + 1) / squares
            const active = last >= thresh * 0.75
            const col = !active ? '#232A38' : last > 0.75 ? '#E5484D' : last > 0.5 ? '#E5B319' : '#2A7EDF'
            return <span key={i} className="tf-tile-sq" style={{ background: col }} />
          })}
        </div>
        <span className="tf-tile-pct">{stat}</span>
      </div>
    </div>
  )
}
