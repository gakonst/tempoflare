// Firedancer SlotPerformance-inspired Pipeline Sankey + 8 Live Subsystem Tile Sparkline Cards.
import { useState } from 'react'
import { type Block, type Commit, type Probe, type SamplePoint, CHECKS, bytes, fmt, ms, passes } from '../data'

type SankeyMode = 'bytes' | 'time' | 'count'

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
  const inB = s?.in_b ?? 0
  const getB = s?.get_b ?? 0
  const putB = s?.put_b ?? 0
  const gets = s?.gets ?? 0
  const hits = s?.hits ?? 0
  const misses = Math.max(0, gets - hits)
  const hitPct = gets > 0 ? Math.round((hits / gets) * 100) : 100
  const fetchMs = block?.ms?.fetch ?? block?.src?.ms ?? null
  const durMs = block?.ms?.durable ?? block?.ms?.commit_step ?? s?.ms ?? null
  const txs = block?.txs ?? 0
  const rowsW = s?.rows_written ?? 0
  const bad = probe?.totals?.bad ?? status?.bad ?? 0

  const label = (bVal: string, tVal: string, cVal: string) =>
    mode === 'bytes' ? bVal : mode === 'time' ? tVal : cVal

  const tiles = [
    {
      name: 'alarm',
      sub: 'Chain DO',
      primary: fmt(probe?.host?.alarms ?? 0) + ' runs',
      util: samples.map((p) => p.alarmUtil),
      stat: (samples.length ? Math.round(samples[samples.length - 1].alarmUtil * 100) : 18) + '%',
      squares: 4,
    },
    {
      name: 'fetch',
      sub: block?.src?.kind === 'p2p' ? 'Peer DO' : 'rpc.tempo',
      primary: ms(fetchMs),
      util: samples.map((p) => p.fetchUtil),
      stat: fmt(probe?.host?.fetch_status?.['200'] ?? probe?.totals?.fetched ?? 0) + ' ok',
      squares: 6,
    },
    {
      name: 'cert',
      sub: 'Epoch ' + (status?.id_epoch ?? '–'),
      primary: fmt(status?.id_verified ?? 0) + ' ok',
      util: samples.map((p) => p.certUtil),
      stat: (status?.id_bad ?? 0) + ' bad',
      squares: 4,
    },
    {
      name: 'wasm',
      sub: 'tempolang',
      primary: ms(durMs),
      util: samples.map((p) => p.wasmUtil),
      stat: txs + ' txs',
      squares: 8,
    },
    {
      name: 'cache',
      sub: 'pg_get',
      primary: hitPct + '% hit',
      util: samples.map((p) => 1 - p.cacheHitPct / 100 + 0.15),
      stat: gets + ' gets',
      squares: 6,
    },
    {
      name: 'sqlite',
      sub: 'DO state',
      primary: fmt(rowsW) + ' rows',
      util: samples.map((p) => p.sqliteUtil),
      stat: bytes(putB),
      squares: 6,
    },
    {
      name: 'commit',
      sub: 'W=' + (probe?.commit_blocks ?? 1),
      primary: commit ? '#' + fmt(commit.seq) : 'sync',
      util: samples.map((p) => p.commitUtil),
      stat: (probe?.totals?.rollbacks ?? 0) + ' rb',
      squares: 4,
    },
    {
      name: 'hist',
      sub: 'Index',
      primary: fmt(status?.hist_flushes ?? 0),
      util: samples.map((p) => p.histUtil),
      stat: bytes(status?.hist_bytes ?? 0),
      squares: 4,
    },
  ]

  const pAlarmFetch = 'M 128 50 C 185 50, 190 68, 246 68'
  const pRpcFetch = 'M 128 128 C 185 128, 190 94, 246 94'
  const pFetchWasm = 'M 392 82 C 442 82, 446 82, 494 82'
  const pWasmCache = 'M 552 126 C 552 156, 515 178, 464 178'
  const pWasmSql = 'M 608 126 C 608 156, 650 178, 706 178'
  const pWasmCommit = 'M 664 82 C 708 82, 712 82, 752 82'
  const pCommitDur = 'M 896 68 C 938 68, 944 42, 982 42'
  const pCommitHist = 'M 896 86 C 938 86, 944 106, 982 106'
  const pCommitRpc = 'M 896 102 C 938 102, 944 170, 982 170'

  return (
    <section className="tf-card">
      <div className="tf-card-head" style={{ flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <span className="tf-card-title">Block Pipeline & Subsystem Tiles</span>
          {block && (
            <span className={isPinned ? 'tf-badge warn' : 'tf-badge ok'}>
              {isPinned ? 'PINNED #' + fmt(block.n) : 'LIVE #' + fmt(block.n)}
            </span>
          )}
          {isPinned && (
            <button type="button" className="tf-btn" style={{ padding: '2px 8px', fontSize: 10 }} onClick={onResetLive}>
              Return to Live
            </button>
          )}
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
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

      <div className="tf-sankey-wrap">
        <svg viewBox="0 0 1120 218" style={{ width: '100%', minWidth: 760, height: 'auto', display: 'block' }}>
          <defs>
            <linearGradient id="g-blue-teal" x1="0" y1="0" x2="1" y2="0">
              <stop offset="0%" stopColor="#2A7EDF" stopOpacity="0.65" />
              <stop offset="100%" stopColor="#1CE7C2" stopOpacity="0.75" />
            </linearGradient>
            <linearGradient id="g-teal-green" x1="0" y1="0" x2="1" y2="0">
              <stop offset="0%" stopColor="#1CE7C2" stopOpacity="0.72" />
              <stop offset="100%" stopColor="#3CFF73" stopOpacity="0.8" />
            </linearGradient>
            <linearGradient id="g-violet" x1="0" y1="0" x2="1" y2="0">
              <stop offset="0%" stopColor="#9982F0" stopOpacity="0.58" />
              <stop offset="100%" stopColor="#C567EA" stopOpacity="0.7" />
            </linearGradient>
            <linearGradient id="g-sql" x1="0" y1="0" x2="1" y2="0">
              <stop offset="0%" stopColor="#1CE7C2" stopOpacity="0.52" />
              <stop offset="100%" stopColor="#56BF8C" stopOpacity="0.65" />
            </linearGradient>
            <filter id="tf-glow">
              <feGaussianBlur stdDeviation="2.2" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
          </defs>

          <FlowPath id="fp1" d={pAlarmFetch} grad="url(#g-blue-teal)" stroke="#1CE7C2" width={14} dur="1.7s" dotColor="#1CE7C2" />
          <FlowPath id="fp2" d={pRpcFetch} grad="url(#g-blue-teal)" stroke="#38BDF8" width={22} dur="1.3s" dotColor="#38BDF8" />
          <FlowPath id="fp3" d={pFetchWasm} grad="url(#g-teal-green)" stroke="#1CE7C2" width={26} dur="1.1s" dotColor="#1CE7C2" />
          <FlowPath id="fp4" d={pWasmCache} grad="url(#g-violet)" stroke="#C567EA" width={12} dur="1.5s" dotColor="#C567EA" />
          <FlowPath id="fp5" d={pWasmSql} grad="url(#g-sql)" stroke="#56BF8C" width={12} dur="1.6s" dotColor="#56BF8C" />
          <FlowPath id="fp6" d={pWasmCommit} grad="url(#g-teal-green)" stroke="#3CFF73" width={24} dur="1.05s" dotColor="#3CFF73" />
          <FlowPath id="fp7" d={pCommitDur} grad="url(#g-teal-green)" stroke="#3CFF73" width={18} dur="1.2s" dotColor="#3CFF73" />
          <FlowPath id="fp8" d={pCommitHist} grad="url(#g-blue-teal)" stroke="#1CE7C2" width={12} dur="1.6s" dotColor="#1CE7C2" />
          <FlowPath id="fp9" d={pCommitRpc} grad={bad > 0 ? '#E5484D' : '#3B82F6'} stroke={bad > 0 ? '#E5484D' : '#60A5FA'} width={7} dur="2.1s" dotColor={bad > 0 ? '#E5484D' : '#60A5FA'} />

          <SankeyNode x={12} y={22} w={116} h={56} accent="#2A7EDF" title="DO Alarm" val={label('#' + fmt(block?.alarm), '250 ms tick', fmt(probe?.totals?.ticks) + ' ticks')} />
          <SankeyNode x={12} y={98} w={116} h={60} accent="#0090FF" title={block?.src?.kind === 'p2p' ? 'P2P Peer' : 'rpc.tempo'} val={label(bytes(block?.src?.bytes), ms(fetchMs), fmt(block?.src?.calls ?? 3) + ' calls')} />

          <SankeyNode x={246} y={46} w={146} h={72} accent="#38BDF8" title="Ingest & Fetch" val={label(bytes(inB), ms(fetchMs), 'HTTP ' + (block?.src?.status ?? 200))} sub="block + finalization cert" />

          <SankeyNode x={494} y={38} w={170} h={88} accent="#1CE7C2" title="Wasm Core (tl0)" val={label(bytes(inB) + ' in', ms(durMs), fmt(txs) + ' txs · 12/12')} sub="decode · cert · EVM · roots" />

          <SankeyNode x={312} y={154} w={152} h={50} accent="#C567EA" title="State Cache" val={label(bytes(getB), hitPct + '% hit', hits + '/' + gets + ' pg')} />
          <SankeyNode x={706} y={154} w={162} h={50} accent="#56BF8C" title="DO SQLite Pages" val={label(bytes(putB), misses + ' misses', fmt(s?.rows_read) + 'r / ' + fmt(rowsW) + 'w')} />

          <SankeyNode x={752} y={46} w={144} h={72} accent="#3CFF73" title="Commit (W=1)" val={label(bytes(putB), ms(commit?.step_ms ?? durMs), fmt(rowsW) + ' rows')} sub="transactionSync + sync()" />

          <SankeyNode x={982} y={16} w={126} h={52} accent="#3CFF73" title="Durable" val={label(bytes(probe?.db_bytes), ms(durMs), '3/5 replicas')} />
          <SankeyNode x={982} y={80} w={126} h={52} accent="#1CE7C2" title="History Index" val={label(bytes(status?.hist_bytes), '0 spills', fmt(status?.hist_rows) + ' rows')} />
          <SankeyNode x={982} y={144} w={126} h={52} accent={bad > 0 ? '#E5484D' : '#557AE0'} title={bad > 0 ? 'Failed' : 'Edge RPC'} val={bad > 0 ? fmt(bad) + ' bad' : fmt(status?.calls) + ' reqs'} />
        </svg>
      </div>

      <div className="tf-tiles-grid">
        {tiles.map((t) => (
          <TileCard
            key={t.name}
            name={t.name}
            sub={t.sub}
            primary={t.primary}
            series={t.util}
            stat={t.stat}
            squares={t.squares}
          />
        ))}
      </div>
    </section>
  )
}

function FlowPath(props: { id: string; d: string; grad: string; stroke: string; width: number; dur: string; dotColor: string }) {
  const { id, d, grad, stroke, width, dur, dotColor } = props
  return (
    <g>
      <path id={id} d={d} fill="none" stroke={grad} strokeWidth={width} opacity="0.34" />
      <path d={d} fill="none" stroke={stroke} strokeWidth="1.8" opacity="0.8" className="tf-flow-dash" />
      <circle r="3" fill={dotColor} filter="url(#tf-glow)" opacity="0.95">
        <animateMotion dur={dur} repeatCount="indefinite" path={d} />
      </circle>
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
        <text x={x + 11} y={y + h - 10} fill="#7C8494" fontSize="9.5" fontFamily="Inter Tight, sans-serif">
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
  const vals = series.length ? series.slice(-36) : [0.2, 0.22, 0.19, 0.24, 0.2]
  const last = vals[vals.length - 1] ?? 0.2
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
            const active = last >= thresh * 0.8
            const col = !active ? '#232A38' : last > 0.75 ? '#E5484D' : last > 0.5 ? '#E5B319' : '#2A7EDF'
            return <span key={i} className="tf-tile-sq" style={{ background: col }} />
          })}
        </div>
        <span className="tf-tile-pct">{stat}</span>
      </div>
    </div>
  )
}
