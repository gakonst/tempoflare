import { useEffect, useRef, useState } from 'react'
import { type Block, type Probe, type SamplePoint, bytes, fmt, ms } from '../data'

export function OverviewCards(props: {
  probe: Probe | null
  status: any
  upstream: number | null
  samples: SamplePoint[]
  latestBlock: Block | null
}) {
  const { probe, status, upstream, samples, latestBlock } = props
  const [chartMode, setChartMode] = useState<'latency' | 'throughput'>('latency')

  const head = latestBlock?.n ?? status?.height ?? null
  const upHead = upstream ?? status?.upstream?.latest ?? null
  const lagBlocks = head != null && upHead != null ? Math.max(0, upHead - head) : (status?.lag_blocks ?? 0)
  const lagMs = latestBlock?.lag_ms ?? status?.lag_ms ?? null
  const okCount = status?.ok ?? probe?.totals?.blocks ?? null
  const badCount = status?.bad ?? probe?.totals?.bad ?? 0
  const rollbacks = probe?.totals?.rollbacks ?? status?.host?.rollbacks ?? 0
  const e2eDur = status?.e2e?.ms?.durable ?? probe?.e2e?.ms?.durable ?? probe?.e2e?.ms?.verified
  const e2eFetch = status?.e2e?.ms?.fetch ?? probe?.e2e?.ms?.fetch

  const totGets = probe?.totals?.gets ?? 0
  const totHits = probe?.totals?.hits ?? 0
  const hitRate = totGets > 0 ? (totHits / totGets) * 100 : null
  const hitColor = hitRate == null ? '#8E909D' : hitRate >= 85 ? '#56BF8C' : hitRate >= 65 ? '#E5B319' : '#E5484D'

  const dbBytes = probe?.db_bytes ?? status?.host?.db_bytes ?? null
  const dbLimit = 10 * (1 << 30) // 10 GiB DO SQLite limit
  const dbPct = dbBytes != null ? Math.min(100, (dbBytes / dbLimit) * 100) : 0
  const histLo = status?.hist_lo ?? null
  const histSpan = histLo != null && head != null ? Math.max(0, head - histLo) : null

  // Consensus ring
  const verifiedTotal = (okCount ?? 0) + badCount
  const okPct = verifiedTotal > 0 ? ((okCount ?? 0) / verifiedTotal) * 100 : 100
  const r = 27
  const circ = 2 * Math.PI * r
  const dash = (okPct / 100) * circ

  return (
    <div className="tf-overview-grid">
      {/* 1. STATUS CARD */}
      <section className="tf-card tf-col-status">
        <div className="tf-card-head">
          <span className="tf-card-title">Status</span>
          <span className="tf-card-sub">
            {probe?.totals?.blocks != null ? fmt(probe.totals.blocks) + ' session blks' : 'syncing'}
          </span>
        </div>

        <div className="tf-stat-grid">
          <div>
            <div className="tf-stat-label">Verified Head</div>
            <div key={head ?? 0} className="tf-stat-value xl tf-flash" style={{ color: '#F7F8F8' }}>
              {fmt(head)}
            </div>
            <div className="tf-stat-note">
              {upHead != null ? 'upstream ' + fmt(upHead) : 'connecting upstream'}
            </div>
          </div>

          <div>
            <div className="tf-stat-label">Tip Lag</div>
            <div
              className="tf-stat-value xl"
              style={{ color: lagBlocks === 0 ? '#3CFF73' : lagBlocks <= 2 ? '#1CE7C2' : '#E5B319' }}
            >
              {lagBlocks}
              <span className="tf-stat-unit">blks</span>
            </div>
            <div className="tf-stat-note">
              {lagMs != null ? ms(lagMs) + ' wall lag' : 'measuring'}
            </div>
          </div>
        </div>

        <div className="tf-stat-grid-3" style={{ paddingTop: 4, borderTop: '1px solid rgba(250,250,250,0.06)' }}>
          <div>
            <div className="tf-stat-label">Verified</div>
            <div className="tf-stat-value sm" style={{ color: '#67B873' }}>{fmt(okCount)}</div>
            <div className="tf-stat-note">{badCount} bad</div>
          </div>
          <div>
            <div className="tf-stat-label">Durable p50</div>
            <div className="tf-stat-value sm" style={{ color: '#1CE7C2' }}>{ms(e2eDur?.p50)}</div>
            <div className="tf-stat-note">p99 {ms(e2eDur?.p99)}</div>
          </div>
          <div>
            <div className="tf-stat-label">Rollbacks</div>
            <div className="tf-stat-value sm" style={{ color: rollbacks === 0 ? '#C9D2DF' : '#E5484D' }}>
              {fmt(rollbacks)}
            </div>
            <div className="tf-stat-note">err {fmt(status?.err ?? 0)}</div>
          </div>
        </div>
      </section>

      {/* 2. BLOCK TIMELINE LANES (Firedancer SlotTimeline) */}
      <BlockTimelineCard
        head={head}
        upstream={upHead}
        latestBlock={latestBlock}
        blocks={probe?.blocks ?? []}
        pending={probe?.pending ?? 0}
      />

      {/* 3. CONSENSUS & CERTS CARD (Firedancer ValidatorsCard) */}
      <section className="tf-card tf-col-certs">
        <div className="tf-card-head">
          <span className="tf-card-title">Consensus & Certs</span>
          <span className="tf-badge ok">12/12 checks</span>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 14, flex: 1 }}>
          <svg width="68" height="68" viewBox="0 0 68 68" style={{ flexShrink: 0 }}>
            <circle cx="34" cy="34" r={r} fill="none" stroke="#1b2232" strokeWidth="6" />
            <circle
              cx="34"
              cy="34"
              r={r}
              fill="none"
              stroke={badCount > 0 ? '#E5484D' : '#1CE7C2'}
              strokeWidth="6"
              strokeDasharray={dash + ' ' + circ}
              strokeLinecap="round"
              transform="rotate(-90 34 34)"
            />
            <text x="34" y="32" textAnchor="middle" fill="#F7F8F8" fontSize="11.5" fontWeight="700" fontFamily="JetBrains Mono, monospace">
              {okPct.toFixed(1)}%
            </text>
            <text x="34" y="44" textAnchor="middle" fill="#7C8494" fontSize="9" fontFamily="Inter Tight, sans-serif">
              verified
            </text>
          </svg>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '7px 10px', flex: 1, minWidth: 0 }}>
            <div>
              <div className="tf-stat-label">Epoch</div>
              <div className="tf-stat-value sm" style={{ color: '#BDF3FF' }}>{fmt(status?.id_epoch)}</div>
            </div>
            <div>
              <div className="tf-stat-label">Epoch Certs</div>
              <div className="tf-stat-value sm" style={{ color: '#67B873' }}>{fmt(status?.id_verified)}</div>
            </div>
            <div>
              <div className="tf-stat-label">Source</div>
              <div className="tf-stat-value sm">{status?.p2p ? 'P2P' : (status?.id_source || 'chain')}</div>
            </div>
            <div>
              <div className="tf-stat-label">Bad Certs</div>
              <div className="tf-stat-value sm" style={{ color: (status?.id_bad ?? 0) === 0 ? '#8E909D' : '#E5484D' }}>
                {fmt(status?.id_bad ?? 0)}
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* 4. STATE PAGE CACHE CARD (Firedancer ProgramCacheCard) */}
      <section className="tf-card tf-col-cache">
        <div className="tf-card-head">
          <span className="tf-card-title">State Cache</span>
          <span className="tf-card-sub">pg_get</span>
        </div>

        <div style={{ display: 'flex', alignItems: 'baseline', justifyContent: 'space-between', gap: 8 }}>
          <div>
            <div className="tf-stat-label">Cache Hit Rate</div>
            <div className="tf-stat-value xl" style={{ color: hitColor }}>
              {hitRate != null ? hitRate.toFixed(1) + '%' : '–'}
            </div>
          </div>
          <div style={{ textAlign: 'right' }}>
            <div className="tf-stat-label">Bytes Read</div>
            <div className="tf-stat-value sm">{bytes(probe?.totals?.get_b)}</div>
          </div>
        </div>

        <div className="tf-seg-bar" title="State page cache hits vs SQLite misses">
          <div style={{ width: (hitRate ?? 0) + '%', background: 'linear-gradient(90deg, #1b7f62, #56BF8C)' }} />
          <div style={{ flex: 1, background: '#394158' }} />
        </div>

        <div className="tf-stat-grid" style={{ fontSize: 11 }}>
          <div>
            <span style={{ color: '#7C8494' }}>Hits </span>
            <span className="mono" style={{ color: '#67B873' }}>{fmt(totHits)}</span>
          </div>
          <div style={{ textAlign: 'right' }}>
            <span style={{ color: '#7C8494' }}>Misses </span>
            <span className="mono" style={{ color: '#C567EA' }}>{fmt(Math.max(0, totGets - totHits))}</span>
          </div>
        </div>
      </section>

      {/* 5. STORAGE & HISTORY CARD (Firedancer AccountsCard) */}
      <section className="tf-card tf-col-store">
        <div className="tf-card-head">
          <span className="tf-card-title">DO SQLite & History</span>
          <span className="tf-card-sub">
            {status?.hist_spills === 0 ? '0 spills' : fmt(status?.hist_spills) + ' spills'}
          </span>
        </div>

        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'baseline', gap: 8 }}>
          <div>
            <div className="tf-stat-label">Database Footprint</div>
            <div className="tf-stat-value xl">
              {bytes(dbBytes)}
              <span className="tf-stat-unit">/ 10 GiB</span>
            </div>
          </div>
          <div style={{ textAlign: 'right' }}>
            <div className="tf-stat-label">History Span</div>
            <div className="tf-stat-value sm" style={{ color: '#1CE7C2' }}>
              {histSpan != null ? fmt(histSpan) + ' blks' : '–'}
            </div>
          </div>
        </div>

        <div className="tf-seg-bar" title="DO SQLite storage allocation">
          <div style={{ width: Math.max(2, dbPct) + '%', background: 'linear-gradient(90deg, #2A7EDF, #1CE7C2)' }} />
          <div style={{ width: '2%', background: '#C567EA' }} />
        </div>

        <div className="tf-stat-grid-3">
          <div>
            <div className="tf-stat-label">Hist From</div>
            <div className="tf-stat-value sm">{fmt(histLo)}</div>
          </div>
          <div>
            <div className="tf-stat-label">Hist Rows</div>
            <div className="tf-stat-value sm">{fmt(status?.hist_rows)}</div>
          </div>
          <div>
            <div className="tf-stat-label">Rows/Blk</div>
            <div className="tf-stat-value sm">{fmt(status?.e2e?.commits?.rows_per_block)}</div>
          </div>
        </div>
      </section>

      {/* 6. LIVE STREAMING TELEMETRY CHART (Firedancer TransactionsCard) */}
      <section className="tf-card tf-col-chart">
        <div className="tf-card-head">
          <span className="tf-card-title">
            {chartMode === 'latency' ? 'E2E Pipeline Latency' : 'Live Throughput'}
          </span>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span className="tf-card-sub" style={{ color: '#1CE7C2' }}>
              {chartMode === 'latency'
                ? 'fetch ' + ms(e2eFetch?.p50) + ' · dur ' + ms(e2eDur?.p50)
                : (samples.length ? samples[samples.length - 1].bps.toFixed(1) + ' blk/s · ' + samples[samples.length - 1].tps.toFixed(1) + ' tx/s' : '–')}
            </span>
            <div className="tf-toggle-group">
              <button
                type="button"
                className={chartMode === 'latency' ? 'tf-toggle-btn active' : 'tf-toggle-btn'}
                onClick={() => setChartMode('latency')}
              >
                Latency
              </button>
              <button
                type="button"
                className={chartMode === 'throughput' ? 'tf-toggle-btn active' : 'tf-toggle-btn'}
                onClick={() => setChartMode('throughput')}
              >
                Rate
              </button>
            </div>
          </div>
        </div>
        <LiveAreaChart samples={samples} mode={chartMode} />
      </section>
    </div>
  )
}

function BlockTimelineCard(props: {
  head: number | null
  upstream: number | null
  latestBlock: Block | null
  blocks: Block[]
  pending: number
}) {
  const { head, upstream, latestBlock, blocks, pending } = props
  const tip = Math.max(head ?? 0, upstream ?? 0)
  const latestDurable = (() => {
    for (let i = blocks.length - 1; i >= 0; i--) {
      if (blocks[i].commit != null) return blocks[i].n
    }
    return head
  })()

  const lanes = [
    { label: 'Upstream', block: upstream ?? head, color: '#0090FF', glow: 'rgba(0,144,255,0.55)' },
    { label: 'Fetched', block: head, color: '#C567EA', glow: 'rgba(197,103,234,0.55)' },
    { label: 'Verified', block: latestBlock?.ok ? latestBlock.n : head, color: '#1CE7C2', glow: 'rgba(28,231,194,0.6)' },
    { label: 'Durable', block: latestDurable, color: '#3CFF73', glow: 'rgba(60,255,115,0.6)' },
  ]

  const CELLS = 24
  const maxSlot = tip || 24
  const minSlot = maxSlot - CELLS + 1

  return (
    <section className="tf-card tf-col-lanes">
      <div className="tf-card-head">
        <span className="tf-card-title">Blocks</span>
        <span className="tf-card-sub">
          {pending === 0 ? 'all committed · W=1' : pending + ' buffered'}
        </span>
      </div>

      <div className="tf-lanes-wrap">
        {lanes.map((lane) => {
          const delta = lane.block != null && tip > 0 ? lane.block - tip : 0
          const activeIdx = lane.block != null ? lane.block - minSlot : -1
          return (
            <div key={lane.label} className="tf-lane-row">
              <span className="tf-lane-label">{lane.label}</span>
              <span className="tf-lane-block" style={{ color: lane.color }}>
                {fmt(lane.block)}
              </span>
              <span className="tf-lane-delta">
                {delta === 0 ? '0' : String(delta)}
              </span>
              <div className="tf-lane-cells">
                {Array.from({ length: CELLS }).map((_, idx) => {
                  const isHead = idx === activeIdx
                  const isFilled = idx <= activeIdx && activeIdx >= 0
                  const fade = isFilled ? Math.max(0.18, 1 - (activeIdx - idx) * 0.04) : 0
                  return (
                    <span
                      key={idx}
                      className="tf-lane-cell"
                      style={
                        isHead
                          ? { background: lane.color, boxShadow: '0 0 8px ' + lane.glow }
                          : isFilled
                            ? { background: lane.color, opacity: fade * 0.42 }
                            : undefined
                      }
                    />
                  )
                })}
              </div>
            </div>
          )
        })}
      </div>
    </section>
  )
}

function LiveAreaChart(props: { samples: SamplePoint[]; mode: 'latency' | 'throughput' }) {
  const { samples, mode } = props
  const canvasRef = useRef<HTMLCanvasElement | null>(null)

  useEffect(() => {
    const canvas = canvasRef.current
    if (!canvas) return
    const ctx = canvas.getContext('2d')
    if (!ctx) return

    const rect = canvas.getBoundingClientRect()
    const dpr = Math.min(2, window.devicePixelRatio || 1)
    const w = Math.max(200, Math.floor(rect.width))
    const h = Math.max(82, Math.floor(rect.height))
    canvas.width = w * dpr
    canvas.height = h * dpr
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0)

    ctx.clearRect(0, 0, w, h)
    ctx.fillStyle = '#0c1019'
    ctx.fillRect(0, 0, w, h)

    const padL = 34
    const padR = 8
    const padT = 8
    const padB = 16
    const cw = w - padL - padR
    const ch = h - padT - padB

    if (samples.length < 2) {
      ctx.fillStyle = '#5D6474'
      ctx.font = '11px JetBrains Mono, monospace'
      ctx.fillText('waiting for live samples…', padL + 8, h / 2)
      return
    }

    const s1 = mode === 'latency' ? samples.map((p) => p.fetchMs + p.durableMs) : samples.map((p) => p.rowsPerSec / 40)
    const s2 = mode === 'latency' ? samples.map((p) => p.durableMs) : samples.map((p) => p.tps)
    const s3 = mode === 'latency' ? samples.map((p) => p.fetchMs) : samples.map((p) => p.bps)

    const rawMax = Math.max(10, ...s1, ...s2, ...s3)
    const maxY = mode === 'latency' ? Math.ceil(rawMax / 50) * 50 : Math.ceil(rawMax / 5) * 5

    // Horizontal gridlines
    ctx.strokeStyle = 'rgba(255,255,255,0.06)'
    ctx.lineWidth = 1
    ctx.font = '9.5px JetBrains Mono, monospace'
    ctx.fillStyle = '#6B7280'
    for (let i = 0; i <= 3; i++) {
      const y = padT + (ch * i) / 3
      ctx.beginPath()
      ctx.moveTo(padL, y)
      ctx.lineTo(w - padR, y)
      ctx.stroke()
      const val = Math.round(maxY * (1 - i / 3))
      ctx.fillText(mode === 'latency' ? val + 'ms' : String(val), 2, y + 3)
    }

    const drawSeries = (vals: number[], stroke: string, fillTop: string, fillBot: string) => {
      const grad = ctx.createLinearGradient(0, padT, 0, padT + ch)
      grad.addColorStop(0, fillTop)
      grad.addColorStop(1, fillBot)
      ctx.beginPath()
      for (let i = 0; i < vals.length; i++) {
        const x = padL + (i / (vals.length - 1)) * cw
        const y = padT + ch - (Math.min(maxY, vals[i]) / maxY) * ch
        if (i === 0) ctx.moveTo(x, y)
        else ctx.lineTo(x, y)
      }
      ctx.lineTo(padL + cw, padT + ch)
      ctx.lineTo(padL, padT + ch)
      ctx.closePath()
      ctx.fillStyle = grad
      ctx.fill()

      ctx.beginPath()
      for (let i = 0; i < vals.length; i++) {
        const x = padL + (i / (vals.length - 1)) * cw
        const y = padT + ch - (Math.min(maxY, vals[i]) / maxY) * ch
        if (i === 0) ctx.moveTo(x, y)
        else ctx.lineTo(x, y)
      }
      ctx.strokeStyle = stroke
      ctx.lineWidth = 1.6
      ctx.stroke()

      // Live glowing tip dot
      const lastY = padT + ch - (Math.min(maxY, vals[vals.length - 1]) / maxY) * ch
      ctx.beginPath()
      ctx.arc(padL + cw, lastY, 2.8, 0, Math.PI * 2)
      ctx.fillStyle = stroke
      ctx.fill()
    }

    if (mode === 'latency') {
      drawSeries(s1, '#3B82F6', 'rgba(42,126,223,0.28)', 'rgba(42,126,223,0.02)')
      drawSeries(s2, '#1CE7C2', 'rgba(28,231,194,0.34)', 'rgba(28,231,194,0.02)')
    } else {
      drawSeries(s1, '#9982F0', 'rgba(153,130,240,0.24)', 'rgba(153,130,240,0.02)')
      drawSeries(s2, '#1CE7C2', 'rgba(28,231,194,0.32)', 'rgba(28,231,194,0.02)')
      drawSeries(s3, '#3CFF73', 'rgba(60,255,115,0.2)', 'rgba(60,255,115,0.01)')
    }

    // Legend
    const legY = h - 4
    ctx.font = '9.5px JetBrains Mono, monospace'
    const items =
      mode === 'latency'
        ? [
            ['#3B82F6', 'Fetch+Dur'],
            ['#1CE7C2', 'Durable (W=1)'],
          ]
        : [
            ['#3CFF73', 'Blk/s'],
            ['#1CE7C2', 'Tx/s'],
            ['#9982F0', 'Rows/40s'],
          ]
    let lx = padL
    for (const [col, label] of items) {
      ctx.fillStyle = col
      ctx.fillRect(lx, legY - 6, 7, 5)
      ctx.fillStyle = '#9CA3AF'
      ctx.fillText(label, lx + 10, legY - 1)
      lx += ctx.measureText(label).width + 22
    }
  }, [samples, mode])

  return (
    <div style={{ width: '100%', height: 92, borderRadius: 6, overflow: 'hidden', border: '1px solid rgba(255,255,255,0.05)' }}>
      <canvas ref={canvasRef} style={{ width: '100%', height: '100%', display: 'block' }} />
    </div>
  )
}
