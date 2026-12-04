// Firedancer ShredsProgression-inspired live 96-block waterfall canvas.
// Shows per-block Fetch, Durable/Wasm step, Tx bursts, and Lag in real time.
import { useEffect, useRef, useState } from 'react'
import { type Block, fmt, ms } from '../data'

export function BlockProgression(props: {
  blocks: Block[]
  selectedBlock: number | null
  onSelect: (n: number | null) => void
}) {
  const { blocks, selectedBlock, onSelect } = props
  const canvasRef = useRef<HTMLCanvasElement | null>(null)
  const [hover, setHover] = useState<{ b: Block; x: number; y: number } | null>(null)
  const visible = blocks.slice(-96)

  useEffect(() => {
    const canvas = canvasRef.current
    if (!canvas) return
    const ctx = canvas.getContext('2d')
    if (!ctx) return

    const rect = canvas.getBoundingClientRect()
    const dpr = Math.min(2, window.devicePixelRatio || 1)
    const w = Math.max(300, Math.floor(rect.width))
    const h = Math.max(130, Math.floor(rect.height))
    canvas.width = w * dpr
    canvas.height = h * dpr
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0)

    ctx.fillStyle = '#0b0f18'
    ctx.fillRect(0, 0, w, h)

    const padL = 42
    const padR = 12
    const padT = 12
    const padB = 22
    const cw = w - padL - padR
    const ch = h - padT - padB

    if (!visible.length) {
      ctx.fillStyle = '#5D6474'
      ctx.font = '11px JetBrains Mono, monospace'
      ctx.fillText('connecting to block stream…', padL + 10, h / 2)
      return
    }

    const totals = visible.map((b) => (b.ms.fetch ?? b.src?.ms ?? 0) + (b.ms.durable ?? b.ms.commit_step ?? b.step.ms ?? 0))
    const maxMs = Math.max(200, Math.ceil(Math.max(...totals, 150) / 50) * 50)

    // Gridlines
    ctx.strokeStyle = 'rgba(255,255,255,0.06)'
    ctx.lineWidth = 1
    ctx.font = '10px JetBrains Mono, monospace'
    ctx.fillStyle = '#6B7280'
    for (let i = 0; i <= 4; i++) {
      const y = padT + (ch * i) / 4
      ctx.beginPath()
      ctx.moveTo(padL, y)
      ctx.lineTo(w - padR, y)
      ctx.stroke()
      const val = Math.round(maxMs * (1 - i / 4))
      ctx.fillText(val + 'ms', 4, y + 3)
    }

    const count = visible.length
    const slotW = cw / Math.max(1, count)
    const barW = Math.max(2, slotW - 2)

    for (let i = 0; i < count; i++) {
      const b = visible[i]
      const x = padL + i * slotW
      const fMs = b.ms.fetch ?? b.src?.ms ?? 0
      const dMs = b.ms.durable ?? b.ms.commit_step ?? b.step.ms ?? 0

      const fH = Math.min(ch, (fMs / maxMs) * ch)
      const dH = Math.min(ch - fH, (dMs / maxMs) * ch)

      const isSel = selectedBlock === b.n
      const isHover = hover?.b.n === b.n

      if (isSel || isHover) {
        ctx.fillStyle = isSel ? 'rgba(42,126,223,0.22)' : 'rgba(255,255,255,0.08)'
        ctx.fillRect(x - 1, padT, slotW + 1, ch)
      }

      // Fetch bar (bottom) - Firedancer deep turbine blue
      ctx.fillStyle = !b.ok ? '#E5484D' : isSel ? '#38BDF8' : '#2259A8'
      ctx.fillRect(x, padT + ch - fH, barW, fH)

      // Durable / Wasm verify+commit bar (stacked on top) - Firedancer teal/green
      ctx.fillStyle = !b.ok ? '#FF6B6B' : b.commit != null ? '#1CE7C2' : '#C567EA'
      ctx.fillRect(x, padT + ch - fH - dH, barW, Math.max(2, dH))

      // Top bright spark cap for blocks with transactions
      if (b.txs > 0) {
        ctx.fillStyle = '#3CFF73'
        ctx.fillRect(x, Math.max(padT, padT + ch - fH - dH - 3), barW, 2.5)
      }

      // Tick labels every ~16 blocks
      if (i % 16 === 0 || i === count - 1) {
        ctx.fillStyle = i === count - 1 ? '#1CE7C2' : '#6B7280'
        ctx.font = '9.5px JetBrains Mono, monospace'
        const lbl = String(b.n)
        const tw = ctx.measureText(lbl).width
        const lx = Math.min(w - padR - tw, Math.max(padL, x))
        ctx.fillText(lbl, lx, h - 6)
      }
    }

    // Newest block vertical live beacon
    const lastX = padL + (count - 1) * slotW + barW / 2
    ctx.strokeStyle = 'rgba(60, 255, 115, 0.45)'
    ctx.setLineDash([2, 3])
    ctx.beginPath()
    ctx.moveTo(lastX, padT)
    ctx.lineTo(lastX, padT + ch)
    ctx.stroke()
    ctx.setLineDash([])
  }, [visible, selectedBlock, hover])

  const pickAt = (clientX: number, clientY: number) => {
    const canvas = canvasRef.current
    if (!canvas || !visible.length) return null
    const rect = canvas.getBoundingClientRect()
    const x = clientX - rect.left
    const padL = 42
    const padR = 12
    const cw = rect.width - padL - padR
    if (x < padL || x > rect.width - padR) return null
    const idx = Math.min(visible.length - 1, Math.max(0, Math.floor(((x - padL) / cw) * visible.length)))
    return { b: visible[idx], x: clientX, y: clientY }
  }

  return (
    <section className="tf-card">
      <div className="tf-card-head">
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <span className="tf-card-title">Live Block Progression</span>
          <span className="tf-card-sub">last {visible.length} blocks · click any column to pin</span>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 12, fontSize: 10.5, fontFamily: 'JetBrains Mono, monospace', color: '#8E909D' }}>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
            <span style={{ width: 8, height: 8, borderRadius: 2, background: '#2259A8' }} />
            Fetch
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
            <span style={{ width: 8, height: 8, borderRadius: 2, background: '#1CE7C2' }} />
            Verify+Durable
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
            <span style={{ width: 8, height: 3, borderRadius: 1, background: '#3CFF73' }} />
            Has Txs
          </span>
        </div>
      </div>

      <div style={{ width: '100%', height: 146, borderRadius: 6, overflow: 'hidden', border: '1px solid rgba(255,255,255,0.05)', cursor: 'crosshair' }}>
        <canvas
          ref={canvasRef}
          style={{ width: '100%', height: '100%', display: 'block' }}
          onMouseMove={(e) => setHover(pickAt(e.clientX, e.clientY))}
          onMouseLeave={() => setHover(null)}
          onClick={(e) => {
            const p = pickAt(e.clientX, e.clientY)
            if (p) onSelect(selectedBlock === p.b.n ? null : p.b.n)
          }}
        />
      </div>

      {hover && (
        <div
          className="tf-tooltip"
          style={{
            left: Math.min(window.innerWidth - 220, hover.x + 14),
            top: Math.max(12, hover.y - 110),
          }}
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 5 }}>
            <span className="mono" style={{ color: '#F7F8F8', fontWeight: 700 }}>#{fmt(hover.b.n)}</span>
            <span style={{ color: hover.b.ok ? '#3CFF73' : '#E5484D', fontWeight: 600 }}>
              {hover.b.ok ? '12/12 OK' : 'BAD'}
            </span>
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr auto', gap: '3px 10px', color: '#B2BCC9' }} className="mono">
            <span style={{ color: '#7C8494' }}>Fetch</span><span>{ms(hover.b.ms.fetch ?? hover.b.src?.ms)}</span>
            <span style={{ color: '#7C8494' }}>Durable</span><span style={{ color: '#1CE7C2' }}>{ms(hover.b.ms.durable ?? hover.b.ms.commit_step ?? hover.b.step.ms)}</span>
            <span style={{ color: '#7C8494' }}>Wall lag</span><span>{ms(hover.b.lag_ms)}</span>
            <span style={{ color: '#7C8494' }}>Txs / Reads</span><span>{hover.b.txs} tx · {hover.b.step.gets} pg</span>
            <span style={{ color: '#7C8494' }}>Rows written</span><span>{fmt(hover.b.step.rows_written)}</span>
          </div>
        </div>
      )}
    </section>
  )
}
