// Firedancer LiveTileMetrics-inspired E2E percentiles table + Live RPC Spot Check card.
import { type Probe, type Quant, type SpotCheckResult, STAGE_LABELS, fmt, ms, short } from '../data'

export function LiveMetricsTable(props: {
  probe: Probe | null
  status: any
  spot: { v: SpotCheckResult | null; err: string | null }
  onOpenRpc: () => void
}) {
  const { probe, status, spot, onOpenRpc } = props
  const e2eSource: Record<string, Quant | null> = status?.e2e?.ms || probe?.e2e?.ms || {}
  const rows = Object.entries(e2eSource).filter(([, q]) => q != null && q.n > 0) as [string, Quant][]
  const maxRef = Math.max(150, ...rows.map(([, q]) => q.p99 || q.p50 || 0))

  const allMatch = spot.v ? spot.v.fields.every((f) => f.ok) && spot.v.logsMatch !== false : null

  return (
    <div className="tf-bottom-grid">
      {/* Left: Stage Latency Distribution Table */}
      <section className="tf-card">
        <div className="tf-card-head">
          <span className="tf-card-title">Pipeline Stage Telemetry</span>
          <span className="tf-card-sub">rolling window · {fmt(status?.e2e?.window ?? probe?.e2e?.window)} blocks</span>
        </div>

        <div className="tf-table-wrap">
          <table className="tf-table">
            <thead>
              <tr>
                <th>Stage</th>
                <th className="num">p50</th>
                <th className="num">p90</th>
                <th className="num">p99</th>
                <th className="num">Max</th>
                <th className="num">N</th>
              </tr>
            </thead>
            <tbody>
              {rows.length === 0 ? (
                <tr>
                  <td colSpan={6} style={{ textAlign: 'center', color: '#5D6474', padding: 14 }}>
                    Collecting telemetry…
                  </td>
                </tr>
              ) : (
                rows.map(([k, q]) => {
                  const pct = Math.min(100, Math.max(3, (q.p50 / maxRef) * 100))
                  const barCol = k === 'durable' || k === 'verified' ? '#1CE7C2' : k === 'fetch' || k === 'upstream' ? '#2A7EDF' : '#9982F0'
                  return (
                    <tr key={k}>
                      <td style={{ color: '#F7F8F8', fontWeight: k === 'durable' || k === 'fetch' ? 600 : 400 }}>
                        {STAGE_LABELS[k] || k}
                      </td>
                      <td className="num">
                        <span className="tf-bar-cell">
                          <span className="tf-mini-bar">
                            <span className="tf-mini-bar-fill" style={{ width: pct + '%', background: barCol }} />
                          </span>
                          <span style={{ color: barCol }}>{ms(q.p50)}</span>
                        </span>
                      </td>
                      <td className="num">{ms(q.p90)}</td>
                      <td className="num" style={{ color: q.p99 > 250 ? '#E5B319' : undefined }}>{ms(q.p99)}</td>
                      <td className="num" style={{ color: '#7C8494' }}>{ms(q.max)}</td>
                      <td className="num" style={{ color: '#5D6474' }}>{fmt(q.n)}</td>
                    </tr>
                  )
                })
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Right: Independent Live RPC Parity vs rpc.tempo.xyz */}
      <section className="tf-card">
        <div className="tf-card-head">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span className="tf-card-title">Live RPC Parity</span>
            {allMatch === true && <span className="tf-badge ok">EXACT MATCH</span>}
            {allMatch === false && <span className="tf-badge bad">DIFF DETECTED</span>}
            {allMatch == null && <span className="tf-badge">CHECKING</span>}
          </div>
          <button type="button" className="tf-btn ghost" style={{ padding: '2px 8px', fontSize: 10.5 }} onClick={onOpenRpc}>
            Open Console →
          </button>
        </div>

        {spot.v ? (
          <>
            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11, color: '#8E909D' }} className="mono">
              <span>Block #{fmt(spot.v.n)} vs rpc.tempo.xyz</span>
              <span>
                tf <strong style={{ color: '#1CE7C2' }}>{spot.v.tfMs}ms</strong> · up {spot.v.upMs}ms
              </span>
            </div>

            <div className="tf-table-wrap">
              <table className="tf-table">
                <thead>
                  <tr>
                    <th>Field</th>
                    <th>Tempoflare</th>
                    <th className="num">Status</th>
                  </tr>
                </thead>
                <tbody>
                  {spot.v.fields.map((f) => (
                    <tr key={f.f}>
                      <td className="mono" style={{ color: '#8E909D' }}>{f.f}</td>
                      <td className="mono" style={{ color: '#F7F8F8' }}>{short(f.a)}</td>
                      <td className="num">
                        <span style={{ color: f.ok ? '#3CFF73' : '#E5484D', fontWeight: 600 }}>
                          {f.ok ? 'MATCH' : 'DIFF'}
                        </span>
                      </td>
                    </tr>
                  ))}
                  {spot.v.logsTf != null && (
                    <tr>
                      <td className="mono" style={{ color: '#8E909D' }}>eth_getLogs (10 blks)</td>
                      <td className="mono" style={{ color: '#F7F8F8' }}>{spot.v.logsTf} / {spot.v.logsUp} logs</td>
                      <td className="num">
                        <span style={{ color: spot.v.logsMatch ? '#3CFF73' : '#E5484D', fontWeight: 600 }}>
                          {spot.v.logsMatch ? 'MATCH' : 'DIFF'}
                        </span>
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </>
        ) : (
          <div style={{ padding: 20, textAlign: 'center', color: '#7C8494', fontSize: 11.5 }} className="mono">
            {spot.err ? 'Spot check error: ' + spot.err : 'Comparing head block & logs against rpc.tempo.xyz…'}
          </div>
        )}
      </section>
    </div>
  )
}
