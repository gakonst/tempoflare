import { useMemo, useState } from 'react'
import { type Block, type Probe, CHECKS, bytes, fmt, ms, passes, short } from '../data'

export function BlocksView(props: {
  blocks: Block[]
  probe: Probe | null
  selectedBlock: number | null
  onSelect: (n: number | null) => void
}) {
  const { blocks, probe, selectedBlock, onSelect } = props
  const [query, setQuery] = useState('')

  const filtered = useMemo(() => {
    const rev = [...blocks].reverse()
    const q = query.trim().toLowerCase()
    if (!q) return rev
    return rev.filter((b) => String(b.n).includes(q) || b.hash.toLowerCase().includes(q))
  }, [blocks, query])

  const inspected =
    (selectedBlock != null ? blocks.find((b) => b.n === selectedBlock) : null) ??
    filtered[0] ??
    null

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
      {inspected && (
        <section className="tf-card">
          <div className="tf-card-head" style={{ flexWrap: 'wrap' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <span className="tf-card-title">Block Inspector</span>
              <span className="mono" style={{ color: '#F7F8F8', fontWeight: 700 }}>#{fmt(inspected.n)}</span>
              <span className={inspected.ok ? 'tf-badge ok' : 'tf-badge bad'}>
                {inspected.ok ? 'ALL CHECKS PASSED' : 'VERIFICATION FAILED'}
              </span>
            </div>
            <span className="mono" style={{ fontSize: 11, color: '#7C8494' }}>{inspected.hash}</span>
          </div>

          <div className="tf-checks-strip">
            {CHECKS.map(([k, lbl]) => {
              const v = inspected.checks[k]
              const ok = passes(k, v)
              const cls = v == null ? 'tf-check-pill na' : ok ? 'tf-check-pill' : 'tf-check-pill fail'
              return (
                <span key={k} className={cls}>
                  <span className="tf-check-dot" />
                  {lbl}: {v ?? 'n/a'}
                </span>
              )
            })}
          </div>

          <div className="tf-stat-grid-3" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(130px, 1fr))' }}>
            <div>
              <div className="tf-stat-label">Fetch</div>
              <div className="tf-stat-value sm">{ms(inspected.ms.fetch ?? inspected.src?.ms)}</div>
              <div className="tf-stat-note">{bytes(inspected.src?.bytes)} in</div>
            </div>
            <div>
              <div className="tf-stat-label">Durable (W={probe?.commit_blocks ?? 1})</div>
              <div className="tf-stat-value sm" style={{ color: '#1CE7C2' }}>
                {ms(inspected.ms.durable ?? inspected.ms.commit_step ?? inspected.step.ms)}
              </div>
              <div className="tf-stat-note">commit #{fmt(inspected.commit)}</div>
            </div>
            <div>
              <div className="tf-stat-label">Wall Lag</div>
              <div className="tf-stat-value sm">{ms(inspected.lag_ms)}</div>
              <div className="tf-stat-note">alarm #{fmt(inspected.alarm)}</div>
            </div>
            <div>
              <div className="tf-stat-label">Transactions</div>
              <div className="tf-stat-value sm">{fmt(inspected.txs)}</div>
              <div className="tf-stat-note">event {bytes(inspected.step.in_b)}</div>
            </div>
            <div>
              <div className="tf-stat-label">State Reads</div>
              <div className="tf-stat-value sm">
                {fmt(inspected.step.gets)} ({inspected.step.gets ? Math.round((inspected.step.hits / inspected.step.gets) * 100) : 100}% hit)
              </div>
              <div className="tf-stat-note">{bytes(inspected.step.get_b)}</div>
            </div>
            <div>
              <div className="tf-stat-label">SQLite Writes</div>
              <div className="tf-stat-value sm">{fmt(inspected.step.rows_written)} rows</div>
              <div className="tf-stat-note">{fmt(inspected.step.puts)} puts ({bytes(inspected.step.put_b)})</div>
            </div>
          </div>
        </section>
      )}

      <section className="tf-card">
        <div className="tf-card-head" style={{ flexWrap: 'wrap' }}>
          <span className="tf-card-title">Recent Blocks ({filtered.length})</span>
          <input
            type="text"
            className="tf-input"
            placeholder="Filter by block # or hash…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            style={{ width: 240 }}
          />
        </div>

        <div className="tf-table-wrap">
          <table className="tf-table">
            <thead>
              <tr>
                <th>Block</th>
                <th>Hash</th>
                <th className="num">Txs</th>
                <th>Checks</th>
                <th className="num">Fetch</th>
                <th className="num">Durable</th>
                <th className="num">Lag</th>
                <th className="num">pg_get</th>
                <th className="num">Rows W</th>
                <th>Commit</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((b) => {
                const dur = b.ms.durable ?? b.ms.commit_step ?? b.step.ms
                const isSel = inspected?.n === b.n
                return (
                  <tr
                    key={b.n}
                    className={isSel ? 'selected' : ''}
                    style={{ cursor: 'pointer' }}
                    onClick={() => onSelect(b.n)}
                  >
                    <td className="mono" style={{ color: '#F7F8F8', fontWeight: 600 }}>{fmt(b.n)}</td>
                    <td className="mono" style={{ color: '#8E909D' }}>{short(b.hash)}</td>
                    <td className="num" style={{ color: b.txs > 0 ? '#1CE7C2' : '#5D6474' }}>{fmt(b.txs)}</td>
                    <td>
                      <span className={b.ok ? 'tf-badge ok' : 'tf-badge bad'}>
                        {b.ok ? '12/12 OK' : 'BAD'}
                      </span>
                    </td>
                    <td className="num">{ms(b.ms.fetch ?? b.src?.ms)}</td>
                    <td className="num" style={{ color: '#1CE7C2' }}>{ms(dur)}</td>
                    <td className="num">{ms(b.lag_ms)}</td>
                    <td className="num">{fmt(b.step.gets)}</td>
                    <td className="num">{fmt(b.step.rows_written)}</td>
                    <td className="mono" style={{ color: '#8E909D' }}>{b.commit != null ? '#' + fmt(b.commit) : 'pending'}</td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  )
}
