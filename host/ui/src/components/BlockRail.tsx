import { useMemo, useState } from 'react'
import { type Block, fmt } from '../data'

type Filter = 'all' | 'txs' | 'slow' | 'bad'

export function BlockRail(props: {
  blocks: Block[]
  selectedBlock: number | null
  onSelect: (n: number | null) => void
  freshBlocks: Set<number>
  epoch: number | null
  certs: number | null
  lagBlocks: number
}) {
  const { blocks, selectedBlock, onSelect, freshBlocks, epoch, certs, lagBlocks } = props
  const [filter, setFilter] = useState<Filter>('all')

  const list = useMemo(() => {
    const rev = [...blocks].reverse()
    if (filter === 'txs') return rev.filter((b) => b.txs > 0)
    if (filter === 'slow') return rev.filter((b) => (b.ms.durable ?? b.ms.commit_step ?? b.step.ms ?? 0) >= 80)
    if (filter === 'bad') return rev.filter((b) => !b.ok)
    return rev
  }, [blocks, filter])

  const tip = blocks.length ? blocks[blocks.length - 1].n : null
  const epochPct = tip != null ? ((tip % 1000) / 1000) * 100 : 0

  return (
    <aside className="tf-rail" aria-label="Live blocks">
      <div className="tf-rail-top">
        <div className="tf-epoch-row">
          <span className="tf-epoch-label">Epoch {epoch != null ? fmt(epoch) : '–'}</span>
          <span className="tf-epoch-val">{certs != null ? fmt(certs) + ' certs' : '–'}</span>
        </div>
        <div className="tf-progress-track" title="Live chain tip cadence">
          <div className="tf-progress-fill" style={{ width: Math.max(4, epochPct) + '%' }} />
        </div>
        <div className="tf-epoch-row" style={{ fontSize: 10 }}>
          <span style={{ color: '#5D6474' }}>Ring: {blocks.length} blks</span>
          <span style={{ color: lagBlocks === 0 ? '#67B873' : '#E5B319' }} className="mono">
            {lagBlocks === 0 ? '0 lag' : '-' + lagBlocks + ' lag'}
          </span>
        </div>

        <div className="tf-rail-filters">
          {(['all', 'txs', 'slow', 'bad'] as Filter[]).map((f) => (
            <button
              key={f}
              type="button"
              className={filter === f ? 'tf-filter-btn active' : 'tf-filter-btn'}
              onClick={() => setFilter(f)}
            >
              {f === 'all' ? 'All' : f === 'txs' ? 'Txs' : f === 'slow' ? 'Slow' : 'Bad'}
            </button>
          ))}
        </div>

        {selectedBlock != null && (
          <button type="button" className="tf-rail-live-btn" onClick={() => onSelect(null)}>
            <span style={{ width: 6, height: 6, borderRadius: '50%', background: '#3CFF73' }} />
            Return to Live
          </button>
        )}
      </div>

      <div className="tf-rail-list">
        {list.length === 0 ? (
          <div style={{ padding: 14, textAlign: 'center', color: '#5D6474', fontSize: 11 }}>
            No matching blocks
          </div>
        ) : (
          list.map((b) => {
            const dur = b.ms.durable ?? b.ms.commit_step ?? b.step.ms
            const isSel = selectedBlock === b.n
            const isFresh = freshBlocks.has(b.n)
            const dotColor = !b.ok ? '#E5484D' : b.commit != null ? '#3CFF73' : '#1CE7C2'
            const msColor = dur == null ? '#5D6474' : dur > 120 ? '#E55A19' : dur > 75 ? '#E5B319' : '#8E909D'
            const cls = 'tf-rail-item' + (isSel ? ' selected' : '') + (isFresh ? ' fresh' : '')
            return (
              <div
                key={b.n}
                className={cls}
                onClick={() => onSelect(isSel ? null : b.n)}
                role="button"
                tabIndex={0}
                onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onSelect(isSel ? null : b.n) } }}
              >
                <span
                  style={{
                    width: 7,
                    height: 7,
                    borderRadius: '50%',
                    background: dotColor,
                    boxShadow: isFresh ? '0 0 6px ' + dotColor : undefined,
                  }}
                />
                <div style={{ minWidth: 0 }}>
                  <div className="tf-rail-num">{fmt(b.n)}</div>
                  <div className="tf-rail-meta">
                    <span className={b.txs > 0 ? 'tf-rail-tx' : ''}>{b.txs} tx</span>
                    <span>·</span>
                    <span>{b.step.gets}r</span>
                  </div>
                </div>
                <div className="tf-rail-ms" style={{ color: msColor }}>
                  {dur != null ? Math.round(dur) + 'ms' : '…'}
                </div>
              </div>
            )
          })
        )}
      </div>
    </aside>
  )
}
