// Real per-transaction execution and two-tier state (Wasm L1 cache vs DO SQLite) visualizer.
// Driven strictly by measured Wasm cs_stat deltas (txe/stx) and host pg_get/pg_put instrumentation.
import { useEffect, useState } from 'react'
import {
  type Block,
  type DbTableStat,
  type TxTrace,
  DB_TABLE_META,
  TX_TYPES,
  bytes,
  fmt,
  ms,
  selectorLabel,
  short,
  useBlockRpcTxs,
} from '../data'

export type FollowMode = 'live' | 'multitx'

export function BlockExecution(props: {
  block: Block | null
  followMode: FollowMode
  setFollowMode: (m: FollowMode) => void
  isPinned: boolean
  onResetLive: () => void
  multiTxCount: number
}) {
  const { block, followMode, setFollowMode, isPinned, onResetLive, multiTxCount } = props
  const [openTx, setOpenTx] = useState<number | null>(0)

  const { rpcTxs } = useBlockRpcTxs(block?.n ?? null, block?.txs ?? 0)
  const txl: TxTrace[] = block?.txl ?? []
  const stx = block?.stx ?? null
  const db = block?.db ?? null

  // When switching blocks, auto-expand the tx with the most DB fetches (or tx 0)
  useEffect(() => {
    if (!txl.length) {
      setOpenTx(null)
      return
    }
    let best = txl[0].k
    let bestScore = -1
    for (const tx of txl) {
      const score = tx.am + tx.sm + tx.cm + (tx.io?.g ?? 0)
      if (score > bestScore) {
        bestScore = score
        best = tx.k
      }
    }
    setOpenTx(best)
  }, [block?.n, txl.length])

  if (!block) {
    return (
      <section className="tf-card">
        <div className="tf-card-head">
          <span className="tf-card-title">Transaction Execution & Two-Tier State</span>
          <span className="tf-card-sub">waiting for block stream</span>
        </div>
      </section>
    )
  }

  const totalGas = txl.reduce((a, t) => a + t.gas, 0)
  const totalUserTxs = txl.length
  const sysTxs = Math.max(0, block.txs - totalUserTxs)

  // Block-level L1 cache vs DO SQLite summary
  const l1Hits = stx ? stx.ah + stx.sh + stx.ch + stx.nh : 0
  const l1Empty = stx ? stx.se : 0
  const sqlMisses = stx ? stx.am + stx.sm + stx.cm + stx.nm : block.step.gets
  const totalReads = l1Hits + l1Empty + sqlMisses
  const l1HitRate = totalReads > 0 ? ((l1Hits + l1Empty) / totalReads) * 100 : null

  const dbEntries = db
    ? (Object.entries(db) as [string, DbTableStat][]).sort(
        (a, b) => b[1].g + b[1].p - (a[1].g + a[1].p),
      )
    : []
  const maxDbOps = Math.max(1, ...dbEntries.map(([, v]) => Math.max(v.g, v.p)))

  // Gas proportions for the block's multi-tx execution strip
  const gasColors = ['#1CE7C2', '#38BDF8', '#9982F0', '#56BF8C', '#E5B319', '#C567EA']

  return (
    <section className="tf-card">
      <div className="tf-card-head" style={{ flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <span className="tf-card-title">Transaction Execution & Two-Tier State</span>
          <span className={isPinned ? 'tf-badge warn' : 'tf-badge ok'}>
            {isPinned ? 'PINNED #' + fmt(block.n) : followMode === 'multitx' ? 'LATEST MULTI-TX #' + fmt(block.n) : 'LIVE #' + fmt(block.n)}
          </span>
          <span className="tf-card-sub">
            {fmt(block.txs)} tx{block.txs === 1 ? '' : 's'}
            {totalUserTxs > 0 && sysTxs > 0 ? ' (' + totalUserTxs + ' user + ' + sysTxs + ' sys)' : ''}
            {totalGas > 0 ? ' · ' + fmt(totalGas) + ' gas' : ''}
            {' · fetch ' + ms(block.ms.fetch ?? block.src?.ms) + ' · durable ' + ms(block.ms.durable ?? block.ms.commit_step ?? block.step.ms)}
          </span>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          {isPinned && (
            <button type="button" className="tf-btn" style={{ padding: '2px 8px', fontSize: 10.5 }} onClick={onResetLive}>
              Unpin
            </button>
          )}
          <div className="tf-toggle-group">
            <button
              type="button"
              className={!isPinned && followMode === 'live' ? 'tf-toggle-btn active' : 'tf-toggle-btn'}
              onClick={() => { onResetLive(); setFollowMode('live') }}
            >
              Follow Tip
            </button>
            <button
              type="button"
              className={!isPinned && followMode === 'multitx' ? 'tf-toggle-btn active' : 'tf-toggle-btn'}
              onClick={() => { onResetLive(); setFollowMode('multitx') }}
              title={'Auto-track the latest block with 2+ transactions (' + multiTxCount + ' in ring)'}
            >
              Multi-Tx ({multiTxCount})
            </button>
          </div>
        </div>
      </div>

      {/* Block Gas & Execution Strip (to-scale across transactions in this block) */}
      {txl.length > 0 && totalGas > 0 && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 10.5, color: '#8E909D' }} className="mono">
            <span>Sequential EVM Execution Order (sized by real gasUsed)</span>
            <span>
              {l1HitRate != null
                ? 'Wasm L1 hit rate ' + l1HitRate.toFixed(1) + '% (' + fmt(l1Hits + l1Empty) + ' cache / ' + fmt(sqlMisses) + ' SQLite)'
                : fmt(block.step.gets) + ' SQLite pg_get'}
            </span>
          </div>
          <div className="tf-phase-strip">
            {txl.map((tx, idx) => {
              const pct = Math.max(4, (tx.gas / totalGas) * 100)
              const col = !tx.ok ? '#E5484D' : gasColors[idx % gasColors.length]
              const isOpen = openTx === tx.k
              return (
                <div
                  key={tx.k}
                  className="tf-phase-seg"
                  style={{
                    width: pct + '%',
                    background: col,
                    opacity: isOpen ? 1 : 0.78,
                    cursor: 'pointer',
                    outline: isOpen ? '2px solid #F7F8F8' : 'none',
                    outlineOffset: -2,
                  }}
                  title={'tx #' + tx.k + ' · ' + fmt(tx.gas) + ' gas · L1 ' + (tx.ah + tx.sh + tx.ch) + ' / DB ' + (tx.am + tx.sm + tx.cm)}
                  onClick={() => setOpenTx(isOpen ? null : tx.k)}
                >
                  tx#{tx.k} ({Math.round((tx.gas / totalGas) * 100)}%)
                </div>
              )
            })}
          </div>
        </div>
      )}

      <div className="tf-exec-grid">
        {/* LEFT: Per-Transaction Execution & Cache-vs-SQLite Breakdown */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6, minWidth: 0 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span style={{ fontSize: 11.5, fontWeight: 600, color: '#BDF3FF' }}>
              Transactions Executed ({totalUserTxs}{sysTxs > 0 ? ' + ' + sysTxs + ' system' : ''})
            </span>
            <div style={{ display: 'flex', gap: 10, fontSize: 10, fontFamily: 'JetBrains Mono, monospace', color: '#8E909D' }}>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                <span style={{ width: 7, height: 7, borderRadius: 2, background: '#3CFF73' }} />L1 Cache Hit
              </span>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                <span style={{ width: 7, height: 7, borderRadius: 2, background: '#1CE7C2' }} />Empty Skip
              </span>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                <span style={{ width: 7, height: 7, borderRadius: 2, background: '#F76B15' }} />DO SQLite Fetch
              </span>
            </div>
          </div>

          {txl.length === 0 ? (
            <div className="tf-tier-box mono" style={{ padding: 14, color: "#7C8494", fontSize: 11.5 }}>
              {block.txs === 0
                ? 'Empty block (0 user transactions) — only header, cert, and system state checks ran.'
                : block.stx
                  ? 'Only system transactions (' + block.txs + ') ran in this block — click Multi-Tx or a block with user txs.'
                  : 'Waiting for newly executed blocks with per-tx telemetry (older blocks predated tx_probe).'}
            </div>
          ) : (
            <div className="tf-tx-list">
              {txl.map((tx) => {
                const rpcTx = rpcTxs?.[tx.k]
                const hits = tx.ah + tx.sh + tx.ch
                const skips = tx.se
                const misses = tx.am + tx.sm + tx.cm
                const tot = Math.max(1, hits + skips + misses)
                const hitPct = (hits / tot) * 100
                const skipPct = (skips / tot) * 100
                const missPct = (misses / tot) * 100
                const isOpen = openTx === tx.k
                const sel = selectorLabel(rpcTx?.input, rpcTx?.to, tx.ty)
                const tyName = TX_TYPES[tx.ty] || ('0x' + tx.ty.toString(16))

                return (
                  <div
                    key={tx.k}
                    className={isOpen ? 'tf-tx-row open' : 'tf-tx-row'}
                    onClick={() => setOpenTx(isOpen ? null : tx.k)}
                  >
                    <div className="tf-tx-head">
                      <span className="mono" style={{ fontWeight: 700, color: '#F7F8F8' }}>#{tx.k}</span>
                      <span className={tx.ok ? 'tf-badge ok' : 'tf-badge bad'} style={{ justifyContent: 'center', padding: '1px 4px', fontSize: 9.5 }}>
                        {tx.ok ? 'OK' : 'REV'}
                      </span>
                      <div style={{ minWidth: 0 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                          <span className="mono" style={{ fontSize: 11, color: '#F7F8F8' }}>
                            {short(tx.from)}
                            {rpcTx ? ' → ' + (rpcTx.to ? short(rpcTx.to) : 'CREATE') : ''}
                          </span>
                          <span className="tf-badge" style={{ fontSize: 9.5, padding: '1px 5px', color: '#BDF3FF' }}>
                            {sel}
                          </span>
                          <span className="mono" style={{ fontSize: 9.5, color: '#7C8494' }}>{tyName}</span>
                        </div>
                      </div>
                      <div className="mono" style={{ textAlign: 'right', fontSize: 11, color: '#C9D2DF' }}>
                        {fmt(tx.gas)} <span style={{ color: '#5D6474', fontSize: 9.5 }}>gas</span>
                      </div>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
                        <div className="tf-stack-bar" title={'L1 hits: ' + hits + ', Empty skips: ' + skips + ', SQLite misses: ' + misses}>
                          {hits > 0 && <div style={{ width: hitPct + '%', background: '#3CFF73' }} />}
                          {skips > 0 && <div style={{ width: skipPct + '%', background: '#1CE7C2' }} />}
                          {misses > 0 && <div style={{ width: missPct + '%', background: '#F76B15' }} />}
                        </div>
                        <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 9.5 }} className="mono">
                          <span style={{ color: '#67B873' }}>{hits + skips} cache</span>
                          <span style={{ color: misses > 0 ? '#F76B15' : '#5D6474' }}>{misses} DB</span>
                        </div>
                      </div>
                    </div>

                    {isOpen && (
                      <div className="tf-tx-detail" onClick={(e) => e.stopPropagation()}>
                        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, minmax(0, 1fr))', gap: 8 }}>
                          <TxCacheBucket
                            label="Accounts (t=1 A)"
                            hits={tx.ah}
                            misses={tx.am}
                            extra={0}
                          />
                          <TxCacheBucket
                            label="Storage (t=2 S)"
                            hits={tx.sh}
                            misses={tx.sm}
                            extra={tx.se}
                            extraLabel="empty"
                          />
                          <TxCacheBucket
                            label="Bytecode (t=3 C)"
                            hits={tx.ch}
                            misses={tx.cm}
                            extra={0}
                          />
                        </div>

                        {rpcTx?.hash && (
                          <div className="mono" style={{ fontSize: 10, color: '#7C8494', display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 6 }}>
                            <span>txHash: <span style={{ color: '#B2BCC9' }}>{rpcTx.hash}</span></span>
                            <span>calldata: {Math.max(0, (rpcTx.input.length - 2) / 2)} B</span>
                          </div>
                        )}

                        {tx.io && tx.io.ops.length > 0 ? (
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                            <div className="mono" style={{ fontSize: 10, color: '#8E909D' }}>
                              DO SQLite fetches triggered by tx #{tx.k} ({tx.io.g} pg_get, {bytes(tx.io.gb)} read{tx.io.g > tx.io.ops.length ? ', first ' + tx.io.ops.length + ' shown' : ''}):
                            </div>
                            <div className="tf-db-op-list">
                              {tx.io.ops.map(([tb, khex, vlen], i) => {
                                const meta = DB_TABLE_META[tb]
                                return (
                                  <span key={i} className="tf-db-op">
                                    <span style={{ color: meta?.color || '#BDF3FF', fontWeight: 700 }}>{tb}</span>
                                    <span style={{ color: '#7C8494' }}>0x{khex}…</span>
                                    <span style={{ color: vlen >= 0 ? '#67B873' : '#E5B319' }}>
                                      {vlen >= 0 ? bytes(vlen) : 'absent'}
                                    </span>
                                  </span>
                                )
                              })}
                            </div>
                          </div>
                        ) : (
                          <div className="mono" style={{ fontSize: 10, color: '#67B873' }}>
                            0 DO SQLite reads during tx #{tx.k} — answered 100% from Wasm in-memory L1 cache.
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                )
              })}
            </div>
          )}
        </div>

        {/* RIGHT: Two-Tier State Architecture (Wasm L1 Caches <-> DO SQLite Tables) */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8, minWidth: 0 }}>
          {/* Tier 1: Wasm L1 In-Memory Caches */}
          <div className="tf-tier-box">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span style={{ fontSize: 11.5, fontWeight: 600, color: '#BDF3FF' }}>
                Tier 1 · Wasm In-Memory L1 Caches (120 MiB)
              </span>
              {stx && (
                <span className="mono" style={{ fontSize: 10, color: '#8E909D' }}>
                  {stx.tr} tries updated · {stx.ea + stx.es + stx.en} evictions
                </span>
              )}
            </div>

            {stx ? (
              <>
                <CacheTierRow label="Accounts (A)" hits={stx.ah} misses={stx.am} skips={0} written={stx.aw} evict={stx.ea} />
                <CacheTierRow label="Storage (S)" hits={stx.sh} misses={stx.sm} skips={stx.se} written={stx.sw} evict={stx.es} />
                <CacheTierRow label="Bytecode (C)" hits={stx.ch} misses={stx.cm} skips={0} written={0} evict={0} />
                <CacheTierRow
                  label="MPT Trie (N)"
                  hits={stx.nh}
                  misses={stx.nm}
                  skips={stx.nu}
                  skipLabel="unchanged"
                  written={stx.nw}
                  evict={stx.en}
                />
              </>
            ) : (
              <div className="mono" style={{ fontSize: 11, color: '#7C8494', padding: '6px 0' }}>
                Waiting for next committed block with L1 cache counters (stx)…
              </div>
            )}
          </div>

          {/* Tier 2: DO SQLite pg Tables */}
          <div className="tf-tier-box">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span style={{ fontSize: 11.5, fontWeight: 600, color: '#BDF3FF' }}>
                Tier 2 · Durable Object SQLite (pg tables)
              </span>
              <span className="mono" style={{ fontSize: 10, color: '#8E909D' }}>
                {fmt(block.step.gets)} gets ({bytes(block.step.get_b)}) · {fmt(block.step.puts)} puts ({bytes(block.step.put_b)})
              </span>
            </div>

            {dbEntries.length > 0 ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
                {dbEntries.map(([tb, stat]) => {
                  const meta = DB_TABLE_META[tb] || { label: tb, group: 'Other', color: '#8E909D' }
                  const gPct = (stat.g / maxDbOps) * 100
                  const pPct = (stat.p / maxDbOps) * 100
                  return (
                    <div key={tb} className="tf-tier-row">
                      <span className="mono" style={{ color: meta.color, fontSize: 10.5, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={meta.label}>
                        {meta.label}
                      </span>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                        <div style={{ height: 5, background: '#171c28', borderRadius: 2, overflow: 'hidden' }} title={'Reads: ' + stat.g + ' (' + bytes(stat.gb) + ')'}>
                          <div style={{ width: gPct + '%', height: '100%', background: '#2A7EDF' }} />
                        </div>
                        <div style={{ height: 5, background: '#171c28', borderRadius: 2, overflow: 'hidden' }} title={'Writes: ' + stat.p + ' (' + bytes(stat.pb) + ')'}>
                          <div style={{ width: pPct + '%', height: '100%', background: '#1CE7C2' }} />
                        </div>
                      </div>
                      <span className="mono" style={{ textAlign: 'right', fontSize: 10, color: '#B2BCC9' }}>
                        <span style={{ color: '#60A5FA' }}>{stat.g}r</span>
                        {' / '}
                        <span style={{ color: '#1CE7C2' }}>{stat.p}w</span>
                        {stat.d > 0 ? <span style={{ color: '#E5484D' }}> -{stat.d}</span> : null}
                      </span>
                    </div>
                  )
                })}
              </div>
            ) : (
              <div className="mono" style={{ fontSize: 11, color: '#7C8494', padding: '6px 0' }}>
                Per-table SQLite breakdown appears on blocks executed after worker deploy.
              </div>
            )}
          </div>
        </div>
      </div>
    </section>
  )
}

function TxCacheBucket(props: { label: string; hits: number; misses: number; extra: number; extraLabel?: string }) {
  const { label, hits, misses, extra, extraLabel } = props
  const tot = hits + misses + extra
  return (
    <div style={{ background: '#121826', border: '1px solid rgba(255,255,255,0.06)', borderRadius: 5, padding: '6px 8px' }}>
      <div style={{ fontSize: 10, color: '#8E909D', marginBottom: 3 }}>{label}</div>
      <div className="mono" style={{ fontSize: 11, display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        <span style={{ color: '#3CFF73' }}>{hits} hit</span>
        <span style={{ color: misses > 0 ? '#F76B15' : '#5D6474' }}>{misses} DB</span>
        {extra > 0 && <span style={{ color: '#1CE7C2' }}>{extra} {extraLabel || 'skip'}</span>}
        {tot === 0 && <span style={{ color: '#5D6474' }}>0 ops</span>}
      </div>
    </div>
  )
}

function CacheTierRow(props: {
  label: string
  hits: number
  misses: number
  skips: number
  skipLabel?: string
  written: number
  evict: number
}) {
  const { label, hits, misses, skips, skipLabel, written, evict } = props
  const tot = hits + misses + skips
  const hitPct = tot > 0 ? ((hits + skips) / tot) * 100 : null
  const wHit = tot > 0 ? (hits / tot) * 100 : 0
  const wSkip = tot > 0 ? (skips / tot) * 100 : 0
  const wMiss = tot > 0 ? (misses / tot) * 100 : 0
  return (
    <div className="tf-tier-row">
      <div style={{ minWidth: 0 }}>
        <div style={{ color: '#F7F8F8', fontWeight: 500, fontSize: 11 }}>{label}</div>
        <div className="mono" style={{ fontSize: 9.5, color: '#5D6474' }}>
          {written > 0 ? written + ' wr' : 'read-only'}
          {evict > 0 ? ' · ' + evict + ' ev' : ''}
        </div>
      </div>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
        <div className="tf-stack-bar" title={hits + ' hits, ' + skips + ' ' + (skipLabel || 'empty skips') + ', ' + misses + ' SQLite fetches'}>
          {hits > 0 && <div style={{ width: wHit + '%', background: '#3CFF73' }} />}
          {skips > 0 && <div style={{ width: wSkip + '%', background: '#1CE7C2' }} />}
          {misses > 0 && <div style={{ width: wMiss + '%', background: '#F76B15' }} />}
        </div>
        <div className="mono" style={{ fontSize: 9.5, color: '#8E909D', display: 'flex', justifyContent: 'space-between' }}>
          <span>{hits} hit{skips > 0 ? ' +' + skips + ' ' + (skipLabel || 'skip') : ''}</span>
          <span style={{ color: misses > 0 ? '#F76B15' : '#5D6474' }}>{misses} SQLite</span>
        </div>
      </div>
      <div className="mono" style={{ textAlign: 'right', fontSize: 11, fontWeight: 600, color: hitPct == null ? '#5D6474' : hitPct >= 80 ? '#3CFF73' : hitPct >= 50 ? '#E5B319' : '#F76B15' }}>
        {hitPct != null ? hitPct.toFixed(0) + '%' : '–'}
      </div>
    </div>
  )
}
