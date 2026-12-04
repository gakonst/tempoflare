import { useMemo, useState } from 'react'
import { BlockExecution, type FollowMode } from './components/BlockExecution'
import { BlockProgression } from './components/BlockProgression'
import { BlockRail } from './components/BlockRail'
import { BlocksView } from './components/BlocksView'
import { Header, type NavTab } from './components/Header'
import { LiveMetricsTable } from './components/LiveMetricsTable'
import { OverviewCards } from './components/OverviewCards'
import { PipelineSankey } from './components/PipelineSankey'
import { RpcView } from './components/RpcView'
import { bytes, fmt, useLiveTelemetry, useSpotCheck } from './data'

export function App() {
  const { probe, status, upstream, samples, freshBlocks, lastNewBlockAt } = useLiveTelemetry()
  const [tab, setTab] = useState<NavTab>('overview')
  const [railOpen, setRailOpen] = useState(() => (typeof window !== 'undefined' ? window.innerWidth > 960 : true))
  const [selectedBlock, setSelectedBlock] = useState<number | null>(null)
  const [followMode, setFollowMode] = useState<FollowMode>('multitx')

  const p = probe.v
  const st = status.v
  const blocks = p?.blocks ?? []
  const latestBlock = blocks.length ? blocks[blocks.length - 1] : null

  const multiTxBlocks = useMemo(
    () => blocks.filter((b) => (b.txl ? b.txl.length >= 2 : b.txs >= 2)),
    [blocks],
  )
  const latestMultiTx = multiTxBlocks.length ? multiTxBlocks[multiTxBlocks.length - 1] : null

  const activeBlock =
    (selectedBlock != null ? blocks.find((b) => b.n === selectedBlock) : null) ??
    (followMode === 'multitx' && latestMultiTx ? latestMultiTx : latestBlock)

  const head = latestBlock?.n ?? st?.height ?? null
  const spot = useSpotCheck(head)
  const lagBlocks = head != null && upstream.v != null ? Math.max(0, upstream.v - head) : (st?.lag_blocks ?? 0)

  return (
    <div className="tf-shell">
      <div className="tf-top-accent" />
      <Header
        tab={tab}
        setTab={setTab}
        railOpen={railOpen}
        setRailOpen={setRailOpen}
        probe={p}
        status={st}
        err={probe.err}
        lastNewBlockAt={lastNewBlockAt}
      />

      <div className="tf-body">
        {railOpen && (
          <BlockRail
            blocks={blocks}
            selectedBlock={selectedBlock}
            onSelect={setSelectedBlock}
            freshBlocks={freshBlocks}
            epoch={st?.id_epoch ?? null}
            certs={st?.id_verified ?? null}
            lagBlocks={lagBlocks}
          />
        )}

        <main className="tf-main">
          <div className="tf-container">
            {tab === 'overview' && (
              <>
                <OverviewCards
                  probe={p}
                  status={st}
                  upstream={upstream.v}
                  samples={samples}
                  latestBlock={latestBlock}
                />

                <BlockProgression
                  blocks={blocks}
                  selectedBlock={selectedBlock ?? (followMode === 'multitx' ? latestMultiTx?.n ?? null : null)}
                  onSelect={setSelectedBlock}
                />

                <BlockExecution
                  block={activeBlock}
                  followMode={followMode}
                  setFollowMode={setFollowMode}
                  isPinned={selectedBlock != null}
                  onResetLive={() => setSelectedBlock(null)}
                  multiTxCount={multiTxBlocks.length}
                />

                <PipelineSankey
                  block={activeBlock}
                  probe={p}
                  status={st}
                  samples={samples}
                  isPinned={selectedBlock != null}
                  onResetLive={() => setSelectedBlock(null)}
                />

                <LiveMetricsTable
                  probe={p}
                  status={st}
                  spot={spot}
                  onOpenRpc={() => setTab('rpc')}
                />
              </>
            )}

            {tab === 'blocks' && (
              <>
                <BlockExecution
                  block={activeBlock}
                  followMode={followMode}
                  setFollowMode={setFollowMode}
                  isPinned={selectedBlock != null}
                  onResetLive={() => setSelectedBlock(null)}
                  multiTxCount={multiTxBlocks.length}
                />
                <BlocksView
                  blocks={blocks}
                  probe={p}
                  selectedBlock={selectedBlock}
                  onSelect={setSelectedBlock}
                />
              </>
            )}

            {tab === 'rpc' && (
              <RpcView head={head} spot={spot} />
            )}

            <footer className="tf-footer">
              <span>
                Chain DO {p?.chain || '–'} · DB {bytes(p?.db_bytes ?? st?.host?.db_bytes)} · {fmt(st?.ok ?? p?.totals?.blocks)} blocks verified · {fmt(p?.totals?.commits)} commits · {fmt(p?.host?.alarms)} alarms
              </span>
              <span style={{ display: 'flex', gap: 12 }}>
                <a href="/blocks" target="_blank" rel="noreferrer">/blocks</a>
                <a href="/status" target="_blank" rel="noreferrer">/status</a>
                <a href="https://github.com/gakonst/tempoflare" target="_blank" rel="noreferrer">github.com/gakonst/tempoflare</a>
              </span>
            </footer>
          </div>
        </main>
      </div>
    </div>
  )
}
