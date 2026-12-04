// tempoflare's homepage: proof that the node works, live. Our head against
// rpc.tempo.xyz's, every recent block's checks, the end-to-end time per
// stage, and the Cloudflare infrastructure each block went through.
import { Badge, Button, Container, Grid, Stack, StatusIndicator, style, Surface, Table, TempoLogo } from '@tempoxyz/ds'
import { useEffect, useMemo, useState } from 'react'
import { Flow } from './Flow.js'
import { type Block, type Quant, CHECKS, STAGE_LABELS, UPSTREAM, bytes, fmt, ms, passes, rpc, short, useProbe, usePoll, useStatus, useUpstreamHead } from './data.js'

function Tile(props: { label: string; value: string; unit?: string; note?: string }) {
  return (
    <Surface size="small" {...styles.tile()}>
      <dt {...styles.tileLabel()}>{props.label}</dt>
      <dd {...styles.tileValue()}>
        {props.value}
        {props.unit && <span {...styles.unit()}> {props.unit}</span>}
        {props.note && <span {...styles.note()}>{props.note}</span>}
      </dd>
    </Surface>
  )
}

function ago(t: number, now: number) {
  const s = Math.max(0, Math.round((now - t) / 1000))
  return s < 60 ? s + ' s ago' : Math.round(s / 60) + ' min ago'
}

// Our head's block from our JSON-RPC and from rpc.tempo.xyz: the fields must match.
function useSpotCheck(head: number | null) {
  return usePoll<any>(async () => {
    if (head == null) return null
    const n = '0x' + head.toString(16)
    const [a, b] = await Promise.all([rpc('/', 'eth_getBlockByNumber', [n, false]), rpc(UPSTREAM, 'eth_getBlockByNumber', [n, false])])
    const fields = ['hash', 'stateRoot', 'receiptsRoot', 'logsBloom', 'gasUsed', 'transactionsRoot']
    return { n: head, at: Date.now(), fields: fields.map((f) => ({ f, ours: a?.[f], theirs: b?.[f], ok: !!a && !!b && a[f] === b[f] })) }
  }, 10000)
}

export function App() {
  const probe = useProbe()
  const status = useStatus()
  const up = useUpstreamHead()
  const [now, setNow] = useState(Date.now())
  const [sel, setSel] = useState<number | null>(null)
  useEffect(() => { const t = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(t) }, [])
  const p = probe.v
  const st = status.v
  const blocks = p?.blocks || []
  const latest = blocks[blocks.length - 1]
  const ours = st?.height ?? latest?.n ?? null
  const head = Math.max(ours ?? 0, latest?.n ?? 0) || null
  const upHead = up.v ?? st?.upstream?.latest ?? null
  const lag = head != null && upHead != null && head > 0 ? Math.max(0, upHead - head) : null
  const block: Block | undefined = (sel != null && blocks.find((b) => b.n === sel)) || latest
  const spot = useSpotCheck(head)
  // the e2e lane's shape (status.e2e) when it is there, else the probe's
  const e2eSrc = st?.e2e?.ms ? 'status' : 'probe'
  const e2eRaw: Record<string, Quant | null> = st?.e2e?.ms || p?.e2e?.ms || {}
  const e2e: Record<string, Quant> = Object.fromEntries(Object.entries(e2eRaw).filter(([, q]) => q && typeof q.p50 === 'number')) as Record<string, Quant>
  const e2eWindow = e2eSrc === 'status' ? st?.e2e?.window : p?.e2e?.window
  const live = probe.err == null && p != null && now - (p.at || 0) < 30000
  // height 0 and no block yet: the snapshot is still being imported
  const importing = st != null && !st.height && !blocks.length
  const intent = !live ? 'negative' : importing || lag == null ? 'neutral' : lag <= 3 ? 'positive' : 'warning'
  const state = !live ? (p ? 'Unreachable' : 'Connecting') : importing ? 'Importing the snapshot' : lag == null ? 'Live' : lag <= 3 ? 'Following the head' : 'Catching up, ' + fmt(lag) + ' blocks behind'
  const recent = useMemo(() => [...blocks].reverse().slice(0, 24), [blocks])
  const verified = st?.ok ?? null

  return (
    <div {...styles.page()}>
    <Container size="wide" {...styles.inner()}>
      <Stack gap="32">
        <header {...styles.header()}>
          <div {...styles.brand()}>
            <TempoLogo type="mark" />
            <span {...styles.wordmark()}>tempoflare</span>
            <Badge size="small">Mainnet</Badge>
          </div>
          <h1 {...styles.h1()}>A Tempo node on Cloudflare</h1>
          <p {...styles.lede()}>
            One Durable Object follows Tempo mainnet with no witnesses: it takes only blocks and their finalization certificates, executes every block in wasm against its own state in DO SQLite, and checks the state root, receipts root, bloom and gas against the header.
          </p>
          <StatusIndicator intent={intent} role="status">{state}</StatusIndicator>
        </header>

        <section aria-labelledby="head-title">
          <h2 id="head-title" {...styles.h2()}>Head</h2>
          <dl {...styles.tiles()}>
            <Tile label="Our head" value={fmt(head)} note={importing ? 'Snapshot import in progress' : undefined} />
            <Tile label="rpc.tempo.xyz head" value={fmt(upHead)} />
            <Tile label="Lag" value={importing ? '–' : fmt(lag)} unit={lag === 1 ? 'block' : 'blocks'} />
            <Tile label="Received to verified, p50" value={e2e.verified ? fmt(e2e.verified.p50, e2e.verified.p50 < 10 ? 1 : 0) : '–'} unit="ms" />
            <Tile label="Received to durable, p50" value={e2e.durable ? (e2e.durable.p50 < 1000 ? fmt(e2e.durable.p50, e2e.durable.p50 < 10 ? 1 : 0) : fmt(e2e.durable.p50 / 1000, 1)) : '–'} unit={e2e.durable && e2e.durable.p50 >= 1000 ? 's' : 'ms'} />
            <Tile label="Verified since import" value={fmt(verified)} unit="blocks" />
            <Tile label="Bad blocks" value={fmt(st?.bad)} />
            <Tile label="Rollbacks" value={fmt(st?.host?.rollbacks ?? p?.host?.rollbacks)} />
          </dl>
          <p {...styles.caption()}>
            {latest ? 'Last block executed ' + ago(latest.t, now) + '. ' : ''}rpc.tempo.xyz is read by your browser directly. {st?.import_us != null && st?.blocks != null ? fmt(st.blocks) + ' blocks executed since the snapshot import, ' + fmt(st.txs) + ' transactions.' : ''}
          </p>
        </section>

        <section aria-labelledby="flow-title">
          <div {...styles.sectionHead()}>
            <h2 id="flow-title" {...styles.h2()}>{block ? 'Block ' + fmt(block.n) + ' on Cloudflare' : 'Blocks on Cloudflare'}</h2>
            {sel != null && <Button size="small" variant="secondary" onClick={() => setSel(null)}>Follow the latest block</Button>}
          </div>
          {block && p ? <Flow block={block} probe={p} follow={sel == null} /> : <p {...styles.caption()}>{probe.err ? 'The block probe did not answer: ' + probe.err + '. It retries every second.' : 'Waiting for the first block.'}</p>}
          {p && (
            <p {...styles.caption()}>
              Request path for this page: your browser to the Worker in {p.edge_colo || '–'}, then a Durable Object call to the Chain DO in {p.colo || '–'}. R2: {p.r2 ? 'bound' : 'not bound'}. Replica DOs and shards: {p.replicas || 'none'}. The bars replay each stage in order when a block arrives; they are not to scale.
            </p>
          )}
        </section>

        <section aria-labelledby="e2e-title">
          <h2 id="e2e-title" {...styles.h2()}>New payload, end to end</h2>
          <div {...styles.scroll()}>
            <Table size="small" {...styles.e2eTable()}>
              <Table.Caption>Milliseconds per block over the last {fmt(e2eWindow)} blocks this Durable Object executed. Workers move the clock only when I/O completes, so a wasm step is timed as a whole, at the first I/O after it. Blocks commit in batches of {p?.commit_blocks ?? 64}, so durable includes the wait for the batch.</Table.Caption>
              <Table.Head>
                <Table.Row>
                  <Table.HeaderCell>Stage</Table.HeaderCell>
                  <Table.HeaderCell justify="end">p50</Table.HeaderCell>
                  <Table.HeaderCell justify="end">p90</Table.HeaderCell>
                  <Table.HeaderCell justify="end">p99</Table.HeaderCell>
                  <Table.HeaderCell justify="end">Max</Table.HeaderCell>
                  <Table.HeaderCell>Samples</Table.HeaderCell>
                </Table.Row>
              </Table.Head>
              <Table.Body>
                {Object.entries(e2e).map(([k, q]) => (
                  <Table.Row key={k}>
                    <Table.Cell>{STAGE_LABELS[k] || k}</Table.Cell>
                    <Table.Cell justify="end" numeric>{fmt(q.p50, 1)}</Table.Cell>
                    <Table.Cell justify="end" numeric>{fmt(q.p90, 1)}</Table.Cell>
                    <Table.Cell justify="end" numeric>{fmt(q.p99, 1)}</Table.Cell>
                    <Table.Cell justify="end" numeric>{fmt(q.max, 1)}</Table.Cell>
                    <Table.Cell numeric>{fmt(q.n)}</Table.Cell>
                  </Table.Row>
                ))}
              </Table.Body>
            </Table>
          </div>
        </section>

        <section aria-labelledby="blocks-title">
          <h2 id="blocks-title" {...styles.h2()}>Recent blocks</h2>
          <div {...styles.scroll()}>
            <Table size="small" interactive {...styles.blocksTable()}>
              <Table.Caption>Every check compares the executed block with its header. Select a block to see its stages.</Table.Caption>
              <Table.Head>
                <Table.Row>
                  <Table.HeaderCell>Block</Table.HeaderCell>
                  <Table.HeaderCell>Hash</Table.HeaderCell>
                  <Table.HeaderCell justify="end">Txs</Table.HeaderCell>
                  <Table.HeaderCell>Checks</Table.HeaderCell>
                  <Table.HeaderCell justify="end">Fetch</Table.HeaderCell>
                  <Table.HeaderCell justify="end">Step</Table.HeaderCell>
                  <Table.HeaderCell justify="end">Rows read</Table.HeaderCell>
                  <Table.HeaderCell>Commit</Table.HeaderCell>
                </Table.Row>
              </Table.Head>
              <Table.Body>
                {recent.map((b) => {
                  const fails = CHECKS.filter(([k]) => b.checks[k] != null && !passes(k, b.checks[k])).map(([, l]) => l)
                  const n = CHECKS.filter(([k]) => b.checks[k] != null).length
                  return (
                    <Table.Row key={b.n} onClick={() => setSel(b.n)} aria-selected={block?.n === b.n} tabIndex={0} onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); setSel(b.n) } }}>
                      <Table.Cell numeric>{fmt(b.n)}</Table.Cell>
                      <Table.Cell mono>{short(b.hash)}</Table.Cell>
                      <Table.Cell justify="end" numeric>{fmt(b.txs)}</Table.Cell>
                      <Table.Cell status={fails.length ? 'negative' : 'positive'}>{fails.length ? 'Failed: ' + fails.join(', ') : n + ' of ' + n + ' passed'}</Table.Cell>
                      <Table.Cell justify="end" numeric>{ms(b.ms.fetch)}</Table.Cell>
                      <Table.Cell justify="end" numeric>{ms(b.ms.step ?? b.ms.commit_step)}</Table.Cell>
                      <Table.Cell justify="end" numeric>{fmt(b.step.rows_read)}</Table.Cell>
                      <Table.Cell>{b.commit != null ? 'Batch #' + b.commit : 'Pending'}</Table.Cell>
                    </Table.Row>
                  )
                })}
              </Table.Body>
            </Table>
          </div>
        </section>

        <section aria-labelledby="rpc-title">
          <h2 id="rpc-title" {...styles.h2()}>JSON-RPC against rpc.tempo.xyz</h2>
          {spot.v ? (
            <Stack gap="8">
              <StatusIndicator intent={spot.v.fields.every((f: any) => f.ok) ? 'positive' : 'negative'} role="status">
                {spot.v.fields.every((f: any) => f.ok) ? 'Matches' : 'Differs'}
              </StatusIndicator>
              <p {...styles.caption()}>
                eth_getBlockByNumber({fmt(spot.v.n)}) from this worker and from rpc.tempo.xyz, compared field by field ({spot.v.fields.map((f: any) => f.f + (f.ok ? '' : ' differs')).join(', ')}), checked {ago(spot.v.at, now)}. It repeats every 10 s.
              </p>
            </Stack>
          ) : (
            <p {...styles.caption()}>{spot.err ? 'The spot check failed: ' + spot.err + '. It retries in 10 s.' : 'Comparing our head block with rpc.tempo.xyz.'}</p>
          )}
        </section>

        <footer {...styles.footer()}>
          <p {...styles.caption()}>
            Chain DO {p?.chain || '–'} · database {bytes(p?.db_bytes)} · {fmt(p?.totals?.blocks)} blocks, {fmt(p?.totals?.commits)} commits and {fmt(p?.host?.alarms)} alarms since this object started · data from <a href="/blocks" {...styles.link()}>/blocks</a> and <a href="/status" {...styles.link()}>/status</a> · source on <a href="https://github.com/gakonst/tempoflare" {...styles.link()}>GitHub</a>
          </p>
        </footer>
      </Stack>
    </Container>
    </div>
  )
}

namespace styles {
  export const page = style({ backgroundColor: 'background.primary', color: 'content.primary', minHeight: '100vh !custom' })
  export const inner = style({ paddingBlock: '24', '@media 640': { paddingBlock: '48' } })
  export const header = style({ alignItems: 'flex-start', display: 'flex', flexDirection: 'column', rowGap: '12' })
  export const brand = style({ alignItems: 'center', columnGap: '8', display: 'flex' })
  export const wordmark = style({ typography: 'body.b2Strong' })
  export const h1 = style({ margin: '0', typography: 'heading.h1' })
  export const h2 = style({ margin: '0', marginBlockEnd: '12', typography: 'heading.h3' })
  export const lede = style({ color: 'content.secondary', margin: '0', maxWidth: '768', typography: 'body.b2' })
  export const sectionHead = style({ alignItems: 'center', columnGap: '12', display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', marginBlockEnd: '0' })
  export const tiles = style({
    display: 'grid',
    gap: '12',
    gridTemplateColumns: 'repeat(2, minmax(0, 1fr)) !custom',
    margin: '0',
    '@media 768': { gridTemplateColumns: 'repeat(4, minmax(0, 1fr)) !custom' },
  })
  export const tile = style({ boxShadow: '0 0 0 1px light-dark(#0000001a, #ffffff1f) !custom' })
  export const tileLabel = style({ color: 'content.secondary', marginBlockEnd: '8', typography: 'body.b3' })
  export const tileValue = style({ fontVariantNumeric: 'tabular-nums !custom', margin: '0', overflowWrap: 'anywhere', typography: 'heading.h3', '@media 640': { typography: 'heading.h2' } })
  export const unit = style({ color: 'content.secondary', typography: 'body.b2' })
  export const note = style({ color: 'content.secondary', display: 'block', typography: 'body.b3' })
  export const caption = style({ color: 'content.secondary', margin: '0', marginBlockStart: '12', typography: 'body.b3' })
  // data tables keep their columns on a phone and scroll sideways instead
  export const e2eTable = style({ minWidth: '36rem !custom' })
  export const blocksTable = style({ minWidth: '48rem !custom' })
  export const scroll = style({ overflowX: 'auto', WebkitOverflowScrolling: 'touch !custom' })
  export const footer = style({ paddingBlockEnd: '24' })
  export const link = style({ color: 'content.primary' })
}
