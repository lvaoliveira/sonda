import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Link, Navigate, useParams, useSearchParams } from 'react-router'
import { type Async, useApi, useAsync, useShell } from '@/api/hooks'
import { type FacetKey, type FlowStep, type IssueDetail, type IssuePage, type IssuePatch, type IssueSummary, PROMPT_LIMIT, type TriageStatus } from '@/api/types'
import { AppShell } from '@/components/shell/AppShell'
import { CodeViewer, Tokens } from '@/components/sonda/CodeViewer'
import { Button, Toast, type ToastMessage } from '@/components/sonda/controls'
import { Mono, PageHeader } from '@/components/sonda/layout'
import { ReasonForm } from '@/components/sonda/triage'
import { SeverityGlyph, SeverityPill } from '@/components/sonda/status'
import { formatAge, formatEffort, formatNumber, shortDate } from '@/lib/format'
import { DEFAULT_FILTER, filterFromParams, type IssueFilter, issuesUrl, PAGE_SIZE, toQuery } from '@/lib/issues'
import { CATEGORY_LABEL, DECISION_PROMPT, languageLabel, SEVERITY, SEVERITY_ORDER, STATUS_COLOR, STATUS_LABEL } from '@/lib/visual'
import { copyText } from '@/lib/clipboard'
import { falsePositiveReportUrl } from '@/lib/links'

/** Every project's issues. A link for one project goes to its own Issues tab instead. */
export function IssuesPage() {
  const [params] = useSearchParams()
  const project = params.get('project')
  if (project) {
    const rest = Object.fromEntries([...params].filter(([k]) => k !== 'project'))
    return <Navigate replace to={issuesUrl(project, rest)} />
  }
  return <IssuesScreen />
}

/** A project's Issues tab: the same page, fixed to the project. */
export function ProjectIssuesPage() {
  const { key = '' } = useParams()
  return <IssuesScreen project={key} />
}

function IssuesScreen({ project }: Readonly<{ project?: string }>) {
  const api = useApi()
  const shell = useAsync(() => api.shell(), [api])
  const crumbs = project
    ? [
        { label: 'Projects', to: '/projects' },
        { label: project, to: `/projects/${encodeURIComponent(project)}` },
        { label: 'Issues', to: issuesUrl(project) },
      ]
    : [{ label: 'Issues', to: '/issues' }]
  return (
    <AppShell crumbs={crumbs} project={project}>
      {shell.state === 'error' && <p role="alert">Could not load issues: {shell.error.message}</p>}
      {shell.state === 'loading' && <IssuesSkeleton />}
      {/* Another project's tab starts afresh. */}
      {shell.state === 'ready' && <Issues key={project} me={shell.data.me} project={project} />}
    </AppShell>
  )
}

function IssuesSkeleton() {
  return (
    <>
      <PageHeader title="Issues" summary="Loading…" />
      <div aria-busy="true" className="sd-placeholder grid min-h-[520px] grid-cols-[minmax(0,1fr)_minmax(0,1.3fr)] gap-px overflow-hidden rounded-xl bg-line">
        <div className="flex flex-col gap-3 bg-panel-2 p-4">
          {Array.from({ length: 6 }, (_, i) => (
            <div key={i} className="h-[52px] rounded-lg bg-hover" />
          ))}
        </div>
        <div className="flex flex-col gap-3 bg-panel-2 p-4">
          <div className="h-6 w-3/5 rounded bg-hover" />
          <div className="h-[220px] rounded-lg bg-hover" />
        </div>
      </div>
    </>
  )
}

function useWide(min: number) {
  const query = `(min-width: ${min}px)`
  const [wide, setWide] = useState(() => window.matchMedia(query).matches)
  useEffect(() => {
    const mq = window.matchMedia(query)
    const onChange = () => setWide(mq.matches)
    mq.addEventListener('change', onChange)
    return () => mq.removeEventListener('change', onChange)
  }, [query])
  return wide
}

/**
 * A height that ends the panel at the window's bottom, above the page's own
 * bottom margin, so the list, the filters and the detail scroll inside it and
 * the list's pager stays in view. Never less than `min`: on a short window the
 * page scrolls instead.
 */
function useFitToWindow(min: number) {
  // A callback ref: the panel mounts after the first load, not with the page.
  const [el, setEl] = useState<HTMLDivElement | null>(null)
  const [height, setHeight] = useState<number>()
  useEffect(() => {
    if (!el) return
    const fit = () => {
      const top = el.getBoundingClientRect().top + window.scrollY
      // What stays under the panel, the last thing in its parent: the
      // parent's bottom padding, and whatever follows the parent. Not the
      // gap between the panel and the page's end: the parent stretches to
      // fill a taller window, and that space is the panel's to take.
      const parent = el.parentElement
      const below = parent
        ? document.documentElement.scrollHeight - (parent.getBoundingClientRect().bottom + window.scrollY) + Number.parseFloat(getComputedStyle(parent).paddingBottom)
        : 0
      const next = Math.max(min, Math.floor(window.innerHeight - top - Math.max(0, below)))
      setHeight((h) => (h === next ? h : next))
    }
    fit()
    window.addEventListener('resize', fit)
    // What sits above the panel (a drill-down, an error) moves it.
    const observer = typeof ResizeObserver === 'undefined' ? undefined : new ResizeObserver(fit)
    if (el.parentElement) observer?.observe(el.parentElement)
    return () => {
      window.removeEventListener('resize', fit)
      observer?.disconnect()
    }
  }, [el, min])
  return [setEl, height] as const
}

/** Triage changes made on this page, laid over the server's list until it reloads. */
type Overrides = Record<number, Pick<IssueSummary, 'status' | 'assignee'>>

function Issues({ me, project }: Readonly<{ me: string | null; project?: string }>) {
  const api = useApi()
  const [params, setParams] = useSearchParams()
  const drill = useMemo(() => filterFromParams(params, project), [params, project])
  // What resetting goes back to: on a project's tab, still that project.
  const [base] = useState<IssueFilter>(() => (project ? { ...DEFAULT_FILTER, project, branch: drill?.filter.branch } : DEFAULT_FILTER))
  const { filter, setFilter, offset, setOffset, selectedId, setSelectedId } = useListState(drill, base)
  const [checked, setChecked] = useState<number[]>([])
  const toggleChecked = (id: number) => setChecked((c) => (c.includes(id) ? c.filter((x) => x !== id) : [...c, id]))
  const [overrides, setOverrides] = useState<Overrides>({})
  const [detailVersion, setDetailVersion] = useState(0)
  const [toast, setToast] = useState<ToastMessage | null>(null)
  const [manualPrompt, setManualPrompt] = useState<string | null>(null)
  const clearToast = useCallback(() => setToast(null), [])
  const wide = useWide(1280)
  // On a phone, one pane at a time: the list, or the issue picked from it.
  const narrow = !useWide(900)
  const [reading, setReading] = useState(false)
  const listHidden = narrow && reading
  // Where the phone's list was scrolled to, for coming back from an issue.
  const listScroll = useRef(0)
  const [showFacets, setShowFacets] = useFacets(wide)
  const [panel, panelHeight] = useFitToWindow(420)

  const loaded = useAsync(() => api.issues(toQuery(filter, me ?? '', offset)), [api, filter, offset, me])
  const page = useLastLoaded(loaded)
  const items = useMemo(() => (page?.items ?? []).map((i) => ({ ...i, ...overrides[i.id] })), [page, overrides])
  const selected = items.find((i) => i.id === selectedId) ?? items[0]

  const changeFilter = (patch: Partial<IssueFilter>) => {
    setFilter((f) => ({ ...f, ...patch }))
    setOffset(0)
    setSelectedId(null)
    setChecked([])
    if (drill) setParams({})
  }
  const toggleIn = (key: FacetKey, value: string) => {
    const current = filter[key] as string[]
    changeFilter({ [key]: current.includes(value) ? current.filter((v) => v !== value) : [...current, value] })
  }

  const remember = (updated: IssueDetail[]) => {
    setOverrides((o) => ({ ...o, ...Object.fromEntries(updated.map((u) => [u.id, { status: u.status, reason: u.reason, assignee: u.assignee }])) }))
    setDetailVersion((v) => v + 1)
  }
  /** Resolves whether the change was saved. */
  const apply = async (ids: number[], patch: IssuePatch, message: string) => {
    const before = items.filter((i) => ids.includes(i.id))
    try {
      remember(await Promise.all(ids.map((id) => api.updateIssue(id, patch))))
    } catch (e) {
      setToast({ text: `Not saved: ${(e as Error).message}` })
      return false
    }
    setToast({
      text: message,
      undo: async () => {
        remember(await Promise.all(before.map((b) => api.updateIssue(b.id, restorePatch(b)))))
      },
    })
    return true
  }
  const setStatus = (ids: number[], status: TriageStatus, reason?: string) =>
    apply(ids, { status, ...(reason && { reason }) }, `Marked ${STATUS_LABEL[status].toLowerCase()}`)
  const assignToMe = (ids: number[]) => me && apply(ids, { assignee: me }, 'Assigned to you')
  const open = (id: number) => {
    setSelectedId(id)
    if (!narrow) return
    // The issue takes the list's place: start it at the top of the page,
    // not where the list was scrolled to.
    listScroll.current = window.scrollY
    setReading(true)
    window.scrollTo(0, 0)
  }
  const backToList = () => {
    setReading(false)
    requestAnimationFrame(() => window.scrollTo(0, listScroll.current))
  }
  /** The chosen issues (whatever their status), or the first PROMPT_LIMIT matching, as a prompt for an AI assistant (ADR-0025). */
  const copyPrompt = async (ids?: number[]) => {
    const query = toQuery(filter, me ?? '', 0)
    let prompt: string
    try {
      prompt = await api.issuesPrompt(ids ? { ...query, status: [] } : query, ids)
    } catch (e) {
      setToast({ text: `No prompt: ${(e as Error).message}` })
      return
    }
    if (!(await copyText(prompt))) {
      // The browser wouldn't copy (plain HTTP, after waiting on the server): copy it by hand.
      setManualPrompt(prompt)
      return
    }
    const n = ids?.length ?? Math.min(page?.total ?? 0, PROMPT_LIMIT)
    setToast({ text: `Copied a prompt for ${n} ${n === 1 ? 'issue' : 'issues'}: paste it into your AI assistant` })
  }

  useTriageKeys(items, selected, {
    select: setSelectedId,
    assign: (id) => assignToMe([id]),
    confirm: (id) => setStatus([id], 'confirmed'),
  })

  if (!page) {
    return loaded.state === 'error' ? <p role="alert">Could not load issues: {loaded.error.message}</p> : <IssuesSkeleton />
  }
  const columns = listColumns(narrow, showFacets, wide)
  const last = Math.min(page.offset + page.limit, page.total)

  return (
    <>
      <PageHeader
        title="Issues"
        summary={`${formatNumber(page.total)} ${page.total === 1 ? 'issue matches' : 'issues match'} · ${scopeLabel(filter)}`}
      >
        <div className="flex items-center gap-2">
          <Button onClick={() => setShowFacets(!showFacets)}>{showFacets ? 'Hide filters' : 'Filters'}</Button>
          <span className="text-xs text-fg-faint max-[640px]:hidden">
            <Key>j</Key> <Key>k</Key> move · <Key>a</Key> assign · <Key>c</Key> confirm
          </span>
        </div>
      </PageHeader>

      {drill && (
        <output className="flex items-center gap-2.5 rounded-[10px] bg-brand-soft px-3.5 py-2.5 text-[13px]">
          <span className="font-mono text-[10px] tracking-[.06em] text-brand uppercase">Drill-down</span>
          <span className="flex-1">{drill.description}</span>
          <button type="button" onClick={() => changeFilter(base)} className="cursor-pointer border-0 bg-transparent p-0 text-[12.5px] text-brand">
            Clear
          </button>
        </output>
      )}
      {loaded.state === 'error' && <p role="alert">Could not load issues: {loaded.error.message}</p>}

      {/* Ends at the window's bottom, so each pane scrolls on its own: the
          issue stays in view however far down the list it was picked, and
          the pager stays under the list. */}
      <div
        ref={panel}
        className="grid min-h-[420px] gap-px overflow-hidden rounded-xl bg-line"
        style={{ gridTemplateColumns: columns, gridTemplateRows: 'minmax(0, 1fr)', height: panelHeight, boxShadow: '0 0 0 1px var(--sd-line)' }}
      >
        {showFacets && !listHidden && <Facets page={page} filter={filter} base={base} me={me} toggleIn={toggleIn} changeFilter={changeFilter} />}

        <section hidden={listHidden} aria-label="Issue list" aria-busy={loaded.state === 'loading'} className="flex min-h-0 min-w-0 flex-col bg-panel-2">
          <ListBar
            page={page}
            last={last}
            checked={checked}
            me={me}
            onCopyPrompt={() => void copyPrompt(checked.length > 0 ? checked : undefined)}
            onAssign={() => assignToMe(checked)}
            onConfirm={() => setStatus(checked, 'confirmed')}
          />
          {items.length === 0 && <NothingMatches onReset={() => changeFilter(base)} />}
          <ul aria-label="Issues" className="m-0 flex min-h-0 flex-1 list-none flex-col overflow-auto p-0">
            {items.map((issue) => (
              <IssueRow
                key={issue.id}
                issue={issue}
                on={issue.id === selected?.id}
                checked={checked.includes(issue.id)}
                me={me}
                onOpen={() => open(issue.id)}
                onCheck={() => toggleChecked(issue.id)}
              />
            ))}
          </ul>
          {page.total > page.limit && <Pager page={page} last={last} onOffset={setOffset} />}
        </section>

        {selected && (!narrow || reading) && (
          <IssueView
            // A new issue starts at its top, not where the last one was scrolled to.
            key={selected.id}
            onBack={narrow ? backToList : undefined}
            id={selected.id}
            version={detailVersion}
            me={me}
            onStatus={(s, reason) => setStatus([selected.id], s, reason)}
            onAssign={() => assignToMe([selected.id])}
            onCopyPrompt={() => void copyPrompt([selected.id])}
          />
        )}
      </div>
      <Toast toast={toast} onDone={clearToast} />
      {manualPrompt !== null && <CopyByHand text={manualPrompt} onClose={() => setManualPrompt(null)} />}
    </>
  )
}

type Drill = ReturnType<typeof filterFromParams>

/** The filter, page and selected issue, which a new drill-down link (from another screen) replaces. */
function useListState(drill: Drill, base: IssueFilter) {
  const [filter, setFilter] = useState<IssueFilter>(drill?.filter ?? base)
  const [offset, setOffset] = useState(0)
  const [selectedId, setSelectedId] = useState<number | null>(drill?.issue ?? null)
  const [appliedDrill, setAppliedDrill] = useState(drill)
  if (drill !== appliedDrill) {
    setAppliedDrill(drill)
    if (drill) {
      setFilter(drill.filter)
      setOffset(0)
      setSelectedId(drill.issue)
    }
  }
  return { filter, setFilter, offset, setOffset, selectedId, setSelectedId }
}

/** The last data loaded, kept while the next loads instead of flashing a skeleton. */
function useLastLoaded<T>(loaded: Async<T>): T | null {
  const [last, setLast] = useState<T | null>(null)
  if (loaded.state === 'ready' && loaded.data !== last) setLast(loaded.data)
  return last
}

/** Facets follow the window width until toggled; crossing the breakpoint resets them. */
function useFacets(wide: boolean): [boolean, (show: boolean) => void] {
  const [facets, setFacets] = useState({ wide, show: wide })
  if (facets.wide !== wide) setFacets({ wide, show: wide })
  return [facets.show, (show) => setFacets({ wide, show })]
}

function isTyping(e: KeyboardEvent): boolean {
  return /INPUT|SELECT|TEXTAREA/.test((e.target as HTMLElement).tagName) || e.metaKey || e.ctrlKey
}

/** j/k move, a assigns to me, c confirms (not while typing). */
function useTriageKeys(
  items: IssueSummary[],
  selected: IssueSummary | undefined,
  act: { select: (id: number) => void; assign: (id: number) => void; confirm: (id: number) => void },
) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (isTyping(e) || !selected) return
      const at = Math.max(0, items.findIndex((i) => i.id === selected.id))
      const keys: Record<string, () => void> = {
        j: () => act.select(items[Math.min(items.length - 1, at + 1)].id),
        k: () => act.select(items[Math.max(0, at - 1)].id),
        a: () => act.assign(selected.id),
        c: () => act.confirm(selected.id),
      }
      keys[e.key]?.()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  })
}

/** What undoing a change sets back. "Fixed" is not a triage status: scans set it, and undo leaves it. */
function restorePatch(b: IssueSummary): IssuePatch {
  const assignee = b.assignee ?? ''
  if (b.status === 'fixed') return { assignee }
  return b.reason ? { status: b.status, reason: b.reason, assignee } : { status: b.status, assignee }
}

/** Above the list: which issues it shows, and what to do with the selected ones. */
function ListBar({
  page,
  last,
  checked,
  me,
  onCopyPrompt,
  onAssign,
  onConfirm,
}: Readonly<{ page: IssuePage; last: number; checked: number[]; me: string | null; onCopyPrompt: () => void; onAssign: () => void; onConfirm: () => void }>) {
  const n = checked.length
  return (
    <div className="flex min-h-12 flex-wrap items-center gap-2.5 border-b border-line px-3.5">
      <span className="font-semibold">{page.total === 0 ? 'No issues' : `${formatNumber(page.offset + 1)}–${formatNumber(last)} of ${formatNumber(page.total)}`}</span>
      <span className="flex-1" />
      {page.total > 0 && (
        <button
          type="button"
          onClick={onCopyPrompt}
          title={n > 0 ? undefined : `The first ${PROMPT_LIMIT} of these, for an AI assistant such as Claude Code`}
          className="h-[26px] cursor-pointer rounded-md border-0 bg-transparent px-2.5 text-xs edge-strong"
        >
          {n > 0 ? `Copy ${n} as prompt` : 'Copy as prompt'}
        </button>
      )}
      {n > 0 && (
        <span className="flex items-center gap-1.5 text-[12.5px]">
          <span className="text-fg-muted">{n} selected</span>
          {me && (
            <button type="button" onClick={onAssign} className="h-[26px] cursor-pointer rounded-md border-0 bg-brand px-2.5 text-xs font-semibold text-brand-ink">
              Assign to me
            </button>
          )}
          <button type="button" onClick={onConfirm} className="h-[26px] cursor-pointer rounded-md border-0 bg-transparent px-2.5 text-xs edge-strong">
            Confirm
          </button>
        </span>
      )}
    </div>
  )
}

function NothingMatches({ onReset }: Readonly<{ onReset: () => void }>) {
  return (
    <div className="flex flex-col gap-1.5 px-[18px] py-10">
      <span className="text-base font-semibold">Nothing matches</span>
      <span className="text-[13px] text-fg-muted">Either very good news or a filter that's too narrow.</span>
      <Button className="mt-2 self-start" onClick={onReset}>
        Reset filters
      </Button>
    </div>
  )
}

/**
 * An issue in the list. Its message is the button that opens it, stretched over
 * the whole row; the checkbox sits above it. The selected one is the one Tab
 * reaches.
 */
function IssueRow({
  issue,
  on,
  checked,
  me,
  onOpen,
  onCheck,
}: Readonly<{ issue: IssueSummary; on: boolean; checked: boolean; me: string | null; onOpen: () => void; onCheck: () => void }>) {
  const row = useRef<HTMLLIElement>(null)
  // Selected with j/k (or a drill-down link) past the list's edge: scroll it in.
  useEffect(() => {
    if (on) row.current?.scrollIntoView?.({ block: 'nearest' })
  }, [on])
  return (
    <li
      ref={row}
      className="relative grid grid-cols-[16px_14px_minmax(0,1fr)] items-start gap-2.5 border-b border-line py-3 pr-3.5 pl-[11px] hover:bg-hover"
      style={{ borderLeft: `3px solid ${on ? 'var(--sd-accent)' : 'transparent'}`, background: on ? 'var(--sd-panel)' : undefined }}
    >
      <input
        type="checkbox"
        aria-label={`Select ${issue.file}:${issue.line}`}
        checked={checked}
        onChange={onCheck}
        className="relative z-10 m-0 mt-[3px] accent-brand"
      />
      <SeverityGlyph severity={issue.severity} className="pt-[3px] text-[10px]" />
      <span className="flex min-w-0 flex-col gap-1">
        <button
          type="button"
          aria-current={on ? 'true' : undefined}
          tabIndex={on ? 0 : -1}
          onClick={onOpen}
          className="cursor-pointer border-0 bg-transparent p-0 text-left text-[13.5px] leading-[1.35] font-medium text-inherit after:absolute after:inset-0 after:content-['']"
        >
          {issue.message}
        </button>
        <Mono className="overflow-hidden text-[10.5px] text-ellipsis whitespace-nowrap text-fg-faint">
          {issue.file}:{issue.line}
        </Mono>
        <span className="flex flex-wrap items-center gap-2 text-xs text-fg-faint">
          <span style={{ color: STATUS_COLOR[issue.status] }}>{STATUS_LABEL[issue.status]}</span>
          <span>·</span>
          <span>{CATEGORY_LABEL[issue.category]}</span>
          <span>·</span>
          <span>{formatEffort(issue.effortMinutes)}</span>
          <span>·</span>
          <span>{formatAge(issue.detectedAt)}</span>
          {issue.isNew && <Tag accent>NEW</Tag>}
          {me && issue.assignee === me && <Tag>YOU</Tag>}
        </span>
      </span>
    </li>
  )
}

function Pager({ page, last, onOffset }: Readonly<{ page: IssuePage; last: number; onOffset: (offset: number) => void }>) {
  return (
    <nav aria-label="Pages" className="flex items-center justify-between gap-2 border-t border-line px-3.5 py-2.5">
      <Button disabled={page.offset === 0} onClick={() => onOffset(Math.max(0, page.offset - PAGE_SIZE))}>
        Previous
      </Button>
      <Button disabled={last >= page.total} onClick={() => onOffset(page.offset + PAGE_SIZE)}>
        Next
      </Button>
    </nav>
  )
}

const FACET_OPTIONS: Record<Exclude<FacetKey, 'component' | 'language' | 'rule'>, { value: string; label: string }[]> = {
  severity: SEVERITY_ORDER.map((s) => ({ value: s, label: SEVERITY[s].label })),
  category: (['vulnerability', 'bug', 'code_smell'] as const).map((c) => ({ value: c, label: CATEGORY_LABEL[c] })),
  status: (['open', 'confirmed', 'accepted', 'false_positive', 'fixed'] as const).map((s) => ({ value: s, label: STATUS_LABEL[s] })),
}

/** Rules shown before "Show all": a project can have issues from hundreds. */
const RULES_SHOWN = 8

type FacetOption = { value: string; label: string; mono?: boolean; title?: string }

/** The rules with issues, most issues first, by name; a selected one stays listed even at zero. */
function ruleOptions(page: IssuePage, selected: string[]): FacetOption[] {
  const counts = page.facets.rule ?? {}
  return [...new Set([...Object.keys(counts), ...selected])]
    .map((id) => {
      const name = page.ruleNames?.[id]
      return name ? { value: id, label: name, title: id } : { value: id, label: id, mono: true }
    })
    .sort((a, b) => (counts[b.value] ?? 0) - (counts[a.value] ?? 0) || a.label.localeCompare(b.label))
}

function Facets({
  page,
  filter,
  base,
  me,
  toggleIn,
  changeFilter,
}: Readonly<{
  page: IssuePage
  filter: IssueFilter
  /** What a saved view starts from. */
  base: IssueFilter
  me: string | null
  toggleIn: (key: FacetKey, value: string) => void
  changeFilter: (patch: Partial<IssueFilter>) => void
}>) {
  // Components come from the data; a selected one stays listed even at zero.
  const components = [...new Set([...Object.keys(page.facets.component), ...filter.component])].sort((a, b) => a.localeCompare(b))
  // Languages too, by their names.
  const languages = [...new Set([...Object.keys(page.facets.language), ...filter.language])]
    .map((l) => ({ value: l, label: languageLabel(l) }))
    .sort((a, b) => a.label.localeCompare(b.label))
  const [allRules, setAllRules] = useState(false)
  const groups: { label: string; key: FacetKey; options: FacetOption[]; shown?: number }[] = [
    { label: 'Severity', key: 'severity', options: FACET_OPTIONS.severity },
    { label: 'Category', key: 'category', options: FACET_OPTIONS.category },
    { label: 'Rule', key: 'rule', options: ruleOptions(page, filter.rule), shown: allRules ? undefined : RULES_SHOWN },
    { label: 'Status', key: 'status', options: FACET_OPTIONS.status },
    { label: 'Language', key: 'language', options: languages },
    { label: 'Component', key: 'component', options: components.map((c) => ({ value: c, label: c === '.' ? '(root)' : c, mono: true })) },
  ]
  const toggles = [
    { label: 'Assigned to me', key: 'mine' as const, disabled: !me, title: me ? undefined : 'Sign in with a name to use this' },
    { label: 'New code only', key: 'isNew' as const, disabled: false, title: undefined },
  ]
  const saved: [string, Partial<IssueFilter>, boolean][] = [
    ['My open issues', { mine: true }, !me],
    ['Vulnerabilities', { category: ['vulnerability'] }, false],
    ['On new code', { isNew: true }, false],
  ]
  return (
    <aside aria-label="Filters" className="flex flex-col gap-[18px] overflow-auto bg-panel-2 p-4">
      <div className="flex flex-col gap-1">
        {toggles.map((t) => {
          const on = filter[t.key]
          return (
            <button
              key={t.key}
              type="button"
              aria-pressed={on}
              disabled={t.disabled}
              title={t.title}
              onClick={() => changeFilter({ [t.key]: !on })}
              className="flex h-8 cursor-pointer items-center rounded-[7px] border-0 px-2.5 text-[13px] disabled:cursor-default disabled:opacity-45"
              style={{
                background: on ? 'var(--sd-accent-soft)' : 'transparent',
                color: on ? 'var(--sd-accent)' : 'var(--sd-text)',
                boxShadow: `inset 0 0 0 1px ${on ? 'var(--sd-accent)' : 'var(--sd-line-2)'}`,
              }}
            >
              {t.label}
            </button>
          )
        })}
      </div>
      {!filter.project && <ProjectFacet page={page} filter={filter} />}
      {groups.map((g) => (
        <fieldset key={g.key} className="m-0 flex flex-col gap-px border-0 p-0">
          <legend className="pb-2 micro-label">{g.label}</legend>
          {g.options.length === 0 && <span className="px-1.5 text-[12.5px] text-fg-faint">None</span>}
          {visibleOptions(g.options, filter[g.key] as string[], g.shown).map((o) => {
            const on = (filter[g.key] as string[]).includes(o.value)
            return (
              <label key={o.value} title={o.title} className="flex cursor-pointer items-center gap-[9px] rounded-md px-1.5 py-[5px] text-[13px] hover:bg-hover" style={{ background: on ? 'var(--sd-hover)' : undefined }}>
                <input type="checkbox" checked={on} onChange={() => toggleIn(g.key, o.value)} className="m-0 accent-brand" />
                {g.key === 'severity' && <SeverityGlyph severity={o.value as keyof typeof SEVERITY} className="w-2.5 text-[10px]" />}
                <span className={`min-w-0 flex-1 overflow-hidden text-ellipsis whitespace-nowrap ${o.mono ? 'font-mono text-[11px]' : ''}`}>{o.label}</span>
                <Mono className="text-[10px] text-fg-faint">{page.facets[g.key]?.[o.value] ?? 0}</Mono>
              </label>
            )
          })}
          {g.key === 'rule' && g.options.length > RULES_SHOWN && (
            <button type="button" onClick={() => setAllRules(!allRules)} className="cursor-pointer self-start border-0 bg-transparent px-1.5 py-[5px] text-[12.5px] text-brand">
              {allRules ? 'Show fewer' : `Show all ${g.options.length}`}
            </button>
          )}
        </fieldset>
      ))}
      <div className="flex flex-col gap-0.5 border-t border-line pt-3">
        <span className="pb-1.5 micro-label">Saved views</span>
        {saved.map(([label, patch, disabled]) => (
          <button
            key={label}
            type="button"
            disabled={disabled}
            onClick={() => changeFilter({ ...base, ...patch })}
            className="cursor-pointer rounded-md border-0 bg-transparent px-1.5 py-[5px] text-left text-[13px] text-fg-muted hover:bg-hover hover:text-fg disabled:cursor-default disabled:opacity-45"
          >
            {label}
          </button>
        ))}
      </div>
    </aside>
  )
}

/** The first `shown` options, and any selected beyond them; all when `shown` is unset. */
function visibleOptions(options: FacetOption[], selected: string[], shown?: number): FacetOption[] {
  if (shown === undefined) return options
  return options.filter((o, i) => i < shown || selected.includes(o.value))
}

/** On the all-projects page: each project, opening its own Issues tab with these filters. */
/** The page's columns: the list alone on a phone, else the facets (if shown), the list and the issue. */
function listColumns(narrow: boolean, showFacets: boolean, wide: boolean): string {
  if (narrow) return 'minmax(0,1fr)'
  if (!showFacets) return 'minmax(0,1fr) minmax(0,1.35fr)'
  return wide ? '240px minmax(0,1fr) minmax(0,1.35fr)' : '220px minmax(0,1fr) minmax(0,1.2fr)'
}

function assignLabel(mine: boolean, me: string | null): string {
  if (mine) return 'Assigned to you'
  return me ? 'Assign to me' : 'Assign to me (sign in with a name)'
}

/** Where the listed issues are from. */
function scopeLabel(filter: IssueFilter): string {
  if (!filter.project) return 'all projects, each on its main branch'
  return `${filter.project} on ${filter.branch ?? 'its main branch'}`
}

/** A file's directories, outermost first, each with its path. */
function directoriesOf(file: string): { name: string; path: string }[] {
  const names = file.split('/').slice(0, -1)
  return names.map((name, i) => ({ name, path: names.slice(0, i + 1).join('/') }))
}

function ProjectFacet({ page, filter }: Readonly<{ page: IssuePage; filter: IssueFilter }>) {
  const projects = Object.entries(page.facets.project ?? {}).sort(([a], [b]) => a.localeCompare(b))
  const carried = {
    cat: filter.category.length === 1 ? filter.category[0] : undefined,
    sev: filter.severity.join(','),
    rule: filter.rule.join(','),
    new: filter.isNew,
    me: filter.mine,
  }
  return (
    <nav aria-label="Projects" className="flex flex-col gap-px">
      <span className="pb-2 micro-label">Project</span>
      {projects.length === 0 && <span className="px-1.5 text-[12.5px] text-fg-faint">None</span>}
      {projects.map(([key, count]) => (
        <Link key={key} to={issuesUrl(key, carried)} className="flex items-center gap-[9px] rounded-md px-1.5 py-[5px] text-[13px] text-fg no-underline hover:bg-hover">
          <span className="min-w-0 flex-1 overflow-hidden font-mono text-[11px] text-ellipsis whitespace-nowrap">{key}</span>
          <Mono className="text-[10px] text-fg-faint">{count}</Mono>
        </Link>
      ))}
    </nav>
  )
}

/** The prompt, selected, for when the browser won't copy it (plain HTTP): Ctrl/Cmd+C copies it. */
function CopyByHand({ text, onClose }: Readonly<{ text: string; onClose: () => void }>) {
  const dialog = useRef<HTMLDialogElement>(null)
  const area = useRef<HTMLTextAreaElement>(null)
  useEffect(() => {
    // Modal: the browser keeps focus inside, and Escape closes it. Opened
    // once: an open dialog's showModal() throws in older browsers.
    if (dialog.current && !dialog.current.open) dialog.current.showModal()
    area.current?.focus()
    area.current?.select()
  }, [])
  return (
    <dialog
      ref={dialog}
      aria-label="Copy the prompt"
      onClose={onClose}
      className="m-auto w-[calc(100%-2rem)] max-w-[720px] rounded-xl border-0 bg-panel p-4 text-fg edge backdrop:bg-black/40"
    >
      <div className="flex flex-col gap-3">
        <p className="m-0 text-[13px] text-fg-muted">
          This browser won't copy here (sonda is served over plain HTTP). The prompt is selected: press <Key>⌘</Key> <Key>C</Key> or <Key>Ctrl</Key> <Key>C</Key>, then paste it into your AI assistant.
        </p>
        <textarea ref={area} readOnly aria-label="Prompt" value={text} className="h-[50vh] w-full resize-none rounded-lg border-0 bg-canvas p-3 font-mono text-[12px] edge" />
        <Button className="self-end" onClick={onClose}>
          Done
        </Button>
      </div>
    </dialog>
  )
}

/** One issue, loaded on demand: its code, rule and history. */
function IssueView({
  id,
  version,
  me,
  onStatus,
  onAssign,
  onCopyPrompt,
  onBack,
}: Readonly<{
  /** On a phone, back to the list. */
  onBack?: () => void
  id: number
  version: number
  me: string | null
  onStatus: (s: TriageStatus, reason?: string) => Promise<boolean>
  onAssign: () => void
  /** Copies this issue as a prompt for the developer's AI assistant. */
  onCopyPrompt: () => void
}>) {
  const api = useApi()
  const shell = useShell()
  const detail = useAsync(() => api.issue(id), [api, id, version])
  // The decision being explained, while its reason is asked for.
  const [deciding, setDeciding] = useState<{ id: number; status: keyof typeof DECISION_PROMPT } | null>(null)
  // Keep the issue on screen while a change reloads it.
  const [shown, setShown] = useState<IssueDetail | null>(null)
  if (detail.state === 'ready' && detail.data !== shown) setShown(detail.data)
  const issue = shown?.id === id ? shown : null
  if (!issue) {
    return (
      <article aria-label="Issue detail" aria-busy={detail.state === 'loading'} className="flex min-w-0 flex-col gap-3 bg-panel p-5">
        {detail.state === 'error' ? <p role="alert">Could not load the issue: {detail.error.message}</p> : <div className="h-6 w-3/5 rounded bg-hover" />}
      </article>
    )
  }
  const decision = deciding?.id === id ? deciding.status : null
  return (
    <article aria-label="Issue detail" className="flex min-w-0 flex-col overflow-auto bg-panel">
      <div className="flex flex-col gap-3 border-b border-line px-5 py-[18px]">
        {onBack && (
          <button type="button" onClick={onBack} className="cursor-pointer self-start border-0 bg-transparent p-0 text-[13px] text-brand">
            ← All issues
          </button>
        )}
        <div className="flex flex-wrap items-center gap-2.5 text-[12.5px]">
          <SeverityPill severity={issue.severity} />
          <span className="inline-flex h-6 items-center rounded-xl bg-hover px-2.5">{CATEGORY_LABEL[issue.category]}</span>
          <Mono className="text-[10.5px] text-fg-faint">{issue.key.slice(0, 8)}</Mono>
          <Link to={`/rules#${encodeURIComponent(issue.rule)}`} className="font-mono text-[10.5px]">
            {issue.rule}
          </Link>
        </div>
        <h2 className="m-0 text-[21px] leading-[1.25] font-semibold tracking-[-0.02em]">{issue.message}</h2>
        <IssueFacts issue={issue} />
        <TriageActions issue={issue} me={me} onAssign={onAssign} onStatus={onStatus} onDecide={(status) => setDeciding({ id, status })} onCopyPrompt={onCopyPrompt} />
        {decision && (
          <ReasonForm
            key={`${id}-${decision}`}
            {...DECISION_PROMPT[decision]}
            onSubmit={async (reason) => {
              const saved = await onStatus(decision, reason)
              if (saved) setDeciding(null)
              return saved
            }}
            onCancel={() => setDeciding(null)}
          />
        )}
        {issue.reason && (issue.status === 'accepted' || issue.status === 'false_positive') && (
          <p className="m-0 text-[13px] text-fg-muted">
            {STATUS_LABEL[issue.status]}: “{issue.reason}”
          </p>
        )}
        {issue.status === 'false_positive' && (
          <p className="m-0 text-[12.5px] text-fg-faint">
            Marking it keeps it out of your gate, and tells Sonda nothing.{' '}
            <a href={falsePositiveReportUrl(issue.rule, shell?.version ?? null)} target="_blank" rel="noopener noreferrer">
              Report it to Sonda
            </a>{' '}
            so the rule gets fixed: you review the form on GitHub, and only what you post is sent.
          </p>
        )}
      </div>
      <IssueSource issue={issue} />
      <div className="flex flex-col gap-5 px-5 pt-[18px] pb-7">
        {issue.flow && issue.flow.length > 0 && <IssuePath flow={issue.flow} />}
        <AboutRule issue={issue} />
        <IssueHistory history={issue.history} />
      </div>
    </article>
  )
}

/** Where the issue is, and its triage state. */
function IssueFacts({ issue }: Readonly<{ issue: IssueDetail }>) {
  const meta: { k: string; v: string; mono?: boolean; color?: string }[] = [
    { k: 'Project', v: `${issue.project} · ${issue.branch}`, mono: true },
    { k: 'Effort', v: formatEffort(issue.effortMinutes), mono: true },
    { k: 'Detected', v: shortDate(issue.detectedAt) + (issue.isNew ? ' · new code' : '') },
    { k: 'Status', v: STATUS_LABEL[issue.status], color: STATUS_COLOR[issue.status] },
    { k: 'Assignee', v: issue.assignee ?? 'Unassigned', color: issue.assignee ? undefined : 'var(--sd-faint)' },
  ]
  return (
    <div className="grid grid-cols-[repeat(auto-fit,minmax(130px,1fr))] gap-px overflow-hidden rounded-[9px] bg-line" style={{ boxShadow: '0 0 0 1px var(--sd-line)' }}>
      {/* The whole path, on its own row: the file name alone is often ambiguous. */}
      <div className="col-span-full flex flex-col gap-0.5 bg-panel-2 px-2.5 py-2">
        <span className="text-[11px] text-fg-faint">Location</span>
        <span aria-label="Location" className="font-mono text-[11px] [overflow-wrap:anywhere]" title={issue.file}>
          {/* Break after a slash before breaking a name. */}
          {directoriesOf(issue.file).map(({ name, path }) => (
            <span key={path} className="text-fg-muted">
              {name}/<wbr />
            </span>
          ))}
          <span>{issue.file.slice(issue.file.lastIndexOf('/') + 1)}</span>
          <span className="text-fg-muted">
            :{issue.line}
            {issue.endLine > issue.line && `–${issue.endLine}`}
          </span>
        </span>
      </div>
      {meta.map((m) => (
        <div key={m.k} className="flex flex-col gap-0.5 bg-panel-2 px-2.5 py-2">
          <span className="text-[11px] text-fg-faint">{m.k}</span>
          <span className={`overflow-hidden text-ellipsis whitespace-nowrap ${m.mono ? 'font-mono text-[11px]' : 'text-[13px]'}`} style={{ color: m.color ?? 'var(--sd-text)' }}>
            {m.v}
          </span>
        </div>
      ))}
    </div>
  )
}

function TriageActions({
  issue,
  me,
  onAssign,
  onStatus,
  onDecide,
  onCopyPrompt,
}: Readonly<{
  issue: IssueDetail
  me: string | null
  onAssign: () => void
  onStatus: (s: TriageStatus) => void
  /** A decision that asks for its reason first. */
  onDecide: (status: keyof typeof DECISION_PROMPT) => void
  onCopyPrompt: () => void
}>) {
  const mine = me !== null && issue.assignee === me
  return (
    // Triage on the left, Copy as prompt on the right. When the row wraps,
    // space-between puts the button that is alone on its line at the start,
    // under the others, not stranded at the right edge.
    <div className="flex flex-wrap justify-between gap-1.5">
      <div className="flex flex-wrap gap-1.5">
        <Button primary={!mine && !!me} disabled={mine || !me} onClick={onAssign}>
          {assignLabel(mine, me)}
        </Button>
        <Button disabled={issue.status === 'confirmed'} onClick={() => onStatus('confirmed')}>
          Confirm
        </Button>
        <Button disabled={issue.status === 'accepted'} onClick={() => onDecide('accepted')}>
          Accept risk
        </Button>
        <Button disabled={issue.status === 'false_positive'} onClick={() => onDecide('false_positive')}>
          False positive
        </Button>
        {issue.status !== 'open' && issue.status !== 'fixed' && <Button onClick={() => onStatus('open')}>Reopen</Button>}
      </div>
      <Button onClick={onCopyPrompt}>Copy as prompt</Button>
    </div>
  )
}

function IssueSource({ issue }: Readonly<{ issue: IssueDetail }>) {
  const highlighted = Array.from({ length: issue.endLine - issue.line + 1 }, (_, i) => issue.line + i)
  return (
    <div className="flex flex-col border-b border-line">
      <div className="flex justify-between gap-2 border-b border-line bg-panel-2 px-5 py-[9px] font-mono text-[10.5px]">
        <span className="overflow-hidden text-ellipsis whitespace-nowrap text-fg-muted">{issue.file}</span>
        <span className="text-fg-faint">{issue.language ? languageLabel(issue.language) : ''}</span>
      </div>
      {issue.code.length > 0 ? (
        <CodeViewer lines={issue.code} highlighted={highlighted} severity={issue.severity} noteLine={issue.endLine} note={issue.message} />
      ) : (
        <p className="m-0 px-5 py-4 text-[13px] text-fg-faint">The source of this file is not available.</p>
      )}
    </div>
  )
}

/** A taint finding's path (ADR-0027): where the value came from, and each step to the issue. */
function IssuePath({ flow }: Readonly<{ flow: FlowStep[] }>) {
  return (
    <section className="flex flex-col gap-0.5" aria-labelledby="issue-path">
      <h3 id="issue-path" className="m-0 mb-1.5 font-normal micro-label">
        How the value gets here
      </h3>
      <ol aria-label="Path" className="m-0 flex list-none flex-col p-0">
        {flow.map((step, i) => (
          <li key={`${step.line}|${step.column}|${i}`} className="flex flex-col gap-1 border-t border-line py-2">
            <div className="flex items-baseline gap-2 text-[13px]">
              <span aria-hidden="true" className="w-4 flex-none font-mono text-[11px] text-fg-faint">
                {i + 1}
              </span>
              <span>
                <WithCode text={step.message} />
              </span>
              {/* A step in another file names it; the full path on hover. */}
              <span className="ml-auto flex-none font-mono text-[11px] text-fg-faint" title={step.path}>
                {step.path ? `${step.path.slice(step.path.lastIndexOf('/') + 1)}:${step.line}` : `line ${step.line}`}
              </span>
            </div>
            {step.code && (
              <code className="ml-6 block overflow-x-auto whitespace-pre font-mono text-[12px]">
                <Tokens tokens={step.code.tokens} />
              </code>
            )}
          </li>
        ))}
      </ol>
    </section>
  )
}

/** Text with `backticked` names as inline code. */
function WithCode({ text }: Readonly<{ text: string }>) {
  // Each part keyed by where it starts in the text: stable, and unique.
  const parts: { part: string; at: number; code: boolean }[] = []
  let at = 0
  for (const [n, part] of text.split('`').entries()) {
    parts.push({ part, at, code: n % 2 === 1 })
    at += part.length + 1
  }
  return (
    <>
      {parts.map(({ part, at, code }) =>
        code ? (
          <code key={at} className="rounded bg-hover px-1 font-mono text-[12px]">
            {part}
          </code>
        ) : (
          <span key={at}>{part}</span>
        ),
      )}
    </>
  )
}

function AboutRule({ issue }: Readonly<{ issue: IssueDetail }>) {
  return (
    <>
      {issue.ruleDescription && (
        <section className="flex flex-col gap-1.5">
          <h3 className="m-0 font-normal micro-label">Why it matters</h3>
          {issue.ruleName && <p className="m-0 text-sm font-medium">{issue.ruleName}</p>}
          <p className="m-0 max-w-[68ch] text-sm">{issue.ruleDescription}</p>
        </section>
      )}
      {issue.compliant && (
        <section className="flex flex-col gap-2">
          <h3 className="m-0 font-normal micro-label">Compliant example</h3>
          <pre className="m-0 overflow-auto rounded-lg bg-canvas px-3.5 py-3 font-mono text-[11.5px] leading-[1.8]" style={{ boxShadow: 'inset 3px 0 0 var(--sd-ok), inset 0 0 0 1px var(--sd-line)' }}>
            {issue.compliant}
          </pre>
        </section>
      )}
    </>
  )
}

function IssueHistory({ history }: Readonly<{ history: IssueDetail['history'] }>) {
  return (
    <section className="flex flex-col gap-0.5">
      <h3 className="m-0 mb-1.5 font-normal micro-label">History</h3>
      {history.length === 0 && <span className="text-[13px] text-fg-faint">No triage changes yet.</span>}
      {history.map((e) => (
        <div key={`${e.at}|${e.field}`} className="flex flex-wrap items-baseline gap-2 border-t border-line py-2 text-[13px]">
          <span className="capitalize">{e.field}</span>
          <span className="text-fg-muted">
            {e.oldValue ?? 'none'} → {e.newValue ?? 'none'}
          </span>
          {e.reason && <span className="basis-full text-fg-muted order-last">“{e.reason}”</span>}
          <span className="ml-auto text-[12px] text-fg-faint">
            {e.actor && <>{e.actor === 'api-token' ? 'API token' : `@${e.actor}`} · </>}
            {shortDate(e.at)}
          </span>
        </div>
      ))}
    </section>
  )
}

function Key({ children }: Readonly<{ children: string }>) {
  return <span className="rounded bg-hover px-[5px] py-0.5 font-mono text-[10px]">{children}</span>
}

function Tag({ children, accent = false }: Readonly<{ children: string; accent?: boolean }>) {
  return (
    <span
      className="rounded-lg px-1.5 py-px font-mono text-[9px] tracking-[.06em]"
      style={{ background: accent ? 'var(--sd-accent-soft)' : 'var(--sd-hover)', color: accent ? 'var(--sd-accent)' : 'var(--sd-muted)' }}
    >
      {children}
    </span>
  )
}
