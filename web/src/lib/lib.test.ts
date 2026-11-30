import { afterEach, describe, expect, it, vi } from 'vitest'
import issuesData from '@/api/mock/issues.json'
import { queryIssues } from '@/api/mock/query'
import type { IssueDetail } from '@/api/types'
import { areaPoints, linePoints, ringDash, waffleCells } from './charts'
import { isRepository, localServer, newFileUrl, newSecretUrl, parseRepository, projectKeyFor, serverProblem, workflowYaml } from './connect'
import { compactCount, formatAge, formatEffort, trimTrailing } from './format'
import { initials } from './identity'
import { DEFAULT_FILTER, filterFromParams, issueSearchParams, toQuery } from './issues'
import { falsePositiveReportUrl } from './links'
import { languageLabel, projectScore, SEVERITY } from './visual'
import { copyText } from './clipboard'
import { generatePassword } from './password'

const issues = issuesData as IssueDetail[]
const ME = 'Mara Okafor'

describe('charts', () => {
  it('scales a series to its own range, first point left, last right', () => {
    const pts = linePoints([10, 20, 30]).split(' ')
    expect(pts[0]).toBe('0.00,22.00') // minimum sits at the bottom padding
    expect(pts[2]).toBe('100.00,2.00') // maximum at the top padding
  })

  it('keeps flat and tiny series finite', () => {
    expect(linePoints([5, 5, 5])).not.toContain('NaN')
    expect(linePoints([7])).toBe('0,12 100,12')
    expect(linePoints([])).toBe('')
  })

  it('closes the area along the bottom edge', () => {
    expect(areaPoints([1, 2]).startsWith('0,24 ')).toBe(true)
    expect(areaPoints([1, 2]).endsWith(' 100,24')).toBe(true)
  })

  it('allocates exactly 100 waffle cells and never hides a non-zero severity', () => {
    // The design's sample: 12 blockers out of 1,342 open issues (< 1%).
    const cells = waffleCells([
      { severity: 'blocker', open: 12 },
      { severity: 'critical', open: 35 },
      { severity: 'major', open: 418 },
      { severity: 'minor', open: 692 },
      { severity: 'info', open: 185 },
    ])
    expect(cells).toHaveLength(100)
    expect(cells.filter((c) => c === 'blocker').length).toBeGreaterThanOrEqual(1)
    // Rounded shares sum to 101 (minor 51.6% → 52); the largest group gives
    // the extra cell back, as in the design.
    expect(cells.filter((c) => c === 'minor')).toHaveLength(51)
    // Grouped in severity order, as the legend reads.
    expect(cells.indexOf('blocker')).toBe(0)
  })

  it('handles empty and single-severity waffles', () => {
    expect(waffleCells([{ severity: 'major', open: 0 }])).toEqual([])
    expect(new Set(waffleCells([{ severity: 'info', open: 3 }]))).toEqual(new Set(['info']))
  })

  it('clamps coverage rings', () => {
    expect(ringDash(150)).toBe(ringDash(100))
    expect(ringDash(-5).startsWith('0.0 ')).toBe(true)
  })
})

describe('format', () => {
  it('formats effort like the CLI', () => {
    expect(formatEffort(45)).toBe('45min')
    expect(formatEffort(120)).toBe('2h')
    expect(formatEffort(75)).toBe('1h 15m')
  })

  it('compacts navigation counts', () => {
    expect(compactCount(312)).toBe('312')
    expect(compactCount(1342)).toBe('1.3k')
    expect(compactCount(1_023_000)).toBe('1.0M')
    expect(compactCount(25_400)).toBe('25k')
  })
})

describe('visual', () => {
  it('scores projects like the design (ratings 70%, coverage 30%)', () => {
    // payments-platform: Rel C (3), Sec E (1), Mnt B (4), coverage 69.8% → 58.
    expect(projectScore([3, 1, 4], 69.8)).toBe(58)
    expect(projectScore([5, 5, 5], 100)).toBe(100)
  })

  it('gives every severity a distinct glyph', () => {
    const glyphs = Object.values(SEVERITY).map((s) => s.glyph)
    expect(new Set(glyphs).size).toBe(glyphs.length)
  })
})

describe('issue queries', () => {
  it('turns the page filter into an API query', () => {
    expect(toQuery({ ...DEFAULT_FILTER, mine: true, isNew: true }, ME, 50)).toEqual({
      severity: [],
      category: [],
      status: ['open', 'confirmed'],
      component: [],
      language: [],
      rule: [],
      file: '',
      assignee: ME,
      isNew: true,
      offset: 50,
      limit: 50,
    })
    expect(toQuery(DEFAULT_FILTER, ME, 0).assignee).toBeUndefined()
  })

  it('encodes a query as the server parses it, leaving out empty filters', () => {
    const q = toQuery({ ...DEFAULT_FILTER, severity: ['critical', 'major'], file: 'a b.js', mine: true }, 'Ann Lee', 0)
    expect(issueSearchParams(q).toString()).toBe('severity=critical%2Cmajor&status=open%2Cconfirmed&file=a+b.js&assignee=Ann+Lee&offset=0&limit=50')
    expect(issueSearchParams(toQuery({ ...DEFAULT_FILTER, status: [] }, '', 0)).toString()).toBe('offset=0&limit=50')
  })

  it('reads drill-down links from query parameters', () => {
    const result = filterFromParams(new URLSearchParams('new&cat=vulnerability&comp=services'))
    expect(result?.filter).toMatchObject({ isNew: true, category: ['vulnerability'], component: ['services'] })
    expect(result?.description).toBe('Showing new code · vulnerabilities · services — from the metric you clicked')
    const csharp = filterFromParams(new URLSearchParams('lang=csharp'))
    expect(csharp?.filter.language).toEqual(['csharp'])
    expect(csharp?.description).toContain('C#')
    expect(issueSearchParams(toQuery(csharp!.filter, '', 0)).get('language')).toBe('csharp')
    const rules = filterFromParams(new URLSearchParams('rule=common/cognitive-complexity,js/eqeqeq'))
    expect(rules?.filter.rule).toEqual(['common/cognitive-complexity', 'js/eqeqeq'])
    expect(rules?.description).toBe('Showing common/cognitive-complexity and js/eqeqeq — from the metric you clicked')
    expect(issueSearchParams(toQuery(rules!.filter, '', 0)).get('rule')).toBe('common/cognitive-complexity,js/eqeqeq')
  })

  it('ignores empty or unknown drill-down parameters', () => {
    expect(filterFromParams(new URLSearchParams(''))).toBeNull()
    expect(filterFromParams(new URLSearchParams('cat=exploit'))).toBeNull()
  })
})

describe('the mock server', () => {
  const all = (patch = {}) => queryIssues(issues, { ...toQuery({ ...DEFAULT_FILTER, status: [] }, ME, 0, 100), ...patch })

  it('sorts most severe first and pages', () => {
    const page = all()
    const ranks = page.items.map((i) => SEVERITY[i.severity].rank)
    expect(ranks).toEqual([...ranks].sort((a, b) => a - b))
    const second = all({ offset: 2, limit: 2 })
    expect(second.total).toBe(page.total)
    expect(second.items.map((i) => i.id)).toEqual(page.items.slice(2, 4).map((i) => i.id))
  })

  it('counts a facet without its own selection', () => {
    const critical = all({ severity: ['critical'] })
    // Selecting "critical" must not zero out the other severities' counts.
    expect(critical.facets.severity).toEqual(all().facets.severity)
    expect(critical.items.every((i) => i.severity === 'critical')).toBe(true)
    expect(critical.facets.category).not.toEqual(all().facets.category)
  })

  it('filters by rule, counting each one, with its name', () => {
    const complexity = all({ rule: ['java/cognitive-complexity'] })
    expect(complexity.total).toBe(1)
    expect(complexity.items[0].rule).toBe('java/cognitive-complexity')
    expect(complexity.facets.rule).toEqual(all().facets.rule)
    expect(complexity.ruleNames['java/cognitive-complexity']).toBe(issues.find((i) => i.rule === 'java/cognitive-complexity')?.ruleName)
  })

  it('filters by assignee and path', () => {
    const mine = all({ assignee: ME })
    expect(mine.total).toBeGreaterThan(0)
    expect(mine.items.every((i) => i.assignee === ME)).toBe(true)
    const file = issues[0].file
    expect(all({ file }).items.every((i) => i.file.includes(file))).toBe(true)
  })
})

describe('labels', () => {
  it('formats ages compactly', () => {
    const now = Date.parse('2026-10-30T12:00:00Z')
    const ago = (ms: number) => new Date(now - ms).toISOString()
    const minute = 60_000
    expect([ago(5 * minute), ago(3 * 60 * minute), ago(2 * 1440 * minute), ago(20 * 1440 * minute), ago(100 * 1440 * minute), ago(800 * 1440 * minute)].map((iso) => formatAge(iso, now))).toEqual([
      '5m',
      '3h',
      '2d',
      '2w',
      '3mo',
      '2y',
    ])
  })

  it('names languages and initials', () => {
    expect(languageLabel('cpp')).toBe('C++')
    expect(languageLabel('csharp')).toBe('C#')
    expect(languageLabel('kotlin')).toBe('kotlin')
    expect(initials('Ann Marie Lee')).toBe('AM')
    expect(initials('')).toBe('··')
  })
})

describe('connecting a repository', () => {
  it('checks repositories and derives a project key from one', () => {
    expect(isRepository('acme/shop')).toBe(true)
    for (const bad of ['acme', 'acme/shop/x', 'acme/ shop', '/shop']) expect(isRepository(bad), bad).toBe(false)
    for (const pasted of [
      'https://github.com/acme/shop',
      'https://github.com/acme/shop/',
      'https://github.com/acme/shop.git',
      'https://www.github.com/acme/shop/tree/main/src',
      'https://github.com/acme/shop?tab=readme',
      'github.com/acme/shop',
      'git@github.com:acme/shop.git',
      '  acme/shop  ',
    ])
      expect(parseRepository(pasted), pasted).toBe('acme/shop')
    for (const bad of ['https://gitlab.com/acme/shop', 'https://github.com/acme', 'https://github.com/', 'acme', 'ftp://github.com/acme/shop'])
      expect(parseRepository(bad), bad).toBeNull()
    expect(projectKeyFor('acme/shop.web')).toBe('shop.web')
    expect(projectKeyFor('acme/.dotfiles')).toBe('dotfiles')
  })

  it('accepts only servers the CLI will send a token to', () => {
    expect(serverProblem('http://localhost:9300', 'self-hosted')).toBeNull()
    expect(serverProblem('https://sonda.example.com', 'github')).toBeNull()
    expect(serverProblem('http://192.168.1.10:9300', 'self-hosted')).toContain('only to localhost')
    expect(serverProblem('http://localhost:9300', 'github')).toContain("GitHub's runners can't reach this machine")
    expect(serverProblem('nope', 'self-hosted')).toContain('Enter the address')
    expect(localServer({ protocol: 'http:', port: '9300' })).toBe('http://localhost:9300')
    expect(localServer({ protocol: 'https:', port: '' })).toBe('http://localhost:443')
  })

  it('writes a workflow for each kind of runner', () => {
    const local = workflowYaml({ project: 'shop', mainBranch: 'trunk', server: 'http://localhost:9300', runner: 'self-hosted' })
    expect(local).toContain('branches: ["trunk"]')
    expect(local).toContain('runs-on: self-hosted')
    expect(local).toContain('"$HOME/.local/bin/sonda" scan . --upload')
    expect(local).toContain('--server http://localhost:9300 --project shop')
    expect(local).toContain('SONDA_TOKEN: ${{ secrets.SONDA_TOKEN }}')
    expect(local).not.toContain('cargo install')
    const hosted = workflowYaml({ project: 'shop', mainBranch: 'main', server: 'https://sonda.example.com', runner: 'github' })
    expect(hosted).toContain('runs-on: ubuntu-latest')
    expect(hosted).toContain('cargo install --locked --git https://github.com/lvaoliveira/sonda sonda')
    expect(hosted).toContain('          sonda scan . --upload')
  })

  it("links to GitHub's own pages, prefilled", () => {
    expect(newSecretUrl('acme/shop')).toBe('https://github.com/acme/shop/settings/secrets/actions/new')
    const url = new URL(newFileUrl('acme/shop', 'release/2.x', '.github/workflows/sonda.yml', 'name: sonda\n'))
    expect(url.pathname).toBe('/acme/shop/new/release/2.x')
    expect(url.searchParams.get('filename')).toBe('.github/workflows/sonda.yml')
    expect(url.searchParams.get('value')).toBe('name: sonda\n')
  })
})

describe('reporting a false positive', () => {
  it("opens Sonda's form with only the rule and the version", () => {
    const url = new URL(falsePositiveReportUrl('js/no-var', '0.3.0'))
    expect(url.origin + url.pathname).toBe('https://github.com/lvaoliveira/sonda/issues/new')
    expect(Object.fromEntries(url.searchParams)).toEqual({
      template: 'false-positive.yml',
      title: 'False positive: js/no-var',
      rule: 'js/no-var',
      version: '0.3.0',
    })
  })

  it('leaves the version out when the server does not say', () => {
    expect(new URL(falsePositiveReportUrl('py/x', null)).searchParams.has('version')).toBe(false)
  })
})

describe('copying', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('falls back to the copy command where the Clipboard API is missing (plain HTTP)', async () => {
    vi.stubGlobal('navigator', { ...navigator, clipboard: undefined })
    const copied: string[] = []
    const exec = vi.fn(() => {
      copied.push(document.querySelector('textarea')?.value ?? '')
      return true
    })
    document.execCommand = exec
    expect(await copyText('the prompt')).toBe(true)
    expect(exec).toHaveBeenCalledWith('copy')
    expect(copied).toEqual(['the prompt'])
    // Its text area is gone again.
    expect(document.querySelector('textarea')).toBeNull()
    document.execCommand = () => false
    expect(await copyText('x')).toBe(false)
  })
})

describe('trimming', () => {
  it('drops only trailing characters, however many', () => {
    expect(trimTrailing('sonda-a--', '-')).toBe('sonda-a')
    expect(trimTrailing('http://x/'.concat('/'.repeat(50_000)), '/')).toBe('http://x')
    expect(trimTrailing('---', '-')).toBe('')
    expect(trimTrailing('a-b', '-')).toBe('a-b')
  })
})

describe('generated passwords', () => {
  it('are four dashed groups of five unambiguous characters', () => {
    const password = generatePassword()
    expect(password).toMatch(/^[A-HJ-NP-Za-km-z2-9]{5}(-[A-HJ-NP-Za-km-z2-9]{5}){3}$/)
    expect(password.length).toBeGreaterThanOrEqual(12)
    expect(generatePassword()).not.toBe(password)
  })

  it('skip the bytes that would make some characters likelier', () => {
    // 57 characters: 228 to 255 would wrap onto the first 28, so they're skipped.
    let calls = 0
    const fill = (bytes: Uint8Array) => {
      calls++
      bytes.fill(calls === 1 ? 228 : 0)
    }
    expect(generatePassword(fill)).toBe('AAAAA-AAAAA-AAAAA-AAAAA')
    expect(calls).toBe(2)
    expect(generatePassword((b) => void b.fill(227))).toBe('99999-99999-99999-99999')
  })
})
