import { ArrowUpCircle, X } from 'lucide-react'
import { useState } from 'react'
import { releaseNotesUrl, UPGRADE_DOCS_URL } from '@/lib/links'

const KEY = 'sonda-dismissed-release'

/** The release whose notice was dismissed. Storage can be unavailable (private mode). */
function dismissedRelease(): string | null {
  try {
    return localStorage.getItem(KEY)
  } catch {
    return null
  }
}

/**
 * Says a newer sonda is out, when the server's update check found one
 * (ADR-0035). Dismissing it hides it until a later release.
 */
export function UpdateNotice({ latest, current }: Readonly<{ latest: string | null | undefined; current: string | null | undefined }>) {
  const [dismissed, setDismissed] = useState(dismissedRelease)
  if (!latest || dismissed === latest) return null
  const dismiss = () => {
    try {
      localStorage.setItem(KEY, latest)
    } catch {
      // Not remembered; it's still hidden until the next page load.
    }
    setDismissed(latest)
  }
  return (
    <div role="status" className="flex items-center gap-3 rounded-[10px] px-3.5 py-2.5 text-[13px] text-fg" style={{ background: 'var(--sd-info-soft)' }}>
      <ArrowUpCircle size={16} strokeWidth={1.8} aria-hidden="true" className="flex-none" style={{ color: 'var(--sd-info)' }} />
      <span className="min-w-0 flex-1">
        <span className="font-semibold">sonda {latest} is out.</span>
        {current && <span className="text-fg-muted"> This server runs {current}.</span>}{' '}
        <a href={releaseNotesUrl(latest)} target="_blank" rel="noreferrer" className="font-semibold underline">
          What's new
        </a>
        <span className="text-fg-faint"> · </span>
        <a href={UPGRADE_DOCS_URL} target="_blank" rel="noreferrer" className="font-semibold underline">
          How to upgrade
        </a>
      </span>
      <button
        type="button"
        onClick={dismiss}
        aria-label={`Dismiss the notice about sonda ${latest}`}
        title="Dismiss"
        className="grid size-7 flex-none cursor-pointer place-items-center rounded-md border-0 bg-transparent text-fg-muted hover:bg-hover hover:text-fg"
      >
        <X size={15} strokeWidth={1.8} aria-hidden="true" />
      </button>
    </div>
  )
}
