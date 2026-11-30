#!/usr/bin/env bash
# The changelog's unreleased entries are one file per change in changelog.d/
# (changelog.d/README.md), so pull requests don't all add to the top of
# CHANGELOG.md and conflict with each other. A release gathers them.
#
#   scripts/changelog.sh check
#       Every fragment is named for a section and is a list of entries.
#   scripts/changelog.sh release X.Y.Z [DATE]
#       Moves the fragments, and the entries CHANGELOG.md already has under
#       Unreleased, to a new "## [X.Y.Z] - DATE" section (DATE defaults to
#       today, UTC), one heading per section, and deletes the fragments.
set -euo pipefail

cd "$(dirname "$0")/.."
dir=changelog.d
# Each section's name in a fragment's file name and its heading, in the order
# a release lists them.
sections='added:Added
changed:Changed
deprecated:Deprecated
removed:Removed
fixed:Fixed
changed-rule-results:Changed rule results
security:Security'
note='New entries go in [changelog.d/](changelog.d/README.md), one file per change; a release gathers them here.'

die() {
  echo "changelog: $*" >&2
  exit 1
}

fragments() {
  [ -d "$dir" ] || return 0
  find "$dir" -maxdepth 1 -type f -name '*.md' ! -name README.md | LC_ALL=C sort
}

# A fragment's section: `added` for changelog.d/ruby-heredocs.added.md.
section_of() {
  local name=${1##*/}
  name=${name%.md}
  [ "$name" != "${name%.*}" ] || return 0
  printf '%s\n' "${name##*.}"
}

check() {
  local f section bad=0
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    section=$(section_of "$f")
    if [ -z "$section" ] || ! printf '%s\n' "$sections" | grep -q "^$section:"; then
      echo "$f: name it <change>.<section>.md, the section one of:" \
        "$(printf '%s\n' "$sections" | cut -d: -f1 | paste -sd ' ' -)" >&2
      bad=1
    # The first line that isn't blank starts an entry.
    elif ! awk 'NF { found = 1; ok = /^- /; exit } END { exit !(found && ok) }' "$f"; then
      echo "$f: entries are list items, each starting with \"- \"" >&2
      bad=1
    fi
  done <<< "$(fragments)"
  [ "$bad" = 0 ] || exit 1
}

release() {
  local version=${1:-} date=${2:-} f section
  [ -n "$version" ] || die "usage: scripts/changelog.sh release X.Y.Z [DATE]"
  [ -n "$date" ] || date=$(date -u +%Y-%m-%d)
  check
  if grep -qF "## [$version]" CHANGELOG.md; then
    die "CHANGELOG.md already has a section for $version"
  fi
  # Global: the trap runs after this function returns.
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  # Each section's fragments, in name order, without their blank first and
  # last lines.
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    section=$(section_of "$f")
    awk 'NF { p = 1 } p { buf = buf $0 "\n"; if (NF) { out = out buf; buf = "" } }
      END { printf "%s", out }' "$f" >> "$tmp/$section"
  done <<< "$(fragments)"
  cat > "$tmp/release.awk" <<'AWK'
function trim(s) {
  sub(/^\n+/, "", s)
  sub(/\n+$/, "", s)
  return s
}
function read(path,    line, s) {
  while ((getline line < path) > 0) s = s line "\n"
  close(path)
  return s
}
function join(a, b) {
  return a == "" ? b : b == "" ? a : a "\n" b
}
# The new release's section, after the Unreleased heading.
function gather(    i, text, any) {
  print ""
  print note
  print ""
  print "## [" version "] - " date
  print ""
  if (trim(pre) != "") {
    print trim(pre)
    print ""
  }
  for (i = 1; i <= n; i++) {
    text = join(trim(body[i]), trim(read(parts "/" key[i])))
    if (text == "") continue
    any = 1
    print "### " heading[i]
    print ""
    print text
    print ""
  }
  if (!any) {
    print "changelog: nothing to release: no fragments and no entries under Unreleased" > "/dev/stderr"
    failed = 1
  }
  gathered = 1
}
BEGIN {
  n = split(sections, rows, ";")
  for (i = 1; i <= n; i++) {
    split(rows[i], kv, ":")
    key[i] = kv[1]
    heading[i] = kv[2]
    numbered[kv[2]] = i
  }
}
state == 0 {
  print
  if ($0 == "## [Unreleased]") state = 1
  next
}
state == 1 && /^## \[/ {
  gather()
  state = 2
  print
  next
}
state == 1 && /^### / {
  h = substr($0, 5)
  if (!(h in numbered)) {
    print "changelog: unknown heading under Unreleased: " $0 > "/dev/stderr"
    failed = 1
  }
  current = numbered[h]
  # A heading met again continues the same list.
  if (body[current] != "") body[current] = trim(body[current]) "\n"
  started = 0
  next
}
state == 1 {
  if ($0 == note) next
  if (!current) pre = pre $0 "\n"
  else if (started || NF) {
    body[current] = body[current] $0 "\n"
    started = 1
  }
  next
}
{ print }
END {
  if (state == 0) {
    print "changelog: CHANGELOG.md has no \"## [Unreleased]\" heading" > "/dev/stderr"
    failed = 1
  }
  if (state == 1 && !gathered) gather()
  if (failed) exit 1
}
AWK
  awk -v version="$version" -v date="$date" -v sections="$(printf '%s\n' "$sections" | paste -sd ';' -)" -v note="$note" \
    -v parts="$tmp" -f "$tmp/release.awk" CHANGELOG.md > "$tmp/CHANGELOG.md"
  mv "$tmp/CHANGELOG.md" CHANGELOG.md
  while IFS= read -r f; do
    [ -z "$f" ] || rm "$f"
  done <<< "$(fragments)"
  echo "CHANGELOG.md has a $version section: add its short summary above the headings."
}

case "${1:-}" in
  check) check ;;
  release)
    shift
    release "$@"
    ;;
  *) die "usage: scripts/changelog.sh check | release X.Y.Z [DATE]" ;;
esac
