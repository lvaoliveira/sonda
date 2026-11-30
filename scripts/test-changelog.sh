#!/usr/bin/env bash
# Tests scripts/changelog.sh on a changelog and fragments of its own, in a
# temporary directory. Used by CI.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
mkdir -p "$root/scripts" "$root/changelog.d"
cp "$here/changelog.sh" "$root/scripts/"
cd "$root"
run() { scripts/changelog.sh "$@"; }
fail() {
  echo "test-changelog: $*" >&2
  exit 1
}

note='New entries go in [changelog.d/](changelog.d/README.md), one file per change; a release gathers them here.'
cat > CHANGELOG.md <<EOF
# Changelog

## [Unreleased]

$note

### Added

- Ruby heredocs.

### Fixed

- A fix.

### Added

- PHP taint analysis.

## [0.1.0] - 2026-11-02

### Added

- The first release.
EOF
cp CHANGELOG.md before.md

# A misnamed fragment, and one that isn't a list, fail the check.
printf -- '- Something.\n' > changelog.d/typo.addded.md
run check 2> /dev/null && fail "check passed a fragment of no section"
rm changelog.d/typo.addded.md
printf 'Something.\n' > changelog.d/prose.fixed.md
run check 2> /dev/null && fail "check passed a fragment that isn't a list"
rm changelog.d/prose.fixed.md

printf '\n- Go taint analysis.\n\n' > changelog.d/go.added.md
printf -- '- go/sql-injection reports more.\n' > changelog.d/go.changed-rule-results.md
printf -- '- Another fix.\n' > changelog.d/b.fixed.md
printf -- '- A first fix.\n' > changelog.d/a.fixed.md
run check

# A version the changelog has already is refused, and nothing changes.
run release 0.1.0 2> /dev/null && fail "release took a version that has a section"
cmp -s CHANGELOG.md before.md || fail "a refused release changed CHANGELOG.md"

run release 0.2.0 2026-12-01 > /dev/null
cat > expected.md <<EOF
# Changelog

## [Unreleased]

$note

## [0.2.0] - 2026-12-01

### Added

- Ruby heredocs.
- PHP taint analysis.
- Go taint analysis.

### Fixed

- A fix.
- A first fix.
- Another fix.

### Changed rule results

- go/sql-injection reports more.

## [0.1.0] - 2026-11-02

### Added

- The first release.
EOF
diff -u expected.md CHANGELOG.md || fail "the released changelog differs"
[ -z "$(find changelog.d -name '*.md')" ] || fail "the fragments weren't deleted"

# With nothing new, there's nothing to release.
cp CHANGELOG.md before.md
run release 0.3.0 2> /dev/null && fail "released nothing"
cmp -s CHANGELOG.md before.md || fail "an empty release changed CHANGELOG.md"
echo "test-changelog: ok"
