# Changelog fragments

Each change adds its changelog entries here as a file of its own, rather than
at the top of [`CHANGELOG.md`](../CHANGELOG.md), where every pull request
would edit the same lines and conflict with the others. A release gathers
them into `CHANGELOG.md` (`scripts/changelog.sh release x.y.z`, see
[CONTRIBUTING.md](../CONTRIBUTING.md#releasing)) and deletes them.

## A fragment

`changelog.d/<change>.<section>.md`: `<change>` is anything unique, such as
the branch's name, and `<section>` says which heading the entries go under:

| Section                | Heading                  | For                                                    |
| ---------------------- | ------------------------ | ------------------------------------------------------ |
| `added`                | Added                    | something new                                          |
| `changed`              | Changed                  | a change to what exists                                |
| `deprecated`           | Deprecated               | something to be removed (docs/stability.md)            |
| `removed`              | Removed                  | something removed                                      |
| `fixed`                | Fixed                    | a bug fix                                              |
| `changed-rule-results` | Changed rule results     | a rule reporting something new, or no longer, by name  |
| `security`             | Security                 | a vulnerability fixed                                  |

The file holds the entries as `CHANGELOG.md` has them: list items, each
starting with `- `, wrapped as the rest of the changelog is. A change with
entries under two headings has two files:

```text
changelog.d/ruby-heredocs.added.md
changelog.d/ruby-heredocs.changed-rule-results.md
```

```markdown
- Ruby's taint analysis and rules read a heredoc (`find_by_sql(<<~SQL)`) as
  the string it is, with the `#{}` in its body.
```

CI checks each fragment is named for a section and is a list
(`scripts/changelog.sh check`). Edit the fragment, not `CHANGELOG.md`, to
change an entry before its release.
