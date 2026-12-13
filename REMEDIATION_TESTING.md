# Repeatable Auto-Remediation Testing

## Baseline

This is a local Git repository on branch `remediation-testing`, with tag
`remediation-baseline` preserving the original source. No remote is configured.
Source files matched the existing `FashionBotique.zip` byte-for-byte before
initialization; no speculative reverse edits were made.

Visual Studio caches, Fortify workspace settings, and generated build output are
ignored and left in place.

## Use the matching FoD release and source root

In the QA FoD environment, select application **INJFCS**, release
**FashionBotique**, release ID **38995**.

Its remediation paths begin with `FashionBotique/`, so the CLI source directory
must be the parent directory, **`C:\workspace`**, not
`C:\workspace\FashionBotique`.

From a Windows terminal with an authenticated FoD session:

```powershell
fcli fod aviator apply-remediations --rel 38995 --source-dir C:\workspace --preview -o json
```

Preview reports proposed changes; it does not validate that every change applies
cleanly. Review `modifiedFiles` and ensure every path starts with
`FashionBotique/` before applying.

Preserve unrelated work and verify the project is clean:

```powershell
git -C C:\workspace\FashionBotique status --short
```

To apply fixes to this project:

```powershell
fcli fod aviator apply-remediations --rel 38995 --source-dir C:\workspace -o json
git -C C:\workspace\FashionBotique diff --stat
git -C C:\workspace\FashionBotique diff -- src web
```

Application modifies source files. Check the CLI exit code, result counts, and
diagnostics rather than assuming all proposed remediations applied.

## Restore and test again

**Warning:** This discards subsequent tracked-file edits under `src/` and `web/`.
Commit or otherwise preserve unrelated work first.

```powershell
git -C C:\workspace\FashionBotique restore --source=remediation-baseline --staged --worktree -- src web
git -C C:\workspace\FashionBotique diff remediation-baseline -- src web
git -C C:\workspace\FashionBotique status --short
```

The source diff should be empty. This does not delete untracked files or reset
Fortify settings. Inspect unexpected untracked files individually; do not use a
broad cleanup command.

## Verified isolated trial

Using Linux fcli **3.28.3**, release 38995 was applied to a disposable Git
worktree with its parent as the source directory:

| Result | Count |
| --- | ---: |
| Total remediations | 28 |
| Applied | 18 |
| Identical | 1 |
| Possibly remediated | 5 |
| Superseded | 0 |
| Skipped | 4 |
| Modified files | 16 |

The command exited successfully. Three skips reported anchors changed by earlier
remediations in the same run; one reported original code not found. These counts
do not establish that all fixes are correct or that the remediated project builds.
No application build or runtime security validation was performed.

The targeted restore returned the trial's tracked source to its baseline. The
original project's source remained unchanged and matched its preserved backup.
Windows fcli **3.30.1** previewed 28 available remediations with zero missing-source
skips; actual Windows application was not tested.

## IDE limitation

The inspected VSIX and IntelliJ implementations both pass the project root to
fcli. For this release's prefixed paths, selecting the correct release alone does
not fix that source-root mismatch. Use the manual commands above for this layout.
Neither extension nor FoD records were changed.

The previously selected `01FashionBotique:1.0.0` (38818) is a different source
dataset and its checked FPR did not contain an auto-remediation payload.
