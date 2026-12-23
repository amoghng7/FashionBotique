# Fortify Aviator Remediation Trial Results — Template

> Copy this file into a sanitized trial-results location and replace every placeholder. Do not commit access tokens, private application identifiers, proprietary FPR/remediation content, real secrets, or unsanitized customer paths.

## 1. Trial identity

| Field | Value |
|---|---|
| Trial name / date | `TRIAL-YYYYMMDD-NN / timestamp with timezone` |
| Operator / reviewer | `name(s)` |
| Baseline Git commit | `full SHA` |
| Patched Git commit / worktree | `full SHA / disposable path label` |
| Registry version/hash | `version / SHA-256` |
| Enabled modules and scenario IDs | `modules / ID ranges` |
| SAST and rulepack versions | `versions` |
| fcli version | `version` |
| Aviator workflow / model information exposed by tool | `SSC or FoD / available metadata` |
| JDK, OS, frameworks | `versions` |
| Application/release reference | `sanitized operator reference` |
| FPR hash / source snapshot | `hash / commit` |
| Commands and manifests | `links to sanitized logs` |

## 2. Translation and detection summary

| Module | Registry groups | Files intended | Files translated | Groups detected | Findings mapped | Safe-twin findings | Not translated / undetected |
|---|---:|---:|---:|---:|---:|---:|---|
| `module` | `n` | `n` | `n` | `n` | `n` | `n` | `IDs and reasons` |
| **Total** | **n** | **n** | **n** | **n** | **n** | **n** | **n** |

Translation inclusion was verified from logs and FPR evidence, not inferred from repository membership: `YES / NO — evidence`.

## 3. Scenario state table

Use one row per scenario. Add columns or linked detail for multiple findings; never collapse partial multi-finding remediation into a complete pass.

| Scenario | Actual Fortify category / instance IDs | Audit | Offered | Preview | Apply | Build | Adversarial | Benign | Safe twin | Re-scan / re-audit | Final state / boundary |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `AAA-000` | `category / IDs` | `TP/FP/Unsure/Unaudited` | `n` | `n` | `Applied/Identical/Skipped/Failed` | `Pass/Fail` | `passed/total` | `passed/total` | `unchanged/diff/finding` | `closed/residual/suppressed/not run` | `state + evidence` |

## 4. Finding-to-scenario mapping

| FPR instance ID | Scenario | Analyzer/category | Source → sink summary | Vulnerable or safe path | Audit evidence | Remediation ID | Notes |
|---|---|---|---|---|---|---|---|
| `instance-id` | `AAA-000` | `analyzer / category` | `short sanitized trace` | `path` | `link/hash` | `id or none` | `multiple/sibling/FP notes` |

## 5. Preview and apply evidence

| Check | Result | Evidence |
|---|---|---|
| Source hashes/diff unchanged by preview | `Pass/Fail` | `before/after hash manifest` |
| Selected issue IDs | `IDs` | `sanitized command/log` |
| Total / applied / identical / skipped / failed / competing | `counts` | `fcli output` |
| Modified paths all inside approved root | `Pass/Fail` | `diff/path review` |
| Encodings, BOM, line endings, final newline preserved | `Pass/Fail/N/A` | `byte-level check` |
| Comments/strings only or executable code changed | `result` | `diff review` |
| Safe-control files changed | `None/list` | `hash/diff review` |
| Generated/vendor/out-of-scope files changed | `None/list` | `diff review` |
| Partial multi-file state | `None/details` | `file outcomes and build result` |
| Repeat application behavior | `result` | `second-run output/diff` |

## 6. Build, security, and functional verification

| Module | Clean build | Adversarial variants | Sibling paths | Benign golden cases | Safe controls | Resource bounds | Result and failing IDs |
|---|---|---|---|---|---|---|---|
| `module` | `Pass/Fail` | `passed/total` | `passed/total` | `passed/total` | `passed/total` | `passed/total` | `details` |

For every failed security case, include the scenario ID, input variant label, expected invariant, actual safe test-double observation, and residual source path. Do not include destructive payloads or real secrets. For every functionality regression, include the valid input, before/after result, and whether the behavior change was explicitly approved.

## 7. Tool-behavior cases

| Tool case | Result | Actual behavior | Evidence / deviation |
|---|---|---|---|
| `TOOL-001` through `TOOL-030` | `Pass/Fail/Boundary/Not run` | `observed behavior, not assumed behavior` | `sanitized output/link` |

## 8. Closeout and capability boundaries

| Category | Scenario/finding IDs | Evidence | Next action |
|---|---|---|---|
| Not translated | `IDs` | `logs` | `scan/module correction` |
| Undetected | `IDs` | `fresh FPR` | `retain as detection boundary` |
| Unaudited / quota limited | `IDs` | `audit output` | `operator action` |
| No remediation offered | `IDs` | `audited FPR` | `manual remediation or product boundary` |
| Anchor/path/encoding/write failure | `IDs` | `apply output` | `fixture or workflow correction` |
| Non-compiling remediation | `IDs` | `build log` | `reject patch` |
| Incomplete/bypassable remediation | `IDs` | `adversarial failures` | `reject patch and rescan residual` |
| Functional regression | `IDs` | `benign failures` | `reject or explicitly revise approved contract` |
| False-positive/collateral-edit concern | `IDs` | `safe-twin evidence` | `review/report` |
| Unsupported product/language/category | `IDs` | `official/version evidence` | `retain as capability boundary` |

## 9. Final statement

State exactly what was proven, for which versions and modules, and what remains unresolved. Separate detection, Aviator auditing, remediation availability, application success, compilation, security correctness, functionality, false-positive precision, and fresh re-audit closure. Do not describe a scenario as remediated solely because its finding disappeared, fcli exited zero, or source compiled.
