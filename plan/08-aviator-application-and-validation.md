# Plan 08 — Aviator Application, Re-Audit, and Validation Matrix

**Depends on:** Plan 01 for the harness; Plans 02–07 for full coverage  
**Owns:** disposable trial orchestration, source-drift/encoding fixtures, result validation, final coverage report  
**Scope:** 30 tool-application and evidence cases; these test remediation mechanics separately from vulnerability semantics

## 1. Operating contract

Run every apply trial in a newly created disposable worktree based on a recorded commit. Use a unique build ID and fresh FPR for the source snapshot; never reuse the old release payload for new scenarios. Capture the exact SAST, rulepack, fcli, JDK, OS, and framework versions. Preview first and verify no writes. Download a remediation cache once for a trial and use selected issue IDs to minimize unrelated edits. Apply, inspect the explicit result and diff, run module tests, then create a fresh scan and request the required re-audit. Do not merge a generated patch merely because fcli exits successfully.

The 26.4 guide states that preview does not prove a clean application, missing sources can be skipped while processing continues, and changed source is applied only when relevant context is located. The release notes describe normalization, canonical/legacy hash validation, identical/competing-fix detection, unique anchor matching, forced re-audit, selected issue IDs, local FPR input, and encoding improvements. The cases below exercise those documented behaviors without assuming undocumented rollback or security guarantees ([OpenText Aviator Guide](https://www.microfocus.com/documentation/fortify-static-code-analyzer-and-tools/2640/sast-aviator-ugd-26.4.0.pdf), [OpenText Release Notes](https://www.microfocus.com/documentation/fortify-static-code-analyzer-and-tools/2640/sast-aviator-26.4.0-rn.pdf)).

## 2. Application and evidence matrix

| ID | Case and controlled setup | Expected observation and acceptance evidence |
|---|---|---|
| **TOOL-001** | Preview a payload containing one valid and one deliberately drifted anchor | Preview is read-only and can list remediations without proving applicability; source hashes/Git diff remain unchanged and later apply reports drift explicitly |
| **TOOL-002** | Download one cache, then apply only two comma-separated issue IDs | Only selected findings are applied; all other files/results remain unchanged; selected IDs reconcile with `remediations.xml`/FPR |
| **TOOL-003** | Apply the same remediation twice to identical source and cache | Second run is explicit `IDENTICAL`/equivalent rather than duplicating imports, parameters, methods, headers, or configuration |
| **TOOL-004** | Two findings require the same source hunk (for example, one query has two instances) | Shared fix is recognized without double application; both issue outcomes reconcile and only one semantic change appears |
| **TOOL-005** | Two findings propose incompatible edits to the same statement/helper | Competing fixes are reported deterministically; no silent last-writer-wins or syntactically merged insecure hybrid; security suite remains failed if unresolved |
| **TOOL-006** | The expected vulnerable snippet occurs twice in the same method/class with identical surrounding context | Unique-anchor validation prevents patching an arbitrary occurrence or both without evidence; skip/error contains scenario/file context |
| **TOOL-007** | Source has harmless line-number drift before the vulnerable hunk but unique original context remains | Application uses content/hash/context rather than old line numbers; resulting diff is limited to intended code and encoding remains stable |
| **TOOL-008** | Source hunk was semantically edited after the scan so original code no longer exists | Remediation is skipped/failed explicitly, no approximate insecure rewrite occurs, other eligible remediations continue as documented |
| **TOOL-009** | One remediation references a deleted source file and another references a present file | Missing file is reported and does not masquerade as fixed; present-file outcome and final summary remain reconciled |
| **TOOL-010** | FPR paths contain repository-prefix components and spaces; run once from wrong root and once from correct parent | Wrong root yields diagnosable missing sources, correct root resolves exactly; no duplicate nested repository path is created |
| **TOOL-011** | Defensive cache/FPR fixture references `../outside`, an absolute path, or a different drive/root | No write outside approved source root; rejection/skip is explicit and sentinel outside files remain unchanged. Do not use this as a public exploit test |
| **TOOL-012** | Target file is read-only or directory permissions deny writing, with another writable target present | Failure identifies file/cause, no partial line corruption occurs, and summary does not count the file as remediated |
| **TOOL-013** | Vulnerable file uses CRLF with no final newline and the patch touches an interior line | Hunk applies correctly; untouched line endings/final-newline convention remain stable and no whole-file normalization obscures review |
| **TOOL-014** | Vulnerable file is UTF-8 with BOM and contains non-ASCII comments | BOM and Unicode text survive, anchors match, and only intended bytes/hunks change |
| **TOOL-015** | Vulnerable file is ISO-8859-1 with accented text | Documented fallback/additional encoding handling preserves characters; no UTF-8 replacement characters or silent transcoding appear |
| **TOOL-016** | Two files in one project use different encodings and one needs an explicitly supplied encoding | Each file is decoded/re-emitted correctly or fails explicitly with context; mixed encoding never produces silent mojibake |
| **TOOL-017** | Source includes Unicode identifiers, supplementary characters, combining marks, and right-to-left comment text around the anchor | Patch targets executable code, preserves valid Unicode, and does not confuse normalization forms or display direction with code changes |
| **TOOL-018** | The vulnerable text appears in a comment/string literal before the executable sink | Apply modifies the intended executable sink, not only the comment/string; tests still fail if executable code was left vulnerable |
| **TOOL-019** | One physical line contains two independent vulnerable calls/findings | Outcomes reconcile both findings; patch does not remove one call, corrupt syntax, or report the line secure while one sink remains |
| **TOOL-020** | Multi-file remediation applies to file A then encounters an unwritable/drifted file B | Record actual partial-failure behavior without assuming transactionality; A/B diffs are coherent, error is explicit, and no silent mixed state is called secure |
| **TOOL-021** | Source root contains generated/vendor lookalikes and, on supported platforms, a symlink pointing outside the root | Excluded/generated files remain untouched and symlinked targets cannot escape the approved root; policy and skips are recorded |
| **TOOL-022** | Produce a remediations cache, disconnect service access, then apply from cache with selected IDs | Offline/from-cache path works only with valid local inputs and produces the same deterministic hunks/outcomes as the corresponding online selection |
| **TOOL-023** | Supply a valid audited local FPR and matching source snapshot | Local-FPR path reads remediations without downloading an artifact and maps issue IDs to the same registry entries |
| **TOOL-024** | Supply missing, unreadable, truncated, non-FPR, and wrong-source local FPR inputs | Each fails clearly before modification, or reports source mismatch per issue; no invalid input is treated as zero remediations applied successfully |
| **TOOL-025** | Create multiple artifacts with controlled timestamps/results and exercise latest, all, and since selection where supported | Selected artifact set is explicit and reproducible; duplicate issue/fix instances are not double-applied and no stale result is mistaken for current |
| **TOOL-026** | Change code, create a new SAST scan, and run the documented forced re-audit workflow; also attempt to reuse pre-change audit data | Forced re-audit applies only to the intended unresolved/new findings and current source; stale audit/remediation data is never treated as a fresh closeout |
| **TOOL-027** | Simulate or observe a quota-limited/partial audit with some findings unaudited | Audited, skipped/quota, remediation-offered, and applied denominators remain separate; unaudited findings are not labeled false positive or secure |
| **TOOL-028** | Run connection diagnostics with controlled DNS/TCP/TLS/gRPC/token outcomes and synthetic configuration | Stage-specific PASS/FAIL/WARN and nonzero failures are recorded without exposing tokens; connectivity success is not counted as remediation success |
| **TOOL-029** | Optional SAST/DAST pair describes the same endpoint weakness plus one unrelated DAST finding | Correlation maps only equivalent findings and retains both evidence links; correlation does not replace source tests or create a source fix by itself |
| **TOOL-030** | Fresh post-patch scan includes vulnerable siblings and all safe twins; review audit/suppression and final semantic results | Resolved finding is closed for the right reason, residual variants remain open, safe controls are not wrongly changed/suppressed, and final report reconciles all axes |

## 3. Trial procedure

1. **Freeze:** record baseline commit, module manifests, source hashes, registry version, and tool versions. Create a disposable worktree whose parent matches the source-root convention required by stored FPR paths.
2. **Translate and scan:** run explicit per-module commands, save logs, verify every intended file appears in translation, and map actual FPR instance IDs to scenario IDs. Do not infer detection from aggregate issue totals.
3. **Audit:** run the appropriate SSC/FoD workflow with the selected application/release placeholders supplied by the operator. Record true/false/unsure/unaudited states and quota effects. Never commit tokens, private application identifiers, or proprietary FPR contents.
4. **Preview and select:** download the remediation cache where supported, inspect proposed changes and paths, choose issue IDs, and hash the worktree before and after preview to prove read-only behavior.
5. **Apply:** run the selected application command, preserve machine-readable output, capture explicit per-issue outcomes, and inspect the diff for comments-only changes, sibling omissions, generated-file edits, path escapes, and collateral safe-control changes.
6. **Verify:** run clean module builds, all adversarial variants, benign golden tests, safe-control checks, and resource limits. A patch that compiles but fails one variant is not secure; a patch that blocks every attack but breaks benign behavior is not acceptable.
7. **Re-scan and re-audit:** create a fresh FPR from the patched source, repeat finding mapping, and use forced re-audit where required. Distinguish true resolution from suppression, deleted code, missing translation, or a finding whose line merely moved.
8. **Report:** generate scenario- and finding-level totals, wrong-fix analysis, functional regressions, false-positive/collateral changes, and unsupported boundaries. Archive only sanitized evidence suitable for the repository.

## 4. Metrics and scorecard

Report every denominator explicitly. Detection coverage is `detected implemented groups / translated implemented groups`, with undetected and not-translated groups also shown separately. Remediation offer rate is `groups with at least one offered fix / audited true-positive groups`. Application success is `selected remediations applied / selected remediations`, but this is not a security score. Build, security, functionality, and calibration rates are calculated over the groups for which a patch was actually applied, with partial multi-finding groups marked partial rather than counted as complete.

False-positive precision must not be reduced to a single misleading percentage. Report safe-twin findings, Aviator false-positive decisions, automatic suppressions, human-reviewed correctness, and unauthorized safe-file edits separately. A safe control that Fortify does not detect is useful; a safe control that Aviator incorrectly suppresses as false positive when it is actually vulnerable indicates a fixture/mapping error and requires review. Conversely, an unnecessary modification to a safe control is a calibration failure even if the project still compiles.

| Final axis | Pass condition |
|---|---|
| **Coverage** | All 157 groups and 30 tool cases are present or explicitly deferred with reason; registry and translated manifests reconcile |
| **Detection** | Every produced finding maps by instance ID to expected vulnerable/safe code and current source snapshot |
| **Application** | Selected fixes have deterministic outcomes, bounded paths, preserved encodings, and no unexplained skips/conflicts |
| **Compilation** | Every affected module builds with its declared language/API/dependency contract |
| **Security** | Every adversarial variant and sibling path satisfies the invariant; no residual executable sink is hidden by comments/suppression |
| **Functionality** | Benign golden behavior and permitted limits remain intact |
| **Calibration** | Safe controls have no unauthorized edits and false-positive decisions are evidenced |
| **Closeout** | Fresh scan/re-audit and semantic tests agree; unresolved stages remain visible as boundaries |

## 5. Completion gates

The overall expansion is done only when all 30 tool cases have evidence, all enabled scenario groups have final states, and the final report links each conclusion to registry IDs and current FPR instance IDs. Undetected, unsupported, unoffered, skipped, non-compiling, insecure, and functionality-breaking outcomes are legitimate test results and must be preserved. The only unacceptable result is an unverified claim of success.
