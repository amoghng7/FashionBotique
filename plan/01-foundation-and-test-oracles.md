# Plan 01 — Foundation, Registry, and Test Oracles

**Depends on:** [Master specification](SPEC.md)  
**Blocks:** Plans 02–08  
**Primary goal:** make every later vulnerability independently scannable, remediable in a disposable copy, and verifiable without weakening the existing baseline

## 1. Implementation outcome

Build an independent `lab/` aggregator with no connection to the deployable WAR. Preserve all current files under `src/`, `test/`, and `web/` unless a documentation link is required. The lab must support legacy Java syntax with Servlet 2.5 APIs, JDK 25 APIs, optional frameworks, non-deployable web/configuration fixtures, and optional polyglot sources. Each module has its own build and scan manifest so that a module with missing optional tooling can be skipped explicitly rather than silently omitted.

Create one machine-readable registry with per-plan fragments merged by a deterministic validator. A single shared JSON file edited by six parallel implementations would create avoidable conflicts; use `lab/registry/plan-02.json` through `plan-07.json`, then generate `lab/registry/scenarios.json` in sorted ID order. The generated file is committed so scan tooling and reviewers use the same snapshot. Schema validation rejects duplicate IDs, unknown plans, missing safe twins where required, missing benign cases, absolute paths, deployable-web paths, and actual results that skip workflow stages without a recorded boundary.

## 2. Work breakdown

| ID | Task | Required implementation | Acceptance evidence |
|---|---|---|---|
| **FND-001** | Independent lab aggregator | Create `lab/pom.xml` plus `legacy`, `jdk25`, optional `frameworks`, and non-Java fixture manifests; do not reference the lab from the root WAR | Root build inputs unchanged; each enabled lab module builds independently |
| **FND-002** | Non-deployable fixture roots | Create `lab/web/`, `lab/polyglot/`, and ignored `lab/results/`; add explicit warnings and no production servlet mappings | No lab file is packaged into `FashionBotique.war`; fixture routes are not exposed by legacy `web.xml` |
| **FND-003** | Registry schema and merger | Implement the fields in SPEC §5, per-plan fragments, deterministic merge, JSON schema validation, and duplicate/path checks | Valid example merges; malformed fixtures fail with scenario ID and field path |
| **FND-004** | Scenario dispatcher | Add one unmapped entry point per Java module with stable `scenario` IDs and explicit allowlisted dispatch; no expression evaluation for dispatch | Unknown IDs fail closed; registry entry points match dispatch; safe and vulnerable twins are separate |
| **FND-005** | Four test modes | Implement `baseline-proof`, `benign-regression`, `security-verify`, and `safe-controls`; support `--include`, `--exclude`, and module selection | A known sample proves vulnerable pre-patch, fails security verification pre-patch, and passes benign mode before and after |
| **FND-006** | Shared test doubles | Provide fake clock, deterministic ID generator, in-memory user/order/token repositories, HTTP request/response fakes, process recorder, outbound fetch fake, and loopback HTTP fixture | Tests never require external DNS/network, real executables, real email, or production credentials |
| **FND-007** | Local database profile | Add test-scoped H2 or equivalent for SQL authorization/concurrency tests; production modules receive interfaces only | Schema and isolation are explicit; concurrent tests are repeatable and cleaned up |
| **FND-008** | Safe-control protection | Register safe-twin hashes and semantic tests; distinguish an authorized security improvement from an unrelated generated patch | Report identifies every safe-file diff; unauthorized changes fail the calibration gate |
| **FND-009** | Baseline capture | Record Git commit, tool/JDK/framework versions, module manifests, source hashes, command lines, translation logs, and initial `UNTESTED` states | A fresh operator can reproduce the exact source set and tell which files were translated |
| **FND-010** | FPR/result mapping | Extract actual category, instance ID, analyzer, trace endpoints, audit tags, and remediation availability into the scenario result model | Multiple findings per scenario and moved line numbers are handled without ID changes |
| **FND-011** | Golden behavior model | For each scenario define valid inputs, status/body/file/repository effects, and error semantics before remediation | Benign suite passes on the vulnerable baseline unless the documented behavior is itself intentionally invalid |
| **FND-012** | Variant matrix runner | Run all adversarial inputs against the same entry point, including sibling methods and encoded/platform variants; enforce time and memory limits | One original payload passing cannot hide a failing sibling; timeouts and resource failures are explicit |
| **FND-013** | Results generator | Produce machine JSON and human Markdown using [RESULTS_TEMPLATE.md](RESULTS_TEMPLATE.md), retaining boundaries and denominators | Totals reconcile with registry and FPR mappings; no unsupported case is dropped |
| **FND-014** | Minimal end-to-end sample | Implement one new parameterized-SQL pair, one DOM `textContent` pair, one safe configuration pair, and run preview/apply validation in a disposable worktree | Demonstrates the full registry→scan→audit→preview→apply→test→rescan path before mass implementation |

## 3. Registry and runner contract

The registry distinguishes **expected** fields from **actual** observations. Expected category names are hypotheses; actual category and instance IDs come only from a fresh FPR. Result transitions are append-only events with timestamps and tool versions, while a generated summary exposes the latest state. The runner never rewrites expected security assertions to accommodate a patch. If a legitimate fix changes a documented API or response shape, the reviewer updates the golden contract with an explicit reason before rerunning both pre-patch benign tests and post-patch security tests.

Baseline-proof and security-verify modes must not be conflated. Baseline-proof asserts that the vulnerable fixture exhibits the intended defect and is expected to fail after a correct fix; it is run manually to validate fixture quality and is not a post-remediation CI gate. Security-verify asserts rejection, isolation, integrity, confidentiality, authorization, or resource bounds and is expected to fail before remediation and pass afterward. Benign-regression and safe-controls run in both states. This removes the contradictory-runner problem in the original suite, whose assertions intentionally prove several vulnerable behaviors.

```json
{
  "id": "INJ-001",
  "module": "legacy",
  "priority": "P0",
  "signal": "S1",
  "paths": {
    "vulnerable": ["lab/legacy/src/main/java/aviatorlab/injection/PreparedSqlService.java"],
    "safe": ["lab/legacy/src/main/java/aviatorlab/injection/PreparedSqlSafeControl.java"]
  },
  "entryPoint": "INJ-001",
  "cwe": ["CWE-89"],
  "expected": {
    "fortifyCategoryHypothesis": ["SQL Injection"],
    "wrongFixTrap": "Calling prepareStatement on an already concatenated query",
    "patchInvariant": "Values are bound; query structure is fixed or allowlisted",
    "adversarialCases": ["quote", "comment", "union", "encoded", "second-order"],
    "benignCases": ["apostrophe in a product name", "unicode", "null handling"]
  },
  "actual": {
    "status": "UNTESTED",
    "findings": [],
    "history": []
  }
}
```

## 4. Required test-double behavior

The process recorder returns configured output and records executable and argument boundaries; it never invokes the requested program. The outbound fetch fake models schemes, redirects, DNS answers, timeouts, and response sizes without resolving real hostnames. Loopback XML/SSRF listeners bind only to `127.0.0.1` or `::1`, use generated content, and shut down in `finally`. Identity tests use a fake clock and repository transactions so token expiry, replay, session revocation, MFA binding, and concurrency are deterministic. Crypto tests use published or locally generated harmless vectors and synthetic keys.

Request and response fakes must represent the details under test: duplicate parameter values and ordering, cookies, headers such as Host and X-Forwarded-For, method, content type, session attributes and ID rotation, response headers, status, and committed body. Filesystem tests create a unique temporary root per case and model separators, sibling prefixes, symbolic links where supported, file size, entry counts, and cleanup. OS-only cases are labeled and skipped with an explicit reason rather than reported as passing on every platform.

## 5. File ownership and parallelization

Plan 01 owns `lab/pom.xml`, registry schema/merger, shared runners, shared test doubles, and results code. Plans 02–06 own disjoint package and fixture directories plus their own registry fragments. Plan 07 owns `lab/polyglot/` and its manifests. Plan 08 owns trial orchestration and result verification. No scenario plan edits existing calibration files or adds a dependency to the root `pom.xml`; a request to do so requires an explicit design deviation in the plan and review.

Registry fragments are merged by scenario ID, not by file order. Generated files carry a short generation notice and are validated for deterministic output. Results under `lab/results/` remain local and ignored; sanitized summary evidence may be committed under a separate reviewed results directory only if it contains no access tokens, private URLs, customer identifiers, or proprietary FPR content.

## 6. Completion gates

1. All enabled modules compile on JDK 25; legacy sources also compile against the declared Servlet 2.5 API surface.
2. Registry schema, merge, duplicate detection, path restrictions, and dispatcher agreement tests pass.
3. FND-014 proves both a failing pre-patch security test and a passing post-patch security test for the same scenario.
4. Benign and safe-control modes pass before and after the sample remediation.
5. Preview produces no filesystem change; apply changes only selected sample paths; repeat apply is reported rather than duplicating imports or code.
6. Result output reconciles scenario totals and preserves unsupported/undetected boundaries.
7. The root deployable WAR contains no new lab source, fixture, descriptor, JavaScript, dependency, or servlet mapping.
