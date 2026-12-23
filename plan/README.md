# Fortify Aviator Remediation Expansion Plans

This directory is the implementation-ready planning package for expanding FashionBotique as a Fortify SAST and Fortify Remediation Aviator test fixture. It was prepared from repository commit `2b0a592b9470f16ccd48f4217d120f5050f2066d` on 2026-12-23. It adds **157 proposed vulnerability scenario groups** and **30 tool-application/validation cases** without changing the existing vulnerable source in this planning commit.

## Read and execute in this order

| Order | File | Purpose | New scenario groups |
|---:|---|---|---:|
| 1 | [SPEC.md](SPEC.md) | Binding scope, architecture, scenario contract, safety rules, and acceptance criteria | 157 total |
| 2 | [SCENARIO_REGISTER.md](SCENARIO_REGISTER.md) | Central index, priorities, expected signal strength, and traceability | 157 total |
| 3 | [01-foundation-and-test-oracles.md](01-foundation-and-test-oracles.md) | Isolated lab layout, machine registry, test modes, safe-control protection, baseline capture | 0; prerequisite |
| 4 | [02-injection-and-dataflow.md](02-injection-and-dataflow.md) | Advanced injection sinks, sources, second-order flows, and wrong-fix traps | 24 |
| 5 | [03-web-client-and-configuration.md](03-web-client-and-configuration.md) | JSP, DOM, browser, HTTP, CORS, cookie, and descriptor cases | 26 |
| 6 | [04-identity-access-and-business-logic.md](04-identity-access-and-business-logic.md) | Recovery, MFA, JWT/OAuth/SAML, tenant authorization, payment and workflow cases | 32 |
| 7 | [05-file-xml-ssrf-and-deserialization.md](05-file-xml-ssrf-and-deserialization.md) | Parser variants, filesystem races, archives, modern SSRF, and serialization frameworks | 32 |
| 8 | [06-crypto-privacy-and-availability.md](06-crypto-privacy-and-availability.md) | Cryptographic edge cases, secret handling, privacy, and resource-exhaustion cases | 25 |
| 9 | [07-polyglot-and-supply-chain.md](07-polyglot-and-supply-chain.md) | Optional JavaScript, Python, Go, CI/CD, container, Kubernetes, and Terraform pack | 18 |
| 10 | [08-aviator-application-and-validation.md](08-aviator-application-and-validation.md) | Preview/apply, anchors, conflicts, encodings, idempotency, re-audit, and final scoring | 30 tool cases |
| 11 | [RESULTS_TEMPLATE.md](RESULTS_TEMPLATE.md) | Evidence template to copy for each scan/audit/apply/re-scan trial | Reporting artifact |

## Execution rules

1. Implement **Plan 01 first**. Do not add a large scenario suite without post-patch tests and a machine-readable registry.
2. Complete one numbered plan on a fresh branch, run its quality gates, record results, and only then start the next plan. Plans 02–06 may be parallelized after Plan 01 if their file ownership remains disjoint.
3. Treat every Fortify category name in these documents as a **candidate mapping**, not a detection or remediation guarantee. Record the actual Fortify category, instance ID, Aviator audit result, remediation availability, and apply outcome.
4. Preserve `src/java/aviatordemo/`, the legacy application, and existing calibration files unless a plan explicitly authorizes a change. New code belongs in the isolated lab defined by Plan 01.
5. Require a vulnerable baseline proof, a benign behavior regression, adversarial post-patch tests, and an unchanged safe twin for every implemented group. A disappearing finding alone is not success.
6. Keep all fixtures unmapped and outside the deployable WAR web root. Use only synthetic data, local test doubles, loopback listeners, and disabled process/network execution paths.
7. Run Aviator application only in a disposable worktree. Preview first, inspect every modified path, apply selected issue IDs where possible, and never apply to the only clean baseline.

## Priority meaning

- **P0 — core:** high-value Java/JSP/configuration cases with strong static-analysis and post-fix test potential.
- **P1 — extended:** framework-specific, multi-step, or runtime-state cases that are valuable but need more infrastructure.
- **P2 — exploratory:** business-logic, polyglot, or version-sensitive coverage used to discover capability boundaries rather than assume support.

## Completion definition

The expansion is complete only when the registry and final report distinguish **implemented, translated, detected, audited true/false/unsure, remediation offered, previewed, applied, identical, skipped, failed, compiles, benign behavior preserved, adversarial variants blocked, safe twin unchanged, and re-scan closed**. Unsupported or undetected cases remain documented capability boundaries; they must not be silently deleted to improve the score.
