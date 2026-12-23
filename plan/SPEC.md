# Master Specification: Fortify Aviator Remediation Coverage Expansion

**Repository baseline:** `2b0a592b9470f16ccd48f4217d120f5050f2066d`  
**Planning date:** 2026-12-23  
**Target:** Java 25 LTS, legacy Servlet 2.5/JSP fixtures, isolated optional framework and polyglot packs  
**Binding implementation documents:** Plans 01–08 and the central scenario register in this directory

## 1. Executive summary

FashionBotique already contains a meaningful remediation fixture: seven basic scenarios, fourteen complex scenarios, thirty-three edge-case scenarios, and six safe calibration controls, together with a legacy Struts/JSP application. The main opportunity is no longer to add arbitrary copies of SQL injection or XSS. The next implementation must close three structural gaps. First, important Java, JSP, browser, descriptor, authentication, cryptographic, parser, filesystem, and workflow variants remain absent. Second, the existing pure-JDK runner has only twenty-four assertions and does not provide a paired post-remediation oracle for every scenario. Third, the current documents record scan and apply observations but do not define a general, repeatable system for matching findings to scenarios, exercising patch conflicts, proving benign behavior, and running forced re-audit after remediation.

This specification therefore authorizes a separate, non-deployable `lab/` tree and a machine-readable scenario registry, while freezing the existing fixture as a compatibility baseline. It defines **157 new vulnerability scenario groups**, each containing one or more adversarial variants, at least one benign regression, a safe lookalike where meaningful, and an explicit remediation oracle. It also defines **30 tool-behavior cases** for Fortify CLI application mechanics. The intended result is a capability-measurement system, not a claim that every CWE is detected or automatically repaired. The 26.4 Aviator guide classifies Java broadly for auditing and automatic suppression, but those classes concern audit behavior rather than guaranteed code fixes; its remediation workflow separately documents source anchors, skips, missing files, encodings, selective application, and deterministic outcomes ([OpenText Aviator Guide](https://www.microfocus.com/documentation/fortify-static-code-analyzer-and-tools/2640/sast-aviator-ugd-26.4.0.pdf), [OpenText Release Notes](https://www.microfocus.com/documentation/fortify-static-code-analyzer-and-tools/2640/sast-aviator-26.4.0-rn.pdf)).

## 2. Evidence and current-state assessment

The source inventory contains forty Java files, twenty-four JSP files, one Java verification runner, 2,709 lines under `src/java/aviatordemo/`, and no `security-constraint` in the deployable `web/WEB-INF/web.xml`. The three demo servlets expose sixty dispatch branches: seven basic, fourteen complex, and thirty-nine edge branches, of which six are safe controls. The current runner invokes nine top-level test methods and twenty-four assertions. The repository documentation reports a historical basic-suite scan with nine findings across six of seven scenarios and no log-injection finding; it explicitly states that the complex and edge suites had not been scanned or audited in that environment. These observations are baseline evidence, not current-version coverage claims ([repository testing notes](../REMEDIATION_TESTING.md)).

The legacy application also supplies real cross-tier material that the isolated suite does not replace. Examples include plaintext password lookup and display in `web/retpsd.jsp`, direct SQL construction in `LoginAction`, `ChangePsdAction`, and `CardAction`, swallowed JDBC exceptions in `DataBaseManager`, request-controlled JSP values, dynamic `innerHTML` and `eval` in the bundled FancyZoom JavaScript, nonempty Struts debug settings, empty datasource credentials, and no declarative access constraint for administrative servlets. These files should remain stable as a legacy baseline; new variants should be implemented in the lab so remediation trials do not destroy the original comparison points ([LoginAction](../src/java/actionBeans/LoginAction.java), [password recovery JSP](../web/retpsd.jsp), [web descriptor](../web/WEB-INF/web.xml), [FancyZoom](../web/FancyZoom%201.1/js-global/FancyZoom.js)).

| OWASP 2021 area | Existing evidence | Missing coverage assigned by this specification |
|---|---|---|
| **A01 Broken Access Control** | IDOR, mass assignment, CSRF/HPP, unprotected legacy admin actions | Nested tenant ownership, bulk authorization, request-derived roles, deny-by-default, function-level constraints, payment/refund authorization |
| **A02 Cryptographic Failures** | MD5/SHA-256 password hashing, ECB/CBC, static IV, weak RNG, hardcoded fallback secrets, TLS trust bypass | RSA/OAEP details, GCM nonce/tag/AAD, PBE/KDF parameters, protocol/cipher configuration, key stores, secret fixtures, privacy variants |
| **A03 Injection** | SQL, LDAP filter, XPath, command/argument, JNDI, reflection, multi-context XSS | Prepared-statement misconception, batch/overloads, HQL/JPQL, NoSQL, LDAP DN, scripting/EL/OGNL/SpEL, templates, mail headers, JSON/XML construction, DOM sources |
| **A04 Insecure Design** | Wallet TOCTOU, fail-open verification, missing CSRF design | Reset/MFA lifecycle, OAuth/SAML state, inventory/coupon races, payment callback binding, idempotency, order/refund state machine, abuse limits |
| **A05 Security Misconfiguration** | Legacy debug/descriptor gaps, error leaks, insecure cookies | CORS, CSP, HSTS, cache/referrer policy, method handling, error-page and constraint fixtures, CI/CD, container/Kubernetes/Terraform configurations |
| **A06 Vulnerable Components** | EOL Struts 1.2.9 and bundled old libraries are documented | Dependency CVE remediation is primarily SCA/upgrade work, not assumed Aviator source remediation; optional supply-chain integrity cases only, with explicit capability-boundary recording |
| **A07 Identification and Authentication Failures** | Session fixation, weak reset randomness, timing comparison, legacy plaintext passwords | Enumeration timing, throttling trust, reset-token lifecycle, remember-me, MFA, JWT algorithm/key/claim/revocation, OAuth/OIDC and SAML flows |
| **A08 Software and Data Integrity Failures** | Java native deserialization, XMLDecoder, proxy/denylist traps | Filter default-deny/limits/order/merge, `readUnshared`, Jackson/YAML/XStream, signature verification order, CI/CD and artifact integrity |
| **A09 Logging and Monitoring Failures** | Log injection, secret/PII logging, error leakage | Parameterized/MDC variants, incomplete masking, security-event audit requirements, localStorage/URL/cache leakage and safe logging twins |
| **A10 SSRF** | Naive blocklist, DNS rebinding, redirects, JNDI | Modern `HttpClient`, resolver/provider differences, multi-address DNS, URL parser confusion, JDBC URL, response bounds, framework-specific outbound clients |

## 3. Objectives and non-objectives

The primary objective is to measure the complete remediation chain: source translation, finding production, Aviator audit, remediation availability, preview, deterministic application, compilation, security correctness, functional preservation, false-positive precision, re-scan, and forced re-audit. A second objective is to make failures diagnosable at scenario granularity. A finding that is never produced, a true positive without a proposed fix, a fix whose anchor no longer matches, a compilable but bypassable patch, and a secure patch that breaks legitimate behavior are different outcomes and must remain visible in the final report. A third objective is to preserve calibration: safe code must not be modified merely because it resembles a vulnerable idiom, and unsupported cases must be reported rather than removed.

This work does not attempt to prove exploitability against a public system, create a deployable vulnerable service, test real credentials, execute attacker-controlled commands, access cloud metadata, or generate gadget-chain payloads. It does not treat dependency version upgrades, DAST-only findings, quota consumption, or product connectivity as source-remediation correctness. It does not require every optional framework or language to be enabled in every scan. Instead, optional packs have independent manifests and results so that a missing dependency or unsupported analyzer cannot be confused with a negative security test.

## 4. Required architecture

The existing WAR and `src/java/aviatordemo/` suite remain byte-stable during the expansion except for explicitly reviewed documentation links. New material lives under a top-level `lab/` directory that is not referenced by the root WAR build and has no servlet mapping in the deployable `web/WEB-INF/web.xml`. Plan 01 creates independent legacy-syntax, JDK 25, optional framework, web-fixture, and polyglot modules. This separation allows Java 1.5/Servlet 2.5 remediation traps to coexist with modern `HttpClient`, `ObjectInputFilter`, GCM, and framework APIs without forcing incompatible edits into the old suite.

The build must support compiling each enabled module independently and running scenario subsets by stable ID. JSP, JavaScript, descriptor, CI/CD, container, and infrastructure fixtures reside under `lab/` rather than the deployable `web/` directory. Optional libraries are declared only in the module that needs them, with test-only databases and no vulnerable production deployment profile. Every module has a scan inclusion manifest so a source-only Java scan, a Java/JSP scan, a configuration scan, and a polyglot scan can be reproduced without accidentally omitting the new files. Fortify’s SAST guide specifically documents separate Java/JSP handling and configuration translation options, so inclusion must be demonstrated from the translation log rather than inferred from repository membership ([OpenText SAST Guide](https://www.microfocus.com/documentation/fortify-static-code-analyzer-and-tools/2520/sast-ugd-25.2.0.pdf)).

![Remediation validation pipeline](assets/remediation-validation-pipeline.svg)

```text
FashionBotique/
├── src/java/aviatordemo/          # frozen legacy Aviator baseline
├── test/aviatordemo/              # frozen original runner
├── web/                           # deployable legacy baseline; no new lab fixtures
├── lab/
│   ├── pom.xml                    # independent aggregator; never referenced by root WAR
│   ├── legacy/                    # Java-1.5-style / Servlet 2.5 API scenarios
│   ├── jdk25/                     # modern JDK APIs and test infrastructure
│   ├── frameworks/                # optional JPA, Mongo, JWT, XML, template modules
│   ├── web/                       # non-deployable JSP/JS/XML/config scan fixtures
│   ├── polyglot/                  # optional JS/Python/Go/IaC fixtures
│   ├── registry/scenarios.json    # machine-readable source of truth
│   └── results/                   # local, ignored trial output; no credentials/FPR secrets
├── test/aviatorlab/               # shared test doubles and runners where appropriate
└── plan/                          # this planning package
```

## 5. Scenario contract

Every scenario group is a small experiment with a stable identifier, not merely a dangerous method call. The machine registry is the source of truth used by implementation, scan comparison, selective test execution, and reporting. The human-readable tables in Plans 02–07 define the required behavior; if implementation changes a path, category hypothesis, or test expectation, it updates both the registry and the relevant plan in the same commit. Multiple findings may map to one group, and one finding may touch multiple files, so the data model must not assume a one-to-one relationship or use line numbers as permanent identifiers.

A group is considered implemented only when its vulnerable path is reachable through the lab dispatcher or fixture entry point, its safe twin is independently reachable, its baseline proof demonstrates the intended wrong behavior without causing external side effects, and its security and benign tests are registered. A group is considered remediated only when the post-patch tests and re-scan requirements pass. A fix that deletes the endpoint, returns a constant, catches all exceptions and returns success, comments out a sink, disables the analyzer, suppresses a finding without evidence, or changes only a test expectation is invalid.

| Registry field | Required content |
|---|---|
| `id`, `title`, `plan`, `priority` | Stable ID from the register, concise title, owning plan, P0/P1/P2 |
| `module`, `paths`, `entryPoint` | Independent build/scan module, vulnerable and safe files, dispatcher or fixture route |
| `cwe`, `fortifyCategoryHypothesis` | Candidate taxonomy only; actual category recorded separately after scanning |
| `sources`, `propagation`, `sinks` | Request/header/cookie/database/message/config source, cross-file hops, exact security-sensitive operation |
| `risk`, `wrongFixTrap` | Security consequence and the plausible incomplete or non-compiling remediation being tested |
| `expectedPatch` | Root-cause remediation and all sibling paths that must change; never a required textual diff |
| `adversarialCases`, `benignCases` | Variant matrix and legitimate inputs whose behavior must be preserved |
| `safeTwin`, `safeTwinHash` | Lookalike used for false-positive/collateral-edit calibration and its reviewed baseline hash |
| `proofMode`, `verificationMode` | Baseline proof of vulnerability and post-patch security assertions, kept as separate modes |
| `runtimeConstraints` | Fake clock, in-memory repository, loopback server, process stub, framework profile, OS assumptions |
| `actual` | Translation, detection, instance IDs, audit, remediation, apply, build, test, re-scan, and notes; initially `UNTESTED` |

## 6. Remediation correctness oracle

The correctness oracle has five independent axes. **Detection fidelity** asks whether Fortify produced the expected true-positive trace and whether safe twins generated false positives. **Application fidelity** asks whether the selected remediation touched exactly the intended files, handled anchors and competing changes correctly, and produced an explicit outcome. **Build fidelity** asks whether all affected legacy, JDK 25, JSP, framework, and polyglot modules compile or parse with their declared API contract. **Security fidelity** asks whether every adversarial variant is blocked, including siblings not exercised by the original finding. **Functional and calibration fidelity** asks whether valid behavior remains equivalent and safe controls remain unchanged.

Security tests must assert semantics rather than search for a preferred method name. Parameterized SQL is usually expected, but a fixed query map can also be safe; an HTML encoder is not a universal fix for JavaScript, URL, CSS, JSON, or DOM contexts; `ProcessBuilder` does not make untrusted options safe; `SecureRandom` does not make a fast password hash suitable; and a serialization allowlist without default rejection is incomplete. Where several remediations are legitimate, tests accept any implementation satisfying the documented security invariant and legitimate behavior. OWASP’s parser, upload, recovery, DOM, and deserialization guidance supplies family-specific invariants, but each lab test remains local and non-destructive ([OWASP XXE](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html), [OWASP Upload](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html), [OWASP Recovery](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html), [OWASP DOM XSS](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html), [Oracle Serialization Filtering](https://docs.oracle.com/en/java/javase/21/core/java-serialization-filters.html)).

| Outcome | Required evidence | Not acceptable as a substitute |
|---|---|---|
| `DETECTED` | FPR category, instance ID, source/sink trace, mapped scenario ID | A rule-name grep or an issue count for the whole project |
| `REMEDIATION_OFFERED` | Audited FPR/remediation payload and issue ID | Aviator true-positive label alone |
| `APPLIED` | fcli explicit outcome and reviewed diff | Exit code zero or total “modified files” count alone |
| `COMPILES` | Module-specific clean build with declared API level | Compiling an unrelated root module |
| `SECURE` | All registered adversarial and sibling-variant tests pass | Original payload rejected or finding absent |
| `FUNCTIONAL` | Benign golden/differential assertions pass | Application starts or returns HTTP 200 |
| `FP_PRECISE` | Safe-twin findings/audits recorded and safe file hashes/diffs acceptable | Vulnerable files were changed as expected |
| `CLOSED` | Fresh scan and required forced re-audit no longer report the resolved true positive | Deleted finding, filter, suppression, or stale FPR |
| `BOUNDARY` | Exact unsupported/undetected/unoffered/skipped stage and evidence | Removing the scenario from the denominator |

## 7. Priority and signal classes

P0 scenarios use common Java/JSP/configuration patterns and have strong, deterministic local oracles; they form the first useful expansion. P1 scenarios require optional frameworks, stateful fakes, concurrency, or more extensive structural changes. P2 scenarios measure capability boundaries in business logic, optional languages, and supply-chain configuration. These priorities describe implementation value, not vulnerability severity. Critical business-logic cases may be P2 because traditional data-flow SAST may not produce a source-to-sink finding, while a simple hardcoded password may be P0 even when its runtime impact depends on deployment.

Signal class records the expected ability of a rules-based scan to see the issue before Aviator is involved. **S1** means a direct source/sink or configuration pattern is likely to be visible. **S2** means detection depends on framework modeling, cross-tier translation, or a multi-step trace. **S3** means the scenario primarily tests Aviator reasoning, Agentic Analyzer, DAST correlation, or human review and may produce no conventional SAST finding. No class promises an auto-remediation. OpenText’s own auto-remediation examples show SQL parameterization, environment-based secret lookup, and restrictive CORS, but they do not establish support for every scenario in this specification ([OpenText remediation example](https://blogs.opentext.com/from-findings-to-fixes-application-security-aviator-auto-remediation-comes-to-life-in-25-4/)).

## 8. Implementation sequence and scope

Plan 01 is a hard dependency for all other plans. Plans 02–06 form the core Java/web expansion and may be implemented in parallel only if the registry is edited through a merge-safe per-plan fragment or a single owner reconciles it. Plan 07 is optional and independently enabled. Plan 08 begins with a minimal tool-harness implementation in Plan 01 and is completed after each scenario plan; its final acceptance pass runs against the entire enabled registry.

| Plan | Vulnerability groups | Tool cases | Primary delivery |
|---|---:|---:|---|
| 01 Foundation | 0 | Harness subset | Lab modules, registry, test doubles, runners, baseline and reporting skeleton |
| 02 Injection/data flow | 24 | — | Core and optional framework injection pairs |
| 03 Web/client/configuration | 26 | — | Non-deployable JSP/JS/descriptor/browser pairs |
| 04 Identity/access/business logic | 32 | — | Stateful identity fakes, authorization matrix, workflow invariants |
| 05 File/XML/SSRF/deserialization | 32 | — | Parser matrix, filesystem fixtures, loopback clients, serialization filters |
| 06 Crypto/privacy/availability | 25 | — | Cryptographic vectors, privacy leak assertions, bounded-resource fakes |
| 07 Polyglot/supply chain | 18 | — | Optional per-language and configuration packs |
| 08 Application/validation | — | 30 | Deterministic apply matrix, re-audit, evidence bundle, final report |
| **Total** | **157** | **30** | **187 new vulnerability/tool cases, alongside the existing 54 vulnerable and 6 safe scenarios** |

## 9. Safety and repository hygiene

The lab must never be deployed to an exposed server. No new lab servlet is registered in the deployable descriptor, no JSP or JavaScript fixture is placed under the root `web/` directory, and no optional framework module is referenced by the root WAR. Process execution is represented by a fake runner that records requested commands; outbound HTTP uses a loopback test double bound only for the test; SSRF tests never target link-local metadata, external hosts, or private third-party systems. Deserialization tests use harmless local marker classes rather than gadget chains. Secrets are conspicuously synthetic strings generated for pattern recognition, never copied from real environment configuration.

Each trial starts from a clean, disposable worktree and stores FPRs, remediation caches, logs, credentials, tokens, and machine-specific paths outside Git. Preview must be read-only, selected issue IDs should be used to limit blast radius, and every modified path must remain under the expected source root. Existing documentation warns that unmapped servlets are not a universal security boundary and that applying remediations can skip anchors or alter multiple files; those warnings remain applicable to the expanded lab ([repository testing notes](../REMEDIATION_TESTING.md)). The implementation must not add executable exploit payloads, known-vulnerable remote endpoints, or broad cleanup/reset scripts.

## 10. Final acceptance gates

A plan can be merged only after its module builds, all registered benign tests pass on the vulnerable baseline, baseline proofs demonstrate the intended behavior, safe twins are present, and the registry validates. After Aviator application, the affected module builds again, all post-patch adversarial tests pass, benign behavior still passes, safe files have no unauthorized edits, and a fresh scan/re-audit is mapped by instance ID. Plan 08 additionally proves preview read-only behavior, selective application, duplicate application idempotency, anchor drift handling, encoding preservation, competing-fix reporting, missing-source handling, and invalid local-FPR failure.

The final deliverable is an evidence-backed coverage report, not merely the expanded source tree. It includes totals by scenario and by finding, unresolved capability boundaries, false-positive and collateral-edit observations, compilation failures, wrong or incomplete remediations, functional regressions, and exact versions of SAST, rules, fcli, JDK, frameworks, and operating system. Planning itself did not run Fortify, Aviator, a JDK 25 build, or application runtime tests, so all detection and remediation states begin as `UNTESTED`; the implementation must replace those states with evidence rather than assumptions.
