# FashionBotique Aviator Expansion Lab

> **Security Warning:** This directory contains **intentionally vulnerable, non-deployable test fixtures**. Never package, copy, or map any file under `lab/` into the root `FashionBotique.war` or deploy it to an exposed server.

## Purpose

This isolated `lab/` workspace implements the foundation for Plans 01–08 described in [`../plan/`](../plan/README.md). The root legacy baseline (`src/`, `test/aviatordemo/`, `web/`, `lib/`, `pom.xml`, `build.xml`) remains untouched and byte-stable.

## Layout

| Path | Role |
|---|---|
| `pom.xml` | Independent Maven aggregator (never referenced by root WAR). Defaults to JDK 25; auto-activates `jdk21-fallback` on JDK 21–24. |
| `harness/` | Shared dispatcher, four execution modes, bounded variant matrix runner, deterministic test doubles, and H2 test database helper. |
| `legacy/` | Servlet 2.5 API / Java-1.5-style source fixtures (`--release 8` on JDK 21/25, avoiding modern syntax and Servlet 3+ APIs). |
| `jdk25/` | Modern JDK API fixtures (`HttpClient`, `ObjectInputFilter`, GCM, NIO, etc.). |
| `frameworks/` | Optional framework aggregator (`-Pframeworks`; disabled by default). |
| `web/` | Non-deployable JSP, HTML, JavaScript, and XML configuration fixtures. |
| `polyglot/` | Optional non-Java/IaC fixtures placeholder (Plan 07). |
| `manifests/` | Declarative Fortify scan-inclusion manifests (enabled/skipped states recorded explicitly). |
| `registry/` | Schema (`schema/scenario.schema.json`), per-plan fragments (`plan-02.json`–`plan-07.json`), and deterministically merged `scenarios.json`. |
| `tools/` | Python 3.12 stdlib CLIs: registry validator/merger, baseline capture, safe-control guard, FPR mapper, and results generator. |
| `results/` | Local, gitignored output directory for baseline snapshots, mapped findings, and generated reports. |

## Quick Commands

```bash
# 1. Validate & check deterministic registry merge
python3 lab/tools/registry_tool.py validate
python3 lab/tools/registry_tool.py merge --check
python3 -m unittest discover -s lab/tools/tests -v

# 2. Build independent lab modules
mvn -f lab/pom.xml test

# 3. Run the four harness modes against INJ-001 (expected pre-patch: security-verify FAILS)
mvn -f lab/pom.xml -pl legacy exec:java -Dexec.classpathScope=test \
  -Dexec.mainClass=aviatorlab.harness.HarnessCli \
  -Dexec.args="--mode baseline-proof --include INJ-001"
mvn -f lab/pom.xml -pl legacy exec:java -Dexec.classpathScope=test \
  -Dexec.mainClass=aviatorlab.harness.HarnessCli \
  -Dexec.args="--mode benign-regression --include INJ-001"
mvn -f lab/pom.xml -pl legacy exec:java -Dexec.classpathScope=test \
  -Dexec.mainClass=aviatorlab.harness.HarnessCli \
  -Dexec.args="--mode safe-controls --include INJ-001"
mvn -f lab/pom.xml -pl legacy exec:java -Dexec.classpathScope=test \
  -Dexec.mainClass=aviatorlab.harness.HarnessCli \
  -Dexec.args="--mode security-verify --include INJ-001"

# 4. Verify non-deployable web/config fixtures
python3 lab/web/verify_web_samples.py

# 5. Capture baseline, check safe controls, and generate results report
python3 lab/tools/baseline_capture.py --out lab/results/baseline.json
python3 lab/tools/safe_control_guard.py --registry lab/registry/scenarios.json
python3 lab/tools/results_generator.py --registry lab/registry/scenarios.json \
  --baseline lab/results/baseline.json --out-dir lab/results
```
