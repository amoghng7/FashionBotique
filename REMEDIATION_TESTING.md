# Repeatable Auto-Remediation Testing

## Baseline

This is a local Git repository on branch `remediation-testing`, with tag
`remediation-baseline` preserving the original source. No remote is configured.
Source files matched the existing `FashionBotique.zip` byte-for-byte before
initialization; no speculative reverse edits were made.

Visual Studio caches, Fortify workspace settings, and generated build output are
ignored and left in place.

## Isolated Aviator scenarios

The unmapped `aviatordemo.AviatorDemoServlet` and its two supporting classes in
`src/java/aviatordemo/` are intentionally vulnerable. They are included as
Visual Studio solution items and in the Java source root, but are not registered
in `web.xml`. **Do not deploy this demo to an exposed server**; an unmapped
servlet is not a security boundary in every container.

| Scenario parameter | Intended finding | Flow |
| --- | --- | --- |
| `sql` | SQL injection | `productId` through `DemoInput` to JDBC in `DemoOperations` |
| `xss` | Reflected cross-site scripting | `message` to the HTTP response |
| `path` | Path manipulation | `catalogFile` through `DemoInput` to a file read in `DemoOperations` |
| `redirect` | Open redirect | `destination` to a redirect |
| `log` | Log injection | `search` through `DemoInput` to a logger in `DemoOperations` |
| `header` | HTTP response splitting | `label` to a response header |
| `xml` | Unsafe XML parsing / XML external entity | `xml` to the parser in `DemoOperations` |

These are intended test cases, not guarantees that a particular Fortify ruleset
will report each category. The shared input class and cross-file flows create
opportunities to test cascading or competing changes; they do not guarantee
that Aviator will propose a multi-file fix.

With local SAST 26.2.0 and Java rules 2026.3.0.0006, a Java-source-only scan
reported nine new findings across six of the seven scenarios. It reported the
SQL, XSS, path, redirect, header, and XML scenarios; the XML example produced
both XML External Entity Injection and XML Entity Expansion Injection. It did
**not** report the log-injection scenario. The SQL, path, and XML traces crossed
from the servlet into `DemoOperations`. These observations do not establish
that Aviator generated or applied fixes.

[OpenText demonstrates Aviator auto-remediation for Java SQL injection](https://blogs.opentext.com/from-findings-to-fixes-application-security-aviator-auto-remediation-comes-to-life-in-25-4).
The [Aviator 26.4 guide](https://www.microfocus.com/documentation/fortify-static-code-analyzer-and-tools/2640/sast-aviator-ugd-26.4.0.pdf)
describes Java support and applying proposed fixes. Its category-support tiers
describe audit and automatic suppression, not guaranteed code fixes.

## Complex Aviator scenarios (`AviatorComplexDemoServlet`)

A second unmapped servlet (`aviatordemo.AviatorComplexDemoServlet`) and six
supporting classes add 14 multi-file, inter-procedural scenarios designed to
exercise structural remediation beyond single-line sink fixes (mixed
parameterization and allowlisting, partial/bypassable sanitization, Java 1.5
deserialization filters, crypto refactoring, and competing patch anchors within
shared service classes). All files strictly target Java 1.5 and Servlet 2.5
(`lib/j2ee.jar`, no `Cookie.setHttpOnly`) with no new third-party dependencies.

| Scenario parameter | Intended finding (CWE) | Key classes | Complexity dimension |
| --- | --- | --- | --- |
| `dynamic-sql` | SQL injection (CWE-89) | `DemoRequestContext` -> `CatalogQueryService` | Dynamic `StringBuffer` query with optional `WHERE`, `LIKE`, and `ORDER BY` column/direction |
| `ssrf` | Server-side request forgery (CWE-918) | `DemoRequestContext` -> `ArchiveAndHttpService` | URL construction and `HttpURLConnection` with redirects enabled |
| `cmd` | OS command injection (CWE-78) | `DemoRequestContext` -> `SecurityAndExecService` | Multi-step command assembly into `Runtime.exec(new String[]{"sh", "-c", ...})` |
| `zip-slip` | Path manipulation / Zip Slip (CWE-22) | `ArchiveAndHttpService` | `ZipInputStream` extraction without canonical boundary validation |
| `path-partial` | Path manipulation (CWE-22) | `DemoRequestContext` -> `ArchiveAndHttpService` | Single-pass `replace("../", "")` sanitizer bypassable via `....//` |
| `deserialize` | Unsafe deserialization (CWE-502) | `XmlAndSerializationService` | Hex decode -> `ObjectInputStream.readObject()` without `resolveClass` allowlist |
| `ldap` | LDAP injection (CWE-90) | `DemoRequestContext` -> `CatalogQueryService` | Multi-attribute concatenated LDAP search filter |
| `xpath` | XPath injection + XXE (CWE-643 / CWE-611) | `DemoRequestContext` -> `CatalogQueryService` | Concatenated XPath predicate on unhardened `DocumentBuilderFactory` |
| `sax-xslt` | XXE / XSLT injection (CWE-611 / CWE-91) | `XmlAndSerializationService` | Unhardened `SAXParserFactory` and `TransformerFactory` in the same class |
| `crypto` | Weak crypto / hardcoded key / static IV / insecure RNG (CWE-327 / CWE-321 / CWE-329 / CWE-330 / CWE-798) | `SecurityAndExecService` | `AES/ECB`, hardcoded key, static zero IV in `CBC`, unsalted `MD5`, and `java.util.Random` |
| `xss-context` | Context-sensitive XSS (CWE-79) | `DemoRequestContext` -> `ResponseRenderer` | Same tainted input rendered into HTML body, HTML attribute, and `<script>` string |
| `redirect-bypass` | Open redirect (CWE-601) | `DemoRequestContext` -> `ResponseRenderer` | Flawed `startsWith("/") \|\| indexOf(...)` validation check |
| `reflection` | Unsafe reflection (CWE-470) | `DemoRequestContext` -> `SecurityAndExecService` | Unrestricted `Class.forName(...).newInstance()` |
| `session-cookie-info` | Trust boundary, session fixation, insecure cookie, error leak & hardcoded DB creds (CWE-501 / CWE-384 / CWE-614 / CWE-209 / CWE-798) | `ResponseRenderer`, `CatalogQueryService` | Unvalidated `HttpSession` writes, missing `setSecure(true)`, `printStackTrace` response, hardcoded `DriverManager` credentials |

These complex scenarios have **not** yet been scanned with Fortify SAST or
audited by Aviator in this environment. The SAST 26.2.0 observation above (nine
findings across six of seven scenarios) applies only to the original three files
under `src/java/aviatordemo/`.

## Scan the examples locally

Run a fresh local scan from the repository root with Fortify SAST installed.
This uses a unique temporary scan directory and does not upload source:

```powershell
$scanDir = Join-Path $env:TEMP ("FashionBotique-scan-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $scanDir | Out-Null
$rootOption = "-Dcom.fortify.sca.ProjectRoot=$scanDir\fortify"
sourceanalyzer $rootOption -b fashion-demo -cp 'lib\*' 'src\java\**\*.java'
if ($LASTEXITCODE -ne 0) { throw "Fortify translation failed: $LASTEXITCODE" }
sourceanalyzer $rootOption -b fashion-demo -scan -f "$scanDir\fashion-demo.fpr"
if ($LASTEXITCODE -ne 0) { throw "Fortify scan failed: $LASTEXITCODE" }
```

Open the FPR in Audit Workbench and inspect findings and traces for the three
files under `src/java/aviatordemo/`. Compare individual finding locations with
the table, including their cross-file traces. Check the FCS scan configuration
also includes these source files; solution membership alone does not establish
scan coverage.

A scan finding, an Aviator recommendation, and an applicable auto-remediation
are separate results. An existing FPR or release cannot contain these new
findings until it is rescanned and audited. Review each proposed fix and its
modified files, then re-scan and test after applying it. Availability depends
on the scan, Aviator version, configuration, and entitlement.

## Use the matching FoD release and source root

In the QA FoD environment, select application **INJFCS**, release
**FashionBotique**, release ID **38995**.

The available remediation payload for this release predates the demo scenarios.
It cannot validate fixes for them without a new scan and Aviator audit.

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

Review the project status and preserve unrelated work, including any untracked
demo files, before applying changes:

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

Preserve all intended changes, including newly added untracked files, in a new
snapshot before applying fixes. Test in a disposable copy or worktree based on
that snapshot, then compare and restore only the intended demo files from it.
Review `git status --short` and the diff before and after each trial.

**Warning:** The original `remediation-baseline` tag predates the demo files.
Restoring `src` and `web` from it can remove the new tracked examples or discard
unrelated edits. Do not use that tag as the reset point for these new scenarios.
Do not use a broad cleanup command to remove untracked files.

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
