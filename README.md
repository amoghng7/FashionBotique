# FashionBotique

A legacy Java (Struts 1.2 + JSP) e-commerce web application repurposed as a repeatable test fixture for **OpenText Fortify SAST** scanning and **Fortify Aviator** auto-remediation workflows.

> **Security Warning:** This repository contains **intentionally vulnerable code** — both in the original web application and in the isolated `src/java/aviatordemo/` suite. **Never deploy this application to an exposed or production server.** An unmapped servlet is not a security boundary in every container.

---

## Project Structure

```text
FashionBotique/
├── src/java/
│   ├── actionBeans/          # Legacy Struts 1.2 Action classes (login, signup, profile, product, card)
│   ├── formBeans/            # Legacy Struts ActionForm beans (plus ChangePsdAction)
│   ├── servlets/             # Legacy mapped HttpServlets (cart, delete product/customer, logout)
│   ├── database/             # Legacy JDBC/JNDI DataBaseManager helper
│   ├── com/myapp/struts/     # Struts message resources
│   └── aviatordemo/          # Isolated, unmapped Aviator remediation test scenarios
│       ├── AviatorDemoServlet.java          # Basic 7-scenario servlet
│       ├── DemoInput.java                   # Single-value DTO for basic scenarios
│       ├── DemoOperations.java              # Basic vulnerable sinks
│       ├── AviatorComplexDemoServlet.java   # Complex 14-scenario servlet
│       ├── DemoRequestContext.java          # Multi-field DTO + flawed sanitization helpers
│       ├── CatalogQueryService.java         # Dynamic SQL, LDAP, XPath+XXE, hardcoded DB creds
│       ├── ArchiveAndHttpService.java       # Zip Slip, partial path sanitizer, SSRF
│       ├── XmlAndSerializationService.java  # SAX/XSLT XXE, unsafe ObjectInputStream
│       ├── SecurityAndExecService.java      # OS command injection, reflection, crypto, RNG
│       ├── ResponseRenderer.java            # Context-sensitive XSS, open redirect, session/cookie, error leak
│       ├── AviatorEdgeCaseServlet.java      # Edge-case, remediation-trap & calibration servlet (unmapped)
│       ├── EdgeCaseContext.java             # Multi-field DTO + flawed shared helper methods
│       ├── SqlEdgeCasesService.java         # IN clause, identifier/LIKE/LIMIT, 2nd-order SQLi, Callable, variant trap
│       ├── PathAndArchiveEdgeCaseService.java # Sibling-prefix bypass, decode-after-check, Zip Bomb, upload validation
│       ├── SsrfAndTlsEdgeCaseService.java   # Naive SSRF blocklist, DNS rebind/redirects, dual TLS bypass, backslash redirect
│       ├── XmlDeserExecEdgeCaseService.java # FSP-only XXE, XMLReader/Schema, XMLDecoder, deser denylist/proxy, arg inj, JNDI
│       ├── CryptoAuthConcurrencyService.java # Timing, SHA-256/seed, fallback secret, IDOR, CSRF/HPP, BeanUtils, TOCTOU, fail-open, ReDoS
│       ├── OutputAndHeaderEdgeCaseRenderer.java # 6-context XSS, CSV formula, partial CRLF, Servlet 2.5 cookie/session, JSON/log leak
│       └── AviatorCalibrationControls.java  # 6 intentionally safe lookalikes for false-positive calibration
├── test/
│   └── aviatordemo/
│       └── EdgeCaseVerificationRunner.java  # Pure-JDK PoV & calibration verification runner (outside src/java)
├── web/                      # JSP views, static HTML/CSS/JS/images, and WEB-INF configuration
│   └── WEB-INF/
│       ├── web.xml           # Servlet mappings (aviatordemo servlets are NOT mapped here)
│       └── struts-config.xml # Struts 1.2 action/form mappings
├── lib/                      # Bundled J2EE / Servlet 2.5 and Struts helper JARs
├── nbproject/                # NetBeans Ant build configuration (javac.source/target=1.5)
├── build.xml                 # Ant build entry point
├── FashionBotique.slnx       # Visual Studio solution file
├── REMEDIATION_TESTING.md    # Detailed Fortify scan, FoD release, and fcli remediation notes
└── README.md
```

---

## Technology Stack & Constraints

- **Language Target:** Java 1.5 (`javac.source=1.5`, `javac.target=1.5` in `nbproject/project.properties`)
- **Web Tier:** J2EE 1.5 / Servlet 2.5 (`lib/j2ee.jar` — note `javax.servlet.http.Cookie` does not provide `setHttpOnly`)
- **Framework:** Apache Struts 1.2 (`web/WEB-INF/struts-config.xml`) + JSP
- **Build / Solution Files:** NetBeans Ant (`build.xml`) and Visual Studio (`FashionBotique.slnx`)
- **Dependencies:** No Maven/Gradle build; `src/java/aviatordemo/` relies solely on JDK 1.5 standard library APIs and `lib/j2ee.jar`.

---

## Vulnerability Suites

### 1. Legacy Baseline Application
The mapped Struts actions, servlets, and `DataBaseManager` represent the original FashionBotique baseline, including concatenated SQL statements across login, signup, profile, product, cart, and admin delete flows, unclosed JDBC resources, and a Swing `JOptionPane` call inside `DeleteProd`.

### 2. Basic Aviator Suite (`AviatorDemoServlet`)
Three isolated files in `src/java/aviatordemo/` covering 7 single-sink scenarios:
- `sql` — SQL injection (`DemoInput` -> `Statement.executeQuery`)
- `xss` — Reflected XSS
- `path` — Path manipulation (`FileInputStream`)
- `redirect` — Open redirect
- `log` — Log injection (`java.util.logging.Logger`)
- `header` — HTTP response splitting
- `xml` — XXE / XML entity expansion (`DocumentBuilderFactory`)

### 3. Complex Aviator Suite (`AviatorComplexDemoServlet`)
Seven isolated files in `src/java/aviatordemo/` covering **14 multi-file, inter-procedural scenarios** designed to test structural and multi-line remediations rather than simple regex/template replacements:
- `dynamic-sql` — Dynamic `StringBuffer` SQL with optional `WHERE`, `LIKE`, and `ORDER BY` column/direction (CWE-89)
- `ssrf` — Cross-file URL builder into `HttpURLConnection` with redirects enabled (CWE-918)
- `cmd` — Multi-step command assembly passed to `Runtime.exec(new String[]{"sh", "-c", ...})` (CWE-78)
- `zip-slip` — `ZipInputStream` extraction without canonical boundary check (CWE-22)
- `path-partial` — Bypassable single-pass `replace("../", "")` sanitizer before file write (CWE-22)
- `deserialize` — Hex decode into unrestricted `ObjectInputStream.readObject()` (CWE-502)
- `ldap` — Multi-attribute concatenated LDAP search filter (CWE-90)
- `xpath` — Concatenated XPath predicate on unhardened `DocumentBuilderFactory` (CWE-643 / CWE-611)
- `sax-xslt` — Unhardened `SAXParserFactory` and `TransformerFactory` in the same class (CWE-611 / CWE-91)
- `crypto` — `AES/ECB`, hardcoded key, static zero IV in `AES/CBC`, unsalted `MD5`, and `java.util.Random` (CWE-327 / CWE-321 / CWE-329 / CWE-330 / CWE-798)
- `xss-context` — Same tainted input rendered into HTML body, HTML attribute, and `<script>` string literal (CWE-79)
- `redirect-bypass` — Flawed `startsWith("/") || indexOf(...)` redirect check (CWE-601)
- `reflection` — Unrestricted `Class.forName(...).newInstance()` (CWE-470)
- `session-cookie-info` — Trust boundary violation, session fixation, missing `setSecure(true)` cookie flag, `printStackTrace` response leak, and hardcoded `DriverManager` credentials (CWE-501 / CWE-384 / CWE-614 / CWE-209 / CWE-798)

### 4. Edge-Case & Remediation-Trap Suite (`AviatorEdgeCaseServlet`)
Nine isolated files in `src/java/aviatordemo/` covering **30+ targeted scenarios** plus **6 safe calibration controls** engineered around failure modes that automated SAST remediation tools and LLMs routinely get wrong (incomplete fixes, bypasses, semantic misunderstandings, and Java 1.5 / Servlet 2.5 compile traps):
- **SQL edge cases (`SqlEdgeCasesService`)** — Dynamic `IN (...)`, dynamic table/`LIKE`/`LIMIT`/`OFFSET`, second-order SQLi, dynamic `CallableStatement`, and helper+inline sibling variant trap (CWE-89)
- **Path, archive & upload (`PathAndArchiveEdgeCaseService`)** — Sibling-prefix `startsWith` bug, validate-before-`URLDecoder.decode`, Zip Bomb inside path-safe extraction, and MIME/suffix upload bypass (CWE-22 / CWE-23 / CWE-409 / CWE-434)
- **SSRF, TLS & redirect (`SsrfAndTlsEdgeCaseService`)** — Naive host blocklist, DNS rebinding TOCTOU + unvalidated manual redirects, dual `TrustManager`+`HostnameVerifier` bypass, and `/\evil.com` redirect bypass (CWE-918 / CWE-295 / CWE-297 / CWE-601)
- **XML, deserialization, exec & JNDI (`XmlDeserExecEdgeCaseService`)** — `FEATURE_SECURE_PROCESSING`-only XXE, `XMLReaderFactory`/`SchemaFactory`/`Validator`, `XMLDecoder` RCE, `ObjectInputStream` denylist + missing `resolveProxyClass()`, `ProcessBuilder` argument injection, and partial `ldap://` JNDI filter (CWE-611 / CWE-502 / CWE-88 / CWE-78 / CWE-74)
- **Crypto, authZ, concurrency & framework (`CryptoAuthConcurrencyService`)** — Non-constant-time token check, unsalted SHA-256 + seeded `SecureRandom`, hardcoded env fallback secret + unauthenticated CBC, IDOR (auth vs. authZ), CSRF + HPP, Commons `BeanUtils.populate` mass assignment, TOCTOU wallet race condition, fail-open `catch -> true`, and ReDoS (CWE-208 / CWE-916 / CWE-337 / CWE-1188 / CWE-639 / CWE-352 / CWE-235 / CWE-915 / CWE-362 / CWE-636 / CWE-1333)
- **Output, headers & Servlet 2.5 traps (`OutputAndHeaderEdgeCaseRenderer`)** — 6-context XSS, CSV formula injection, LF-only CRLF strip + Servlet 2.5 `Cookie`/`HttpSession` API traps, and JSON `e.getMessage()` + secret logging (CWE-79 / CWE-1236 / CWE-113 / CWE-614 / CWE-384 / CWE-209 / CWE-532)
- **Calibration controls (`AviatorCalibrationControls`)** — 6 intentionally safe lookalikes (`control-*`) to measure false-positive suppression accuracy.

See [REMEDIATION_TESTING.md](REMEDIATION_TESTING.md) for the full bypass matrix, expected Java 1.5 remediations, and tri-axis evaluation rubric.

---

## Quick Verification & Fortify Scanning

### Compile and run the pure-JDK verification harness
Using JDK 8+ (for example, OpenJDK 21):

```bash
TMP_OUT=$(mktemp -d)
javac --release 8 -cp 'lib/*' -d "$TMP_OUT" src/java/aviatordemo/*.java test/aviatordemo/*.java
java -cp "$TMP_OUT:lib/*" aviatordemo.EdgeCaseVerificationRunner
rm -rf "$TMP_OUT"
```

### Local Fortify SAST scan (PowerShell)
```powershell
$scanDir = Join-Path $env:TEMP ("FashionBotique-scan-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $scanDir | Out-Null
$rootOption = "-Dcom.fortify.sca.ProjectRoot=$scanDir\fortify"
sourceanalyzer $rootOption -b fashion-demo -cp 'lib\*' 'src\java\**\*.java'
sourceanalyzer $rootOption -b fashion-demo -scan -f "$scanDir\fashion-demo.fpr"
```

---

## Fortify Aviator Auto-Remediation Workflow

See [REMEDIATION_TESTING.md](REMEDIATION_TESTING.md) for full details on:
- Previewing and applying remediations with `fcli fod aviator apply-remediations`
- The parent-directory `--source-dir` requirement for releases whose stored paths are prefixed with `FashionBotique/`
- IDE plugin source-root limitations
- Verified baseline trial counts and diagnostics

> **Testing Tip:** Always run `apply-remediations` inside a **disposable Git worktree or copy** based on your current snapshot. Do **not** reset to the legacy `remediation-baseline` tag unless you intend to remove `aviatordemo/` and newer documentation.
