# Central Scenario Register

This is the authoritative human-readable index for the **157 new vulnerability scenario groups**. Detailed flows, wrong-fix traps, secure invariants, and completion gates are in the linked plan for each section. Plan 08 separately defines 30 tool cases and is not included in the 157 count.

All implementation, translation, detection, audit, remediation, application, build, security, functionality, calibration, and closeout states start as **`UNTESTED`**. Priority indicates implementation value, not severity. Signal indicates expected visibility to conventional SAST: **S1** direct/config pattern, **S2** framework/cross-tier/multi-step dependence, **S3** primarily reasoning/business behavior. None guarantees an Aviator remediation.

## Plan 02 — Injection and data flow (24)

Detailed requirements: [02-injection-and-dataflow.md](02-injection-and-dataflow.md)

| ID | Scenario title | Priority | Signal | Module |
|---|---|---:|---:|---|
| INJ-001 | Concatenated SQL passed to `prepareStatement` | P0 | S1 | Legacy core |
| INJ-002 | Batch and sibling JDBC execution overloads | P0 | S1 | Legacy core |
| INJ-003 | Header and cookie sources into SQL | P0 | S1 | Legacy core |
| INJ-004 | Persisted queue value consumed by worker SQL | P1 | S2 | JDK 25 |
| INJ-005 | HQL, JPQL, native query, and dynamic identifiers | P1 | S2 | JPA optional |
| INJ-006 | Mongo server-side JavaScript / `$where` | P1 | S2 | Mongo optional |
| INJ-007 | Mongo operator and dotted-key injection | P1 | S2 | Mongo optional |
| INJ-008 | LDAP distinguished-name injection | P0 | S1 | Legacy core |
| INJ-009 | Precompiled `XPathExpression` injection | P0 | S1 | JDK core |
| INJ-010 | `ScriptEngine.eval` code injection | P0 | S1 | JDK core |
| INJ-011 | Stored `CompiledScript` execution | P1 | S2 | JDK 25 |
| INJ-012 | `ELProcessor` expression injection | P1 | S2 | EL optional |
| INJ-013 | `ExpressionFactory` value/method expression injection | P1 | S2 | EL optional |
| INJ-014 | SpEL with full evaluation context | P1 | S2 | Spring optional |
| INJ-015 | OGNL forced/double evaluation | P2 | S2 | Struts 2 optional |
| INJ-016 | User-authored server-side template | P1 | S2 | Template optional |
| INJ-017 | Reflective method and constructor invocation | P0 | S1 | JDK core |
| INJ-018 | Remote/user-path `URLClassLoader` plugin | P1 | S2 | JDK 25 |
| INJ-019 | Dynamic `RequestDispatcher` forward/include | P0 | S1 | Servlet legacy |
| INJ-020 | JavaMail header and recipient injection | P1 | S2 | Mail optional |
| INJ-021 | Hand-built JSON injection | P0 | S1 | JDK core |
| INJ-022 | Hand-built XML injection | P0 | S1 | JDK core |
| INJ-023 | Parameterized logging and MDC forging | P0 | S1 | JDK core |
| INJ-024 | Stored rule evaluated by privileged worker | P1 | S2 | JDK 25 / EL optional |

## Plan 03 — Web, browser, HTTP, and configuration (26)

Detailed requirements: [03-web-client-and-configuration.md](03-web-client-and-configuration.md)

| ID | Scenario title | Priority | Signal | Module |
|---|---|---:|---:|---|
| WEB-001 | JSP scriptlet reflected XSS in body/attribute | P0 | S1 | JSP fixture |
| WEB-002 | Persistent XSS through `bean:write filter=false` | P0 | S1 | JSP fixture |
| WEB-003 | `c:out escapeXml=false` and direct EL output | P0 | S1 | JSP fixture |
| WEB-004 | JSP EL in JavaScript/event/CSS/URL contexts | P0 | S1 | JSP fixture |
| WEB-005 | Rich-text sanitizer mutation XSS | P1 | S2 | JSP/sanitizer optional |
| WEB-006 | `location.hash` to `innerHTML` | P0 | S1 | JavaScript fixture |
| WEB-007 | `location.search` to `document.write` | P0 | S1 | JavaScript fixture |
| WEB-008 | Untrusted `postMessage` to DOM | P0 | S1 | JavaScript fixture |
| WEB-009 | Persistent storage to `outerHTML`/`srcdoc` | P0 | S1 | JavaScript fixture |
| WEB-010 | `eval` and `new Function` | P0 | S1 | JavaScript fixture |
| WEB-011 | String timers and implicit evaluation | P0 | S1 | JavaScript fixture |
| WEB-012 | Dynamic event attributes and `javascript:` URLs | P0 | S1 | JavaScript fixture |
| WEB-013 | DOM-based open redirect siblings | P0 | S1 | JavaScript fixture |
| WEB-014 | JSONP callback injection | P0 | S1 | Servlet/JavaScript |
| WEB-015 | JSON MIME sniffing and active upload rendering | P0 | S1 | Servlet fixture |
| WEB-016 | `Content-Disposition` filename injection | P0 | S1 | Servlet fixture |
| WEB-017 | Credentialed CORS origin reflection | P0 | S1 | Servlet fixture |
| WEB-018 | CORS null/suffix/preflight bypasses | P1 | S2 | Servlet fixture |
| WEB-019 | `Refresh` and `Location` redirect siblings | P0 | S1 | Servlet fixture |
| WEB-020 | Dynamic JSP include/forward | P0 | S1 | JSP fixture |
| WEB-021 | Unsafe/report-only CSP and framing | P1 | S2 | Web configuration |
| WEB-022 | Missing HTTPS transport and HSTS policy | P1 | S2 | Web configuration |
| WEB-023 | Sensitive caching and referrer leakage | P0 | S1 | Servlet/JSP fixture |
| WEB-024 | SameSite/Domain/Secure and URL-session leakage | P0 | S1 | Servlet 2.5 fixture |
| WEB-025 | HTTP method and override tampering | P0 | S1 | Servlet fixture |
| WEB-026 | Missing access constraints and detailed error pages | P1 | S2 | Web descriptor/JSP |

## Plan 04 — Identity, authorization, and workflows (32)

Detailed requirements: [04-identity-access-and-business-logic.md](04-identity-access-and-business-logic.md)

| ID | Scenario title | Priority | Signal | Module |
|---|---|---:|---:|---|
| AUTH-001 | Login/recovery account enumeration by response | P0 | S1 | Identity core |
| AUTH-002 | Missing-user password verification timing gap | P1 | S3 | Identity core |
| AUTH-003 | Spoofable proxy/client IP throttling | P0 | S1 | Identity core |
| AUTH-004 | Distributed throttling and account-lockout DoS | P1 | S3 | Identity core |
| AUTH-005 | Host/forwarded-header reset-link poisoning | P0 | S1 | Identity core |
| AUTH-006 | Reset-token replay and expiry | P0 | S1 | Identity core |
| AUTH-007 | Reset token not bound to user/purpose | P0 | S1 | Identity core |
| AUTH-008 | Recovery work-factor/timing enumeration | P1 | S3 | Identity core |
| AUTH-009 | Sessions survive password reset/recovery | P0 | S1 | Identity core |
| AUTH-010 | Remember-me token replay and revocation | P1 | S2 | Identity core |
| AUTH-011 | Logout clears attribute without invalidation | P0 | S1 | Identity core |
| AUTH-012 | Privilege change without session rotation | P0 | S1 | Identity core |
| AUTH-013 | MFA code not bound to principal/session/action | P1 | S2 | Identity core |
| AUTH-014 | MFA brute force, expiry, and supersession | P1 | S2 | Identity core |
| AUTH-015 | Backup-code replay and recovery invalidation | P1 | S2 | Identity core |
| AUTH-016 | Unsigned JWT and untrusted algorithm selection | P1 | S2 | JWT optional |
| AUTH-017 | JWT HMAC/RSA key confusion | P1 | S2 | JWT optional |
| AUTH-018 | JWT `kid` path/query/resource injection | P1 | S2 | JWT optional |
| AUTH-019 | JWT `jku`/`x5u` remote-key SSRF | P1 | S2 | JWT optional |
| AUTH-020 | Missing/wrong JWT claims and types | P1 | S2 | JWT optional |
| AUTH-021 | JWT revocation and URL bearer leakage | P1 | S2 | JWT optional |
| AUTH-022 | OAuth/OIDC state, nonce, and PKCE binding | P2 | S3 | OIDC optional |
| AUTH-023 | OAuth redirect matching and code replay | P2 | S3 | OAuth optional |
| AUTH-024 | SAML signature, conditions, and replay | P2 | S3 | SAML optional |
| AUTHZ-025 | Nested tenant/parent-child IDOR | P0 | S1 | Authorization core |
| AUTHZ-026 | Bulk operation partial authorization | P1 | S2 | Authorization core |
| AUTHZ-027 | Request-derived roles and fail-open permissions | P0 | S1 | Authorization core |
| BIZ-028 | Client price/quantity trust and overflow | P1 | S3 | Commerce core |
| BIZ-029 | Inventory oversell and coupon race | P1 | S3 | Commerce core |
| BIZ-030 | Payment callback substitution and replay | P1 | S3 | Commerce core |
| BIZ-031 | Order transition skipping and double refund | P1 | S3 | Commerce core |
| BIZ-032 | Idempotency scope and unbounded batch work | P1 | S3 | Commerce core |

## Plan 05 — File, XML, SSRF, and deserialization (32)

Detailed requirements: [05-file-xml-ssrf-and-deserialization.md](05-file-xml-ssrf-and-deserialization.md)

| ID | Scenario title | Priority | Signal | Module |
|---|---|---:|---:|---|
| XML-001 | StAX partial DTD/entity hardening | P0 | S1 | JDK core |
| XML-002 | Delegating resolver and fail-open settings | P0 | S1 | JDK core |
| XML-003 | JAXB raw-stream parser delegation | P1 | S2 | JAXB optional |
| XML-004 | Unhardened `SAXSource` reader chain | P0 | S1 | JDK core |
| XML-005 | XPath `InputSource` internal parsing | P0 | S1 | JDK core |
| XML-006 | XInclude without DTD | P0 | S1 | JDK core |
| XML-007 | XSLT external stylesheets/documents/extensions | P1 | S2 | JDK core |
| XML-008 | Schema import/include/redefine resolution | P0 | S1 | JDK core |
| XML-009 | Unsupported security feature fail-open | P0 | S1 | JDK core |
| XML-010 | Entity expansion and XML resource limits | P1 | S2 | JDK 25 |
| DESER-011 | Serialization allowlist without default rejection | P0 | S1 | JDK 25 |
| DESER-012 | Filter installed after first read/wrong stream | P0 | S1 | JDK 25 |
| DESER-013 | Missing graph/array/byte/reference limits | P0 | S1 | JDK 25 |
| DESER-014 | Local filter overwrites global policy | P1 | S2 | JDK 25 isolated JVM |
| DESER-015 | `readUnshared` and sibling read paths | P0 | S1 | JDK 25 |
| DESER-016 | Jackson default typing/permissive polymorphism | P1 | S2 | Jackson optional |
| DESER-017 | SnakeYAML arbitrary type construction | P1 | S2 | YAML optional |
| DESER-018 | XStream broad/no type permissions | P1 | S2 | XStream optional |
| DESER-019 | Signature verification after deserialization | P1 | S2 | JDK 25 |
| PATH-020 | NIO relative normalization and root confusion | P0 | S1 | JDK 25 |
| PATH-021 | Windows drive/UNC/ADS/trailing/case variants | P1 | S2 | JDK 25 OS matrix |
| PATH-022 | Symlink escape within allowed root | P0 | S1 | JDK 25 |
| PATH-023 | Canonical-check-to-file-use race | P1 | S2 | JDK 25 |
| PATH-024 | Temporary-file race and permissions | P0 | S1 | JDK 25 |
| PATH-025 | Arbitrary overwrite and recursive deletion | P0 | S1 | JDK 25 |
| PATH-026 | Archive absolute/drive/backslash/control paths | P0 | S1 | JDK core |
| PATH-027 | Archive links/duplicates/nesting/quota bypass | P1 | S2 | JDK 25 |
| PATH-028 | Image polyglot and decompression bomb | P1 | S2 | JDK 25 |
| SSRF-029 | `HttpClient` redirect target bypass | P0 | S1 | JDK 25 |
| SSRF-030 | URL confusion, multi-address DNS, and rebinding | P1 | S2 | JDK 25 |
| SSRF-031 | JDBC URL/driver/property injection | P1 | S2 | JDBC test double |
| SSRF-032 | Missing outbound deadlines and response bounds | P0 | S1 | JDK 25 |

## Plan 06 — Cryptography, privacy, and availability (25)

Detailed requirements: [06-crypto-privacy-and-availability.md](06-crypto-privacy-and-availability.md)

| ID | Scenario title | Priority | Signal | Module |
|---|---|---:|---:|---|
| CRY-001 | DES, 3DES, RC4, and `NullCipher` siblings | P0 | S1 | JDK core |
| CRY-002 | RSA PKCS#1 v1.5 encryption | P0 | S1 | JDK core |
| CRY-003 | OAEP digest/MGF/label mismatch | P1 | S2 | JDK 25 |
| CRY-004 | Weak RSA/DH/DSA key parameters | P0 | S1 | JDK core |
| CRY-005 | MD5/SHA-1 signature algorithms | P0 | S1 | JDK core |
| CRY-006 | PBEWithMD5AndDES static salt/low iterations | P0 | S1 | JDK core |
| CRY-007 | PBKDF2/password KDF cost and salt failures | P0 | S1 | JDK 25 |
| CRY-008 | AES-GCM nonce reuse | P0 | S1 | JDK 25 |
| CRY-009 | GCM truncated tag and missing AAD | P1 | S2 | JDK 25 |
| CRY-010 | CBC padding oracle and decrypt-before-MAC | P1 | S3 | JDK 25 |
| CRY-011 | Direct password bytes as key and key/IV reuse | P0 | S1 | JDK core |
| CRY-012 | Obsolete TLS protocols and weak cipher suites | P0 | S1 | JDK core |
| CRY-013 | Synthetic secrets in properties/XML/JSP/config | P0 | S1 | Multi-file configuration |
| CRY-014 | Predictable session IDs versus safe non-security RNG | P0 | S1 | JDK core |
| PRIV-015 | Secrets in query strings and generated URLs | P0 | S1 | Servlet fixture |
| PRIV-016 | Secrets in browser storage/hidden fields/cache | P0 | S1 | Servlet/browser fixture |
| PRIV-017 | Incomplete log/exception/MDC masking | P0 | S1 | JDK core |
| PRIV-018 | Excessive API response fields | P1 | S2 | JDK 25 |
| PRIV-019 | Missing security audit events or credential logging | P1 | S2 | JDK 25 |
| DOS-020 | User-compiled/catastrophic regular expressions | P0 | S1 | JDK core |
| DOS-021 | Unbounded request/multipart/decompressed streams | P0 | S1 | JDK core |
| DOS-022 | Unbounded threads, queues, and waits | P1 | S2 | JDK 25 |
| DOS-023 | Overflow/negative sizes before allocation | P0 | S1 | JDK core |
| DOS-024 | Unlimited pagination and in-memory exports | P1 | S2 | JDK 25 |
| DOS-025 | Unbounded attacker-keyed caches/session state | P1 | S2 | JDK 25 |

## Plan 07 — Optional polyglot and supply chain (18)

Detailed requirements: [07-polyglot-and-supply-chain.md](07-polyglot-and-supply-chain.md)

| ID | Scenario title | Priority | Signal | Module |
|---|---|---:|---:|---|
| CICD-001 | GitHub event data interpolated into shell | P2 | S1 | Inactive workflow fixture |
| CICD-002 | Privileged `pull_request_target` runs PR code | P2 | S1 | Inactive workflow fixture |
| CICD-003 | Broad workflow permissions and unpinned actions | P2 | S1 | Inactive workflow fixture |
| CICD-004 | Untrusted artifact/cache execution | P2 | S2 | Inactive workflow fixture |
| CONT-005 | Insecure Dockerfile base/user/secrets/install | P2 | S1 | Container fixture |
| IAC-006 | Privileged Kubernetes workload and hostPath | P2 | S1 | Kubernetes fixture |
| IAC-007 | Public Terraform storage/network and weak policy | P2 | S1 | Terraform fixture |
| JS-008 | Node prototype pollution and Mongo operators | P2 | S1 | Node fixture |
| JS-009 | Node shell and dynamic code execution | P2 | S1 | Node fixture |
| JS-010 | Node path traversal and SSRF redirects | P2 | S1 | Node fixture |
| JS-011 | Node JWT algorithm/claims and CORS/header policy | P2 | S2 | Node fixture |
| PY-012 | Python pickle and unsafe YAML loading | P2 | S1 | Python fixture |
| PY-013 | Python shell execution and Flask debug | P2 | S1 | Python fixture |
| PY-014 | Jinja, SQL, and requests SSRF siblings | P2 | S1 | Python fixture |
| GO-015 | Go command, SQL, and path siblings | P2 | S1 | Go fixture |
| GO-016 | Go SSRF, TLS skip-verify, and JWT confusion | P2 | S2 | Go fixture |
| GO-017 | Go trusted HTML and unbounded goroutines | P2 | S2 | Go fixture |
| CONF-018 | Registry tokens and permissive JSON/YAML config | P2 | S1 | Configuration fixture |

## Tool validation cases

The 30 `TOOL-001`–`TOOL-030` cases are indexed and specified in [08-aviator-application-and-validation.md](08-aviator-application-and-validation.md). They exercise application mechanics and evidence handling rather than adding vulnerability scenario groups.
