# Optional Framework Modules (Disabled by Default)

This directory hosts optional framework-specific vulnerability packs added by Plans 02, 04, and 05:
- JPA / Hibernate (INJ-005)
- MongoDB Java Driver (INJ-006, INJ-007)
- Jakarta EL (INJ-012, INJ-013)
- Spring SpEL (INJ-014)
- Struts 2 / OGNL (INJ-015)
- FreeMarker / Velocity (INJ-016)
- JavaMail (INJ-020)
- JWT / OIDC / SAML (AUTH-016–AUTH-024)
- JAXB / Jackson / SnakeYAML / XStream (XML-003, DESER-016–DESER-018)

Enable with `mvn -f lab/pom.xml -Pframeworks` once a submodule is added. When disabled, `lab/manifests/frameworks.scan.json` records an explicit `skipReason` rather than silently omitting files.
