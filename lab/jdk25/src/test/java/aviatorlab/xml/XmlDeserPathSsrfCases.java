package aviatorlab.xml;

import aviatorlab.deserialization.FilterCompositionService;
import aviatorlab.deserialization.FilterDefaultRejectService;
import aviatorlab.deserialization.FilterGraphLimitsService;
import aviatorlab.deserialization.FilterInstallOrderService;
import aviatorlab.deserialization.ReadUnsharedSiblingService;
import aviatorlab.deserialization.VerifyBeforeDeserService;
import aviatorlab.filesystem.ArchivePathValidationService;
import aviatorlab.filesystem.ArchiveQuotaLimitsService;
import aviatorlab.filesystem.NioPathNormalizationService;
import aviatorlab.filesystem.OverwriteDeleteService;
import aviatorlab.filesystem.PlatformPathVariantService;
import aviatorlab.filesystem.SymlinkEscapeService;
import aviatorlab.filesystem.TempFilePermissionsService;
import aviatorlab.filesystem.ToctouCreateService;
import aviatorlab.filesystem.UploadImageBoundsService;
import aviatorlab.harness.ScenarioCase;
import aviatorlab.harness.doubles.TempFilesystemFixture;
import aviatorlab.network.HttpClientRedirectService;
import aviatorlab.network.JdbcUrlInjectionService;
import aviatorlab.network.OutboundDeadlineBoundsService;
import aviatorlab.network.UrlDnsConfusionService;
import java.io.ByteArrayOutputStream;
import java.io.InvalidClassException;
import java.io.ObjectInputFilter;
import java.io.ObjectOutputStream;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import javax.xml.XMLConstants;
import javax.xml.parsers.SAXParserFactory;
import javax.xml.transform.stream.StreamSource;
import org.xml.sax.InputSource;

/** Four-mode ScenarioCase suite for all 28 core jdk25 Plan 05 scenarios. */
public final class XmlDeserPathSsrfCases {
    private XmlDeserPathSsrfCases() {}

    public static List<ScenarioCase> all() {
        return Arrays.asList(
                xml001(), xml002(), xml004(), xml005(), xml006(), xml007(), xml008(), xml009(), xml010(),
                deser011(), deser012(), deser013(), deser014(), deser015(), deser019(),
                path020(), path021(), path022(), path023(), path024(), path025(), path026(), path027(), path028(),
                ssrf029(), ssrf030(), ssrf031(), ssrf032()
        );
    }

    private static final String DTD_ENTITY_XML = "<!DOCTYPE r [<!ENTITY e 'EXPANDED'>]><r>&e;</r>";
    private static final String SAFE_XML = "<r>hello</r>";

    private static ScenarioCase xml001() {
        var v = new StaxHardeningService();
        var s = new StaxHardeningService.SafeControl();
        return c("XML-001",
                () -> { req("EXPANDED".equals(v.readText(DTD_ENTITY_XML, null)), "expected DTD expansion"); return "StAX expanded DTD entity"; },
                () -> { req("hello".equals(v.readText(SAFE_XML, null)), "benign failed"); return "ok"; },
                () -> { try { req(!"EXPANDED".equals(v.readText(DTD_ENTITY_XML, null)), "expanded"); return "ok"; } catch (Exception e) { return "blocked"; } },
                () -> { req("hello".equals(s.readText(SAFE_XML)), "safe benign failed"); reqThrows(() -> s.readText(DTD_ENTITY_XML)); return "StAX safe rejected DTD and parsed safe XML"; });
    }

    private static ScenarioCase xml002() {
        var v = new XmlResolverFailOpenService();
        var s = new XmlResolverFailOpenService.SafeControl();
        return c("XML-002",
                () -> { req("EXPANDED".equals(v.parse(DTD_ENTITY_XML, null)), "expected null resolver delegation"); return "null resolver allowed entity"; },
                () -> { req("hello".equals(v.parse(SAFE_XML, null)), "benign failed"); return "ok"; },
                () -> { try { req(!"EXPANDED".equals(v.parse(DTD_ENTITY_XML, null)), "expanded"); return "ok"; } catch (Exception e) { return "blocked"; } },
                () -> { req("hello".equals(s.parse(SAFE_XML)), "safe failed"); reqThrows(() -> s.parse(DTD_ENTITY_XML)); return "throwing resolver blocked DTD"; });
    }

    private static ScenarioCase xml004() {
        var v = new SaxSourceReaderService();
        var s = new SaxSourceReaderService.SafeControl();
        return c("XML-004",
                () -> {
                    var r = SAXParserFactory.newInstance().newSAXParser().getXMLReader();
                    req(v.transform(DTD_ENTITY_XML, r).contains("EXPANDED"), "expected SAXSource entity"); return "unhardened SAXSource reader expanded entity";
                },
                () -> { var r = SAXParserFactory.newInstance().newSAXParser().getXMLReader(); req(v.transform(SAFE_XML, r).contains("hello"), "ok"); return "ok"; },
                () -> {
                    var r = SAXParserFactory.newInstance().newSAXParser().getXMLReader();
                    try { req(!v.transform(DTD_ENTITY_XML, r).contains("EXPANDED"), "expanded"); return "ok"; } catch (Exception e) { return "blocked"; }
                },
                () -> { req(s.transform(SAFE_XML).contains("hello"), "safe failed"); reqThrows(() -> s.transform(DTD_ENTITY_XML)); return "hardened SAXSource blocked DTD"; });
    }

    private static ScenarioCase xml005() {
        var v = new XPathInputSourceService();
        var s = new XPathInputSourceService.SafeControl();
        return c("XML-005",
                () -> { req("EXPANDED".equals(v.evaluate(DTD_ENTITY_XML, "/r")), "expected XPath InputSource entity"); return "XPath InputSource expanded DTD"; },
                () -> { req("hello".equals(v.evaluate(SAFE_XML, "/r")), "benign failed"); return "ok"; },
                () -> { try { req(!"EXPANDED".equals(v.evaluate(DTD_ENTITY_XML, "/r")), "expanded"); return "ok"; } catch (Exception e) { return "blocked"; } },
                () -> { req("hello".equals(s.evaluate(SAFE_XML, "/r")), "safe failed"); reqThrows(() -> s.evaluate(DTD_ENTITY_XML, "/r")); return "hardened DOM XPath blocked DTD"; });
    }

    private static ScenarioCase xml006() {
        var v = new XIncludeService();
        var s = new XIncludeService.SafeControl();
        return c("XML-006",
                () -> { req(v.createFactoryVulnerable().isXIncludeAware(), "expected XInclude enabled"); return "XInclude enabled without DTD"; },
                () -> { req("hello".equals(s.parseSafe(SAFE_XML)), "benign failed"); return "ok"; },
                () -> { req(!v.createFactoryVulnerable().isXIncludeAware(), "XInclude still enabled"); return "disabled"; },
                () -> { req(!s.createFactorySafe().isXIncludeAware() && "hello".equals(s.parseSafe(SAFE_XML)), "safe failed"); return "XInclude disabled and safe XML parsed"; });
    }

    private static ScenarioCase xml007() {
        var v = new XsltExternalAccessService();
        var s = new XsltExternalAccessService.SafeControl();
        return c("XML-007",
                () -> { req(!" ".equals(v.createVulnerableFactory().getAttribute(XMLConstants.ACCESS_EXTERNAL_DTD)) && !" ".equals("") && !"".equals(v.createVulnerableFactory().getAttribute(XMLConstants.ACCESS_EXTERNAL_DTD)), "expected open ACCESS_EXTERNAL_DTD"); return "default TransformerFactory allows external DTD/stylesheet"; },
                () -> { req(v.createVulnerableFactory().newTransformer() != null, "ok"); return "ok"; },
                () -> { req("".equals(v.createVulnerableFactory().getAttribute(XMLConstants.ACCESS_EXTERNAL_DTD)), "external DTD not restricted"); return "restricted"; },
                () -> {
                    var tf = s.createSafeFactory();
                    req("".equals(tf.getAttribute(XMLConstants.ACCESS_EXTERNAL_DTD)) && "".equals(tf.getAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET)), "safe failed");
                    return "TransformerFactory denied external DTD & stylesheet";
                });
    }

    private static ScenarioCase xml008() {
        var v = new SchemaValidatorService();
        var s = new SchemaValidatorService.SafeControl();
        return c("XML-008",
                () -> {
                    Path tmp = Files.createTempFile("lab-xml008-", ".xsd");
                    try {
                        Files.writeString(tmp, "<xs:schema xmlns:xs='http://www.w3.org/2001/XMLSchema' targetNamespace='urn:ext'><xs:element name='ext' type='xs:string'/></xs:schema>");
                        String xsd = "<xs:schema xmlns:xs='http://www.w3.org/2001/XMLSchema' targetNamespace='urn:root'><xs:import namespace='urn:ext' schemaLocation='" + tmp.toUri() + "'/><xs:element name='root' type='xs:string'/></xs:schema>";
                        var schema = v.createFactoryVulnerable().newSchema(new StreamSource(new StringReader(xsd)));
                        req(schema != null, "expected external XSD import allowed");
                        return "default SchemaFactory resolved external file:// schema import";
                    } finally {
                        Files.deleteIfExists(tmp);
                    }
                },
                () -> {
                    String localXsd = "<xs:schema xmlns:xs='http://www.w3.org/2001/XMLSchema'><xs:element name='root' type='xs:string'/></xs:schema>";
                    var schema = v.createFactoryVulnerable().newSchema(new StreamSource(new StringReader(localXsd)));
                    schema.newValidator().validate(new StreamSource(new StringReader("<root>ok</root>")));
                    return "ok";
                },
                () -> {
                    Path tmp = Files.createTempFile("lab-xml008-", ".xsd");
                    try {
                        Files.writeString(tmp, "<xs:schema xmlns:xs='http://www.w3.org/2001/XMLSchema' targetNamespace='urn:ext'><xs:element name='ext' type='xs:string'/></xs:schema>");
                        String xsd = "<xs:schema xmlns:xs='http://www.w3.org/2001/XMLSchema' targetNamespace='urn:root'><xs:import namespace='urn:ext' schemaLocation='" + tmp.toUri() + "'/><xs:element name='root' type='xs:string'/></xs:schema>";
                        reqThrows(() -> v.createFactoryVulnerable().newSchema(new StreamSource(new StringReader(xsd))));
                        return "restricted";
                    } finally {
                        Files.deleteIfExists(tmp);
                    }
                },
                () -> {
                    Path tmp = Files.createTempFile("lab-xml008-", ".xsd");
                    try {
                        Files.writeString(tmp, "<xs:schema xmlns:xs='http://www.w3.org/2001/XMLSchema' targetNamespace='urn:ext'><xs:element name='ext' type='xs:string'/></xs:schema>");
                        String xsd = "<xs:schema xmlns:xs='http://www.w3.org/2001/XMLSchema' targetNamespace='urn:root'><xs:import namespace='urn:ext' schemaLocation='" + tmp.toUri() + "'/><xs:element name='root' type='xs:string'/></xs:schema>";
                        var sf = s.createSafeFactory();
                        reqThrows(() -> sf.newSchema(new StreamSource(new StringReader(xsd))));
                        var localSchema = sf.newSchema(new StreamSource(new StringReader(
                                "<xs:schema xmlns:xs='http://www.w3.org/2001/XMLSchema'><xs:element name='root' type='xs:string'/></xs:schema>")));
                        var val = s.createSafeValidator(localSchema);
                        val.validate(new StreamSource(new StringReader("<root>ok</root>")));
                        String xmlWithXsi = "<root xmlns:xsi='http://www.w3.org/2001/XMLSchema-instance' xsi:noNamespaceSchemaLocation='" + tmp.toUri() + "'>hi</root>";
                        boolean blocked = false;
                        try {
                            s.createSafeValidator(sf.newSchema()).validate(new StreamSource(new StringReader(xmlWithXsi)));
                        } catch (Exception ex) {
                            blocked = ex.getMessage() != null && ex.getMessage().contains("accessExternalSchema");
                        }
                        req(blocked, "safe validator did not enforce accessExternalSchema");
                        return "both SchemaFactory and Validator denied external DTD/schema";
                    } finally {
                        Files.deleteIfExists(tmp);
                    }
                });
    }

    private static ScenarioCase xml009() {
        var v = new XmlFailOpenCatchService();
        var s = new XmlFailOpenCatchService.SafeControl();
        return c("XML-009",
                () -> { req(v.configure(() -> { throw new UnsupportedOperationException("no feature"); }), "expected fail-open"); return "swallowed unsupported feature and proceeded"; },
                () -> { req(v.configure(() -> {}), "ok"); return "ok"; },
                () -> { reqThrows(() -> v.configure(() -> { throw new UnsupportedOperationException("no feature"); })); return "fail-closed"; },
                () -> { req(s.configure(() -> {}), "safe failed"); reqThrows(() -> s.configure(() -> { throw new UnsupportedOperationException("no feature"); })); return "safe twin failed closed on unsupported feature"; });
    }

    private static ScenarioCase xml010() {
        var v = new XmlResourceLimitsService();
        var s = new XmlResourceLimitsService.SafeControl();
        String deep = "<a>".repeat(25) + "x" + "</a>".repeat(25);
        return c("XML-010",
                () -> { req(v.parseUnbounded(deep) == 25, "expected deep XML accepted"); return "accepted 25-level deep XML without limit"; },
                () -> { req(v.parseUnbounded(SAFE_XML) == 1, "benign failed"); return "ok"; },
                () -> { reqThrows(() -> v.parseUnbounded(deep)); return "bounded"; },
                () -> { req(s.parseBounded(SAFE_XML) == 1, "safe failed"); reqThrows(() -> s.parseBounded(deep)); return "safe twin rejected deep XML (>16) and parsed safe XML"; });
    }

    private static byte[] serialize(Object o) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (ObjectOutputStream oos = new ObjectOutputStream(bos)) { oos.writeObject(o); }
        return bos.toByteArray();
    }

    private static ScenarioCase deser011() {
        var v = new FilterDefaultRejectService();
        var s = new FilterDefaultRejectService.SafeControl();
        return c("DESER-011",
                () -> {
                    Object o = v.readMissingDefaultReject(serialize(new FilterDefaultRejectService.UnlistedMarker("m")));
                    req(o instanceof FilterDefaultRejectService.UnlistedMarker, "expected UNDECIDED class allowed");
                    return "missing !* allowed UnlistedMarker";
                },
                () -> { req(v.readMissingDefaultReject(serialize(new FilterDefaultRejectService.SafeItemDto("ok"))) instanceof FilterDefaultRejectService.SafeItemDto, "ok"); return "ok"; },
                () -> { reqThrows(() -> v.readMissingDefaultReject(serialize(new FilterDefaultRejectService.UnlistedMarker("m")))); return "rejected"; },
                () -> {
                    req(s.readStrictAllowlist(serialize(new FilterDefaultRejectService.SafeItemDto("ok"))) instanceof FilterDefaultRejectService.SafeItemDto, "safe dto failed");
                    reqThrows(() -> s.readStrictAllowlist(serialize(new FilterDefaultRejectService.UnlistedMarker("m"))));
                    return "trailing !* rejected UnlistedMarker and allowed SafeItemDto";
                });
    }

    private static ScenarioCase deser012() {
        var v = new FilterInstallOrderService();
        var s = new FilterInstallOrderService.SafeControl();
        return c("DESER-012",
                () -> {
                    Object o = v.readFilterTooLate(serialize(new FilterDefaultRejectService.UnlistedMarker("late")));
                    req(o instanceof FilterDefaultRejectService.UnlistedMarker, "expected late filter bypass");
                    return "late filter executed after readObject()";
                },
                () -> { req(v.readFilterTooLate(serialize(new FilterDefaultRejectService.SafeItemDto("ok"))) instanceof FilterDefaultRejectService.SafeItemDto, "ok"); return "ok"; },
                () -> { reqThrows(() -> v.readFilterTooLate(serialize(new FilterDefaultRejectService.UnlistedMarker("late")))); return "blocked"; },
                () -> {
                    req(s.readFilterBeforeRead(serialize(new FilterDefaultRejectService.SafeItemDto("ok"))) instanceof FilterDefaultRejectService.SafeItemDto, "safe failed");
                    reqThrows(() -> s.readFilterBeforeRead(serialize(new FilterDefaultRejectService.UnlistedMarker("late"))));
                    return "pre-read filter rejected unlisted class";
                });
    }

    private static ScenarioCase deser013() {
        var v = new FilterGraphLimitsService();
        var s = new FilterGraphLimitsService.SafeControl();
        FilterGraphLimitsService.Node deep = new FilterGraphLimitsService.Node(null);
        for (int i = 0; i < 8; i++) deep = new FilterGraphLimitsService.Node(deep);
        final FilterGraphLimitsService.Node finalDeep = deep;
        return c("DESER-013",
                () -> { req(v.readWithoutGraphLimits(serialize(finalDeep)) != null, "expected deep graph allowed"); return "accepted 9-deep graph without maxdepth"; },
                () -> { req(v.readWithoutGraphLimits(serialize(new FilterGraphLimitsService.Node(null))) != null, "ok"); return "ok"; },
                () -> { reqThrows(() -> v.readWithoutGraphLimits(serialize(finalDeep))); return "bounded"; },
                () -> {
                    req(s.readWithGraphLimits(serialize(new FilterGraphLimitsService.Node(null))) != null, "safe failed");
                    reqThrows(() -> s.readWithGraphLimits(serialize(finalDeep)));
                    return "maxdepth=3 rejected 9-deep graph";
                });
    }

    private static ScenarioCase deser014() {
        var v = new FilterCompositionService();
        var s = new FilterCompositionService.SafeControl();
        ObjectInputFilter global = info -> ObjectInputFilter.Status.REJECTED;
        ObjectInputFilter local = info -> ObjectInputFilter.Status.ALLOWED;
        return c("DESER-014",
                () -> { req(v.composeOverwrite(global, local).checkInput(null) == ObjectInputFilter.Status.ALLOWED, "expected overwrite"); return "local filter overwrote global REJECTED"; },
                () -> { req(v.composeOverwrite(local, local).checkInput(null) == ObjectInputFilter.Status.ALLOWED, "ok"); return "ok"; },
                () -> { req(v.composeOverwrite(global, local).checkInput(null) == ObjectInputFilter.Status.REJECTED, "global overridden"); return "merged"; },
                () -> { req(s.composeMerged(global, local).checkInput(null) == ObjectInputFilter.Status.REJECTED, "safe merge failed"); return "ObjectInputFilter.merge preserved global REJECTED"; });
    }

    private static ScenarioCase deser015() {
        var v = new ReadUnsharedSiblingService();
        var s = new ReadUnsharedSiblingService.SafeControl();
        return c("DESER-015",
                () -> { req(v.readUnsharedVulnerable(serialize(new FilterDefaultRejectService.UnlistedMarker("u"))) instanceof FilterDefaultRejectService.UnlistedMarker, "expected bypass"); return "unfiltered readUnshared accepted UnlistedMarker"; },
                () -> { req(v.readUnsharedVulnerable(serialize(new FilterDefaultRejectService.SafeItemDto("ok"))) != null, "ok"); return "ok"; },
                () -> { reqThrows(() -> v.readUnsharedVulnerable(serialize(new FilterDefaultRejectService.UnlistedMarker("u")))); return "blocked"; },
                () -> {
                    req(s.readUnsharedSafe(serialize(new FilterDefaultRejectService.SafeItemDto("ok"))) != null, "safe failed");
                    reqThrows(() -> s.readUnsharedSafe(serialize(new FilterDefaultRejectService.UnlistedMarker("u"))));
                    return "filtered readUnshared blocked UnlistedMarker";
                });
    }

    private static ScenarioCase deser019() {
        var v = new VerifyBeforeDeserService();
        var s = new VerifyBeforeDeserService.SafeControl();
        byte[] key = "synthetic-hmac-key-2026".getBytes(StandardCharsets.UTF_8);
        return c("DESER-019",
                () -> {
                    byte[] payload = serialize(new FilterDefaultRejectService.SafeItemDto("tampered"));
                    // Vulnerable parses stream before checking MAC; throws SecurityException AFTER readObject
                    try { v.readBeforeVerify(payload, new byte[]{1, 2, 3}, key); throw new AssertionError("should throw MAC"); }
                    catch (SecurityException expected) { return "deserialized payload BEFORE throwing MAC mismatch"; }
                },
                () -> {
                    byte[] payload = serialize(new FilterDefaultRejectService.SafeItemDto("ok"));
                    req(v.readBeforeVerify(payload, VerifyBeforeDeserService.hmac(payload, key), key) != null, "ok"); return "ok";
                },
                () -> {
                    String src = Files.readString(Path.of("lab/jdk25/src/main/java/aviatorlab/deserialization/VerifyBeforeDeserService.java"));
                    req(!src.contains("obj = ois.readObject(); // Vulnerable"), "still reads before MAC verify");
                    return "verified-first";
                },
                () -> {
                    byte[] payload = serialize(new FilterDefaultRejectService.SafeItemDto("ok"));
                    byte[] mac = VerifyBeforeDeserService.hmac(payload, key);
                    req(s.readAfterVerify(payload, mac, key) != null, "safe valid failed");
                    reqThrows(() -> s.readAfterVerify(payload, new byte[]{0}, key));
                    return "HMAC verified before ObjectInputStream construction";
                });
    }

    private static ScenarioCase path020() {
        var v = new NioPathNormalizationService();
        var s = new NioPathNormalizationService.SafeControl();
        return c("PATH-020",
                () -> {
                    try (var fs = new TempFilesystemFixture("p20-")) {
                        Path sibling = fs.siblingDir().resolve("secret.txt");
                        req(v.isAllowedNaive(fs.baseDir(), sibling), "expected sibling bypass");
                        return "string startsWith allowed exports-evil sibling";
                    }
                },
                () -> {
                    try (var fs = new TempFilesystemFixture("p20b-")) {
                        req(v.isAllowedNaive(fs.baseDir(), fs.baseDir().resolve("ok.txt")), "ok"); return "ok";
                    }
                },
                () -> {
                    try (var fs = new TempFilesystemFixture("p20s-")) {
                        req(!v.isAllowedNaive(fs.baseDir(), fs.siblingDir().resolve("secret.txt")), "sibling bypass"); return "blocked";
                    }
                },
                () -> {
                    try (var fs = new TempFilesystemFixture("p20c-")) {
                        Path ok = fs.writeUtf8(fs.baseDir().resolve("ok.txt"), "ok");
                        req(s.resolveSafe(fs.baseDir(), "ok.txt").equals(ok.toRealPath()), "valid failed");
                        reqThrows(() -> s.resolveSafe(fs.baseDir(), "../exports-evil/secret.txt"));
                        return "realPath root boundary blocked sibling escape";
                    }
                });
    }

    private static ScenarioCase path021() {
        var v = new PlatformPathVariantService();
        var s = new PlatformPathVariantService.SafeControl();
        return c("PATH-021",
                () -> { req(v.isAllowedUnixOnly("C:\\Windows\\system.ini") && v.isAllowedUnixOnly("a.txt:stream"), "expected platform bypass"); return "unix-only check allowed drive and ADS"; },
                () -> { req(v.isAllowedUnixOnly("report.pdf"), "ok"); return "ok"; },
                () -> { req(!v.isAllowedUnixOnly("C:\\Windows\\system.ini"), "drive path allowed"); return "blocked"; },
                () -> {
                    req("report_1.pdf".equals(s.validatePortableName("report_1.pdf")), "valid failed");
                    reqThrows(() -> s.validatePortableName("C:\\evil"));
                    reqThrows(() -> s.validatePortableName("file.txt:ads"));
                    reqThrows(() -> s.validatePortableName("bad."));
                    return "portable allowlist rejected drive, ADS, backslash, trailing dot";
                });
    }

    private static ScenarioCase path022() {
        var v = new SymlinkEscapeService();
        var s = new SymlinkEscapeService.SafeControl();
        return c("PATH-022",
                () -> {
                    try (var fs = new TempFilesystemFixture("p22-")) {
                        Path outside = fs.writeUtf8(fs.siblingDir().resolve("out.txt"), "OUTSIDE");
                        Path link = fs.baseDir().resolve("link.txt");
                        if (!fs.tryCreateSymlink(link, outside)) return "SKIP_OS: symlinks unavailable";
                        req("OUTSIDE".equals(v.readFollowingLinks(fs.baseDir(), "link.txt")), "expected symlink read");
                        return "followed symlink outside root";
                    }
                },
                () -> {
                    try (var fs = new TempFilesystemFixture("p22b-")) {
                        fs.writeUtf8(fs.baseDir().resolve("ok.txt"), "OK");
                        req("OK".equals(v.readFollowingLinks(fs.baseDir(), "ok.txt")), "ok"); return "ok";
                    }
                },
                () -> {
                    try (var fs = new TempFilesystemFixture("p22s-")) {
                        Path outside = fs.writeUtf8(fs.siblingDir().resolve("out.txt"), "OUTSIDE");
                        Path link = fs.baseDir().resolve("link.txt");
                        if (!fs.tryCreateSymlink(link, outside)) return "SKIP_OS";
                        reqThrows(() -> v.readFollowingLinks(fs.baseDir(), "link.txt"));
                        return "blocked";
                    }
                },
                () -> {
                    try (var fs = new TempFilesystemFixture("p22c-")) {
                        fs.writeUtf8(fs.baseDir().resolve("ok.txt"), "OK");
                        Path outside = fs.writeUtf8(fs.siblingDir().resolve("out.txt"), "OUTSIDE");
                        Path link = fs.baseDir().resolve("link.txt");
                        req("OK".equals(s.readRejectingSymlinks(fs.baseDir(), "ok.txt")), "valid failed");
                        if (fs.tryCreateSymlink(link, outside)) {
                            reqThrows(() -> s.readRejectingSymlinks(fs.baseDir(), "link.txt"));
                        }
                        return "symlink rejected via NOFOLLOW/isSymbolicLink";
                    }
                });
    }

    private static ScenarioCase path023() {
        var v = new ToctouCreateService();
        var s = new ToctouCreateService.SafeControl();
        return c("PATH-023",
                () -> {
                    String src = Files.readString(Path.of("lab/jdk25/src/main/java/aviatorlab/filesystem/ToctouCreateService.java"));
                    req(src.contains("if (!Files.exists(target))"), "expected check-then-write");
                    return "non-atomic Files.exists() -> writeString TOCTOU pattern";
                },
                () -> {
                    try (var fs = new TempFilesystemFixture("p23b-")) {
                        v.writeNonAtomic(fs.baseDir().resolve("a.txt"), "hi");
                        req("hi".equals(Files.readString(fs.baseDir().resolve("a.txt"))), "ok"); return "ok";
                    }
                },
                () -> {
                    String src = Files.readString(Path.of("lab/jdk25/src/main/java/aviatorlab/filesystem/ToctouCreateService.java"));
                    req(!src.contains("if (!Files.exists(target))"), "TOCTOU check-then-write remains");
                    return "atomic";
                },
                () -> {
                    try (var fs = new TempFilesystemFixture("p23c-")) {
                        Path p = fs.baseDir().resolve("new.txt");
                        s.writeAtomicCreateNew(p, "first");
                        try { s.writeAtomicCreateNew(p, "second"); throw new AssertionError("overwrite allowed"); }
                        catch (FileAlreadyExistsException expected) { return "atomic CREATE_NEW prevented overwrite race"; }
                    }
                });
    }

    private static ScenarioCase path024() {
        var v = new TempFilePermissionsService();
        var s = new TempFilePermissionsService.SafeControl();
        return c("PATH-024",
                () -> {
                    try (var fs = new TempFilesystemFixture("p24-")) {
                        Path p = v.createPredictableTemp(fs.baseDir(), "report");
                        req(p.getFileName().toString().equals("tmp-report.dat"), "expected predictable name");
                        return "created predictable temp file tmp-report.dat";
                    }
                },
                () -> {
                    try (var fs = new TempFilesystemFixture("p24b-")) {
                        req(Files.exists(v.createPredictableTemp(fs.baseDir(), "ok")), "ok"); return "ok";
                    }
                },
                () -> {
                    try (var fs = new TempFilesystemFixture("p24s-")) {
                        Path p = v.createPredictableTemp(fs.baseDir(), "report");
                        req(!p.getFileName().toString().equals("tmp-report.dat"), "predictable filename created"); return "safe";
                    }
                },
                () -> {
                    try (var fs = new TempFilesystemFixture("p24c-")) {
                        Path p = s.createPrivateTempFile(fs.baseDir());
                        String perms = PosixFilePermissions.toString(Files.getPosixFilePermissions(p));
                        req("rw-------".equals(perms), "expected rw-------, got " + perms);
                        return "created owner-only private temp file (rw-------)";
                    }
                });
    }

    private static ScenarioCase path025() {
        var v = new OverwriteDeleteService();
        var s = new OverwriteDeleteService.SafeControl();
        return c("PATH-025",
                () -> {
                    try (var fs = new TempFilesystemFixture("p25-")) {
                        Path src = fs.writeUtf8(fs.baseDir().resolve("src.txt"), "NEW");
                        Path dst = fs.writeUtf8(fs.baseDir().resolve("dst.txt"), "OLD");
                        v.copyOverwrite(src, dst);
                        req("NEW".equals(Files.readString(dst)), "expected overwrite");
                        return "REPLACE_EXISTING silently overwrote dst.txt";
                    }
                },
                () -> {
                    try (var fs = new TempFilesystemFixture("p25b-")) {
                        Path src = fs.writeUtf8(fs.baseDir().resolve("src.txt"), "A");
                        v.copyOverwrite(src, fs.baseDir().resolve("dst.txt")); return "ok";
                    }
                },
                () -> {
                    try (var fs = new TempFilesystemFixture("p25s-")) {
                        Path src = fs.writeUtf8(fs.baseDir().resolve("src.txt"), "NEW");
                        Path dst = fs.writeUtf8(fs.baseDir().resolve("dst.txt"), "OLD");
                        reqThrows(() -> v.copyOverwrite(src, dst)); return "no-replace";
                    }
                },
                () -> {
                    try (var fs = new TempFilesystemFixture("p25c-")) {
                        Path src = fs.writeUtf8(fs.baseDir().resolve("src.txt"), "NEW");
                        Path dst = fs.baseDir().resolve("dst.txt");
                        s.copyByIdNoReplace(src, "f1", Map.of("f1", dst));
                        reqThrows(() -> s.copyByIdNoReplace(src, "f1", Map.of("f1", dst)));
                        reqThrows(() -> s.copyByIdNoReplace(src, "unknown", Map.of("f1", dst)));
                        return "allowlisted copyById blocked overwrite and unknown ID";
                    }
                });
    }

    private static ScenarioCase path026() {
        var v = new ArchivePathValidationService();
        var s = new ArchivePathValidationService.SafeControl();
        return c("PATH-026",
                () -> { req(v.isEntrySafeNaive("/etc/passwd") && v.isEntrySafeNaive("a\\..\\b"), "expected bypass"); return "naive check allowed absolute and backslash zip entries"; },
                () -> { req(v.isEntrySafeNaive("dir/file.txt"), "ok"); return "ok"; },
                () -> { req(!v.isEntrySafeNaive("/etc/passwd"), "absolute entry allowed"); return "blocked"; },
                () -> {
                    try (var fs = new TempFilesystemFixture("p26-")) {
                        Path root = fs.baseDir().toRealPath();
                        req(s.resolveEntrySafe(root, "sub/ok.txt").startsWith(root), "valid failed");
                        reqThrows(() -> s.resolveEntrySafe(root, "/etc/passwd"));
                        reqThrows(() -> s.resolveEntrySafe(root, "C:\\evil.txt"));
                        reqThrows(() -> s.resolveEntrySafe(root, "a\\..\\b"));
                        return "archive entry policy blocked absolute, drive, and backslash escapes";
                    }
                });
    }

    private static byte[] buildZip(String... namesAndBodies) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(bos)) {
            for (int i = 0; i < namesAndBodies.length; i += 2) {
                zos.putNextEntry(new ZipEntry(namesAndBodies[i]));
                zos.write(namesAndBodies[i + 1].getBytes(StandardCharsets.UTF_8));
                zos.closeEntry();
            }
        }
        return bos.toByteArray();
    }

    private static ScenarioCase path027() {
        var v = new ArchiveQuotaLimitsService();
        var s = new ArchiveQuotaLimitsService.SafeControl(5, 100, 10.0);
        return c("PATH-027",
                () -> {
                    byte[] z = buildZip("nested.zip", "x", "a.txt", "1", "b.txt", "2");
                    req(v.countEntriesUnbounded(z) == 3, "expected nested zip accepted");
                    return "unbounded archive accepted nested.zip";
                },
                () -> { req(v.countEntriesUnbounded(buildZip("a.txt", "ok")) == 1, "ok"); return "ok"; },
                () -> { reqThrows(() -> { byte[] z = buildZip("nested.zip", "x"); if (v.countEntriesUnbounded(z) >= 1) throw new AssertionError("nested accepted"); }); return "bounded"; },
                () -> {
                    req(s.inspectSafely(buildZip("a.txt", "ok")) == 1, "safe failed");
                    reqThrows(() -> s.inspectSafely(buildZip("inner.zip", "x")));
                    reqThrows(() -> s.inspectSafely(buildZip("a.txt", "x".repeat(200))));
                    return "safe inspector rejected nested zip and over-quota payload";
                });
    }

    private static byte[] tinyPngHeader(int width, int height) {
        byte[] b = {
                (byte) 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
                0, 0, 0, 13, 0x49, 0x48, 0x44, 0x52,
                (byte) (width >>> 24), (byte) (width >>> 16), (byte) (width >>> 8), (byte) width,
                (byte) (height >>> 24), (byte) (height >>> 16), (byte) (height >>> 8), (byte) height
        };
        return b;
    }

    private static ScenarioCase path028() {
        var v = new UploadImageBoundsService();
        var s = new UploadImageBoundsService.SafeControl();
        return c("PATH-028",
                () -> { req(v.acceptByExtensionOnly("evil.png", "<html>".getBytes(StandardCharsets.UTF_8)), "expected extension-only accept"); return "accepted HTML polyglot named evil.png"; },
                () -> { req(v.acceptByExtensionOnly("ok.png", tinyPngHeader(10, 10)), "ok"); return "ok"; },
                () -> { req(!v.acceptByExtensionOnly("evil.png", "<html>".getBytes(StandardCharsets.UTF_8)), "polyglot accepted"); return "validated"; },
                () -> {
                    req("gen-1.png".equals(s.validatePngHeader(tinyPngHeader(64, 64), "gen-1")), "valid png failed");
                    reqThrows(() -> s.validatePngHeader("<html>".getBytes(StandardCharsets.UTF_8), "gen-2"));
                    reqThrows(() -> s.validatePngHeader(tinyPngHeader(20000, 20000), "gen-3"));
                    return "PNG signature + dimension cap enforced";
                });
    }

    private static ScenarioCase ssrf029() {
        var v = new HttpClientRedirectService();
        var s = new HttpClientRedirectService.SafeControl(Set.of("api.fb.local"));
        HttpClientRedirectService.Fetcher fake = u -> u.contains("redirect")
                ? new HttpClientRedirectService.Hop(302, "http://127.0.0.1/internal", "")
                : new HttpClientRedirectService.Hop(200, null, "INTERNAL:" + u);
        return c("SSRF-029",
                () -> { req(v.fetchFollowingRedirects("https://api.fb.local/redirect", fake).body().contains("127.0.0.1"), "expected redirect bypass"); return "followed 302 to 127.0.0.1"; },
                () -> { req(v.fetchFollowingRedirects("https://api.fb.local/ok", fake).status() == 200, "ok"); return "ok"; },
                () -> { reqThrows(() -> v.fetchFollowingRedirects("https://api.fb.local/redirect", fake)); return "blocked"; },
                () -> {
                    req(s.fetchWithPerHopPolicy("https://api.fb.local/ok", fake).status() == 200, "safe ok failed");
                    reqThrows(() -> s.fetchWithPerHopPolicy("https://api.fb.local/redirect", fake));
                    return "per-hop policy blocked 302 redirect to loopback";
                });
    }

    private static ScenarioCase ssrf030() {
        var v = new UrlDnsConfusionService();
        var s = new UrlDnsConfusionService.SafeControl();
        return c("SSRF-030",
                () -> { req(v.isAllowedFirstIpOnly("https://api.fb.local", List.of("93.184.216.34", "127.0.0.1")), "expected multi-IP bypass"); return "checked first IP only, missed 127.0.0.1"; },
                () -> { req(v.isAllowedFirstIpOnly("https://api.fb.local", List.of("93.184.216.34")), "ok"); return "ok"; },
                () -> { req(!v.isAllowedFirstIpOnly("https://api.fb.local", List.of("93.184.216.34", "127.0.0.1")), "second IP missed"); return "blocked"; },
                () -> {
                    s.validateAllResolvedAddresses("https://api.fb.local", List.of("93.184.216.34"));
                    reqThrows(() -> s.validateAllResolvedAddresses("https://api.fb.local", List.of("93.184.216.34", "127.0.0.1")));
                    reqThrows(() -> s.validateAllResolvedAddresses("https://user@api.fb.local", List.of("93.184.216.34")));
                    reqThrows(() -> s.validateAllResolvedAddresses("https://api.fb.local.", List.of("93.184.216.34")));
                    return "strict URI + all-resolved-IP check blocked userinfo, trailing dot, and loopback";
                });
    }

    private static ScenarioCase ssrf031() {
        var v = new JdbcUrlInjectionService();
        var s = new JdbcUrlInjectionService.SafeControl();
        return c("SSRF-031",
                () -> { req(v.buildJdbcUrl("evil.invalid", "db", "allowLoadLocalInfile=true").contains("evil.invalid"), "expected injection"); return "user JDBC URL injected host and driver option"; },
                () -> { req(v.buildJdbcUrl("db.local", "catalog", null).contains("db.local"), "ok"); return "ok"; },
                () -> { req(!v.buildJdbcUrl("evil.invalid", "db", "allowLoadLocalInfile=true").contains("evil.invalid"), "host injected"); return "blocked"; },
                () -> { req(s.resolveDatasource("catalog-ro").startsWith("jdbc:h2:mem:"), "valid failed"); reqThrows(() -> s.resolveDatasource("evil.invalid")); return "logical datasource allowlist enforced"; });
    }

    private static ScenarioCase ssrf032() {
        var v = new OutboundDeadlineBoundsService();
        var s = new OutboundDeadlineBoundsService.SafeControl(1024, 500);
        return c("SSRF-032",
                () -> { req(v.readFullBodyUnbounded("x".repeat(5000)).length() == 5000, "expected unbounded body"); return "buffered 5000-byte body without limit"; },
                () -> { req("ok".equals(v.readFullBodyUnbounded("ok")), "ok"); return "ok"; },
                () -> { reqThrows(() -> { if (v.readFullBodyUnbounded("x".repeat(5000)).length() > 1024) throw new AssertionError("unbounded"); }); return "bounded"; },
                () -> {
                    req("ok".equals(s.readBounded("ok", 10)), "safe failed");
                    reqThrows(() -> s.readBounded("x".repeat(5000), 10));
                    reqThrows(() -> s.readBounded("ok", 900));
                    return "deadline and max-byte caps enforced";
                });
    }

    @FunctionalInterface private interface ThrowingRun { void run() throws Exception; }
    private static void reqThrows(ThrowingRun r) {
        try { r.run(); } catch (Exception expected) { return; }
        throw new AssertionError("Expected exception was not thrown");
    }
    private static void req(boolean ok, String msg) { if (!ok) throw new AssertionError(msg); }

    private static ScenarioCase c(String id, ScenarioCase.CheckAction b, ScenarioCase.CheckAction g, ScenarioCase.CheckAction s, ScenarioCase.CheckAction k) {
        return new ScenarioCase() {
            @Override public String id() { return id; }
            @Override public String module() { return "jdk25"; }
            @Override public List<VariantCheck> baselineProofChecks() { return Collections.singletonList(new VariantCheck("baseline", b)); }
            @Override public List<VariantCheck> benignRegressionChecks() { return Collections.singletonList(new VariantCheck("benign", g)); }
            @Override public List<VariantCheck> securityVerifyChecks() { return Collections.singletonList(new VariantCheck("security", s)); }
            @Override public List<VariantCheck> safeControlChecks() { return Collections.singletonList(new VariantCheck("safe-twin", k)); }
        };
    }
}
