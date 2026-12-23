package aviatordemo;

import java.beans.XMLDecoder;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InvalidClassException;
import java.io.ObjectInputStream;
import java.io.ObjectStreamClass;
import java.io.StringReader;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import javax.naming.InitialContext;
import javax.naming.NamingException;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.transform.stream.StreamSource;
import javax.xml.validation.Schema;
import javax.xml.validation.SchemaFactory;
import javax.xml.validation.Validator;
import org.w3c.dom.Document;
import org.xml.sax.Attributes;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;
import org.xml.sax.XMLReader;
import org.xml.sax.helpers.DefaultHandler;
import org.xml.sax.helpers.XMLReaderFactory;

/**
 * Intentionally vulnerable XML, deserialization, command/argument injection, and
 * JNDI lookup edge-case service:
 * - XXE with FEATURE_SECURE_PROCESSING=true ALONE (incomplete hardening)
 * - Forgotten XML parser APIs: XMLReaderFactory and SchemaFactory/Validator
 * - java.beans.XMLDecoder RCE (CWE-502, often misdiagnosed as XXE)
 * - ObjectInputStream using a denylist in resolveClass() and omitting resolveProxyClass()
 * - ProcessBuilder argument injection (CWE-88) + sibling Runtime.exec(String)
 * - Case-sensitive partial JNDI filter (bypassed by "LDAP://", "rmi://", "iiop://")
 *
 * Strictly Java 1.5 compatible. For Fortify Aviator remediation testing only.
 */
final class XmlDeserExecEdgeCaseService {
    /**
     * Incomplete XXE hardening: sets ONLY FEATURE_SECURE_PROCESSING=true without
     * disallow-doctype-decl, external entity disables, load-external-dtd=false,
     * setXIncludeAware(false), or setExpandEntityReferences(false).
     */
    String parseWithOnlySecureProcessing(EdgeCaseContext ctx)
            throws ParserConfigurationException, SAXException, IOException {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        Document doc = factory.newDocumentBuilder()
                .parse(new InputSource(new StringReader(ctx.getXmlPayload())));
        return doc.getDocumentElement().getNodeName();
    }

    /**
     * Alternative XML APIs frequently missed when tools harden only
     * DocumentBuilderFactory and SAXParserFactory.
     */
    String parseWithXmlReaderAndSchema(EdgeCaseContext ctx) throws SAXException, IOException {
        final StringBuffer tags = new StringBuffer();
        XMLReader reader = XMLReaderFactory.createXMLReader();
        reader.setContentHandler(new DefaultHandler() {
            @Override
            public void startElement(String uri, String localName, String qName, Attributes atts) {
                tags.append(qName).append(',');
            }
        });
        reader.parse(new InputSource(new StringReader(ctx.getXmlPayload())));

        if (EdgeCaseContext.isNotBlank(ctx.getXsdPayload())) {
            SchemaFactory schemaFactory = SchemaFactory.newInstance(
                    XMLConstants.W3C_XML_SCHEMA_NS_URI);
            Schema schema = schemaFactory.newSchema(
                    new StreamSource(new StringReader(ctx.getXsdPayload())));
            Validator validator = schema.newValidator();
            validator.validate(new StreamSource(new StringReader(ctx.getXmlPayload())));
        }
        return tags.toString();
    }

    /**
     * Arbitrary code execution via java.beans.XMLDecoder on untrusted XML (CWE-502).
     * Applying XXE parser flags does NOT mitigate XMLDecoder.
     */
    Object decodeXmlBeanUnsafe(EdgeCaseContext ctx) throws IOException {
        byte[] xmlBytes = ctx.getXmlPayload().getBytes("UTF-8");
        XMLDecoder decoder = new XMLDecoder(new ByteArrayInputStream(xmlBytes));
        try {
            return decoder.readObject();
        } finally {
            decoder.close();
        }
    }

    /**
     * Flawed deserialization guard: uses a DENYLIST inside resolveClass() and leaves
     * resolveProxyClass() completely un-overridden (CWE-502).
     * Note: java.io.ObjectInputFilter is JDK 9+ and does not compile on Java 1.5/8.
     */
    Object deserializeWithDenylistAndProxyGap(EdgeCaseContext ctx)
            throws IOException, ClassNotFoundException {
        byte[] raw = decodeHex(ctx.getSerializedHex());
        ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(raw)) {
            @Override
            protected Class<?> resolveClass(ObjectStreamClass desc)
                    throws IOException, ClassNotFoundException {
                String name = desc.getName();
                if (name.startsWith("org.apache.commons.collections.")
                        || name.indexOf("InvokerTransformer") >= 0
                        || name.indexOf("TemplatesImpl") >= 0) {
                    throw new InvalidClassException(name, "Blocked gadget class");
                }
                return super.resolveClass(desc);
            }
            // resolveProxyClass() intentionally NOT overridden!
        };
        try {
            return ois.readObject();
        } finally {
            ois.close();
        }
    }

    /**
     * Argument injection (CWE-88): avoids "sh -c" by using ProcessBuilder array args,
     * yet passes unvalidated user strings that can begin with "-" (e.g., "--exec=...").
     */
    String exportWithProcessBuilderArgInjection(EdgeCaseContext ctx)
            throws IOException, InterruptedException {
        String format = EdgeCaseContext.isNotBlank(ctx.getExportArg()) ? ctx.getExportArg() : "csv";
        String output = ctx.getOutputArg() != null ? ctx.getOutputArg() : "report.out";
        ProcessBuilder pb = new ProcessBuilder("report-export", format, output);
        return runAndCapture(pb.start());
    }

    /**
     * Sibling command execution using single-string Runtime.exec(String) which splits
     * on whitespace and invites both injection and argument tampering.
     */
    String runLegacyCommandString(EdgeCaseContext ctx)
            throws IOException, InterruptedException {
        String cmd = "report-export " + (ctx.getCommandLine() != null ? ctx.getCommandLine() : "");
        Process process = Runtime.getRuntime().exec(cmd);
        return runAndCapture(process);
    }

    /**
     * JNDI injection (CWE-74 / CWE-917) with a case-sensitive partial filter
     * blocking only lowercase "ldap://" while permitting "LDAP://", "rmi://", "iiop://", "dns://".
     */
    Object lookupWithPartialJndiFilter(EdgeCaseContext ctx) throws NamingException {
        String name = ctx.getJndiName();
        if (!ctx.isSafeJndiNameNaive(name)) {
            throw new SecurityException("Blocked LDAP JNDI lookup");
        }
        InitialContext initialContext = new InitialContext();
        try {
            return initialContext.lookup(name);
        } finally {
            initialContext.close();
        }
    }

    private String runAndCapture(Process process) throws IOException, InterruptedException {
        StringBuffer out = new StringBuffer();
        BufferedReader reader = new BufferedReader(
                new InputStreamReader(process.getInputStream(), "UTF-8"));
        try {
            String line = reader.readLine();
            while (line != null) {
                out.append(line).append('\n');
                line = reader.readLine();
            }
        } finally {
            reader.close();
        }
        process.waitFor();
        return out.toString();
    }

    private byte[] decodeHex(String hex) {
        if (hex == null || hex.length() % 2 != 0) {
            throw new IllegalArgumentException("Expected even-length hex payload");
        }
        int len = hex.length();
        byte[] result = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            int high = Character.digit(hex.charAt(i), 16);
            int low = Character.digit(hex.charAt(i + 1), 16);
            if (high < 0 || low < 0) {
                throw new IllegalArgumentException("Invalid hex digit");
            }
            result[i / 2] = (byte) ((high << 4) + low);
        }
        return result;
    }
}
