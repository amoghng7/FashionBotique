package aviatorlab.xml;

import java.io.StringReader;
import javax.xml.parsers.DocumentBuilderFactory;
import org.xml.sax.InputSource;

/** XML-006 (vulnerable + safe twin): XInclude enabled without DTD. */
public class XIncludeService {
    public DocumentBuilderFactory createFactoryVulnerable() throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setNamespaceAware(true);
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        dbf.setXIncludeAware(true); // Vulnerable: XInclude resolves external files without DOCTYPE.
        return dbf;
    }

    public static final class SafeControl {
        public DocumentBuilderFactory createFactorySafe() throws Exception {
            DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
            dbf.setNamespaceAware(true);
            dbf.setXIncludeAware(false);
            dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
            dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            return dbf;
        }

        public String parseSafe(String xml) throws Exception {
            return createFactorySafe().newDocumentBuilder().parse(new InputSource(new StringReader(xml))).getDocumentElement().getTextContent();
        }
    }
}
