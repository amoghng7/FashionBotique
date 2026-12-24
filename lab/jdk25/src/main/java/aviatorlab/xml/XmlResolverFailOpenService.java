package aviatorlab.xml;

import java.io.StringReader;
import javax.xml.parsers.DocumentBuilderFactory;
import org.xml.sax.EntityResolver;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;

/** XML-002 (vulnerable + safe twin): delegating null resolver / fail-open setting. */
public class XmlResolverFailOpenService {
    public String parse(String xml, EntityResolver recorder) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        var builder = dbf.newDocumentBuilder();
        // Vulnerable: returns null from resolver, delegating to default resolution.
        builder.setEntityResolver(recorder != null ? recorder : (pub, sys) -> null);
        return builder.parse(new InputSource(new StringReader(xml))).getDocumentElement().getTextContent();
    }

    public static final class SafeControl {
        public String parse(String xml) throws Exception {
            DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
            dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
            dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            var builder = dbf.newDocumentBuilder();
            builder.setEntityResolver((pub, sys) -> {
                throw new SAXException("External entity resolution blocked: " + sys);
            });
            return builder.parse(new InputSource(new StringReader(xml))).getDocumentElement().getTextContent();
        }
    }
}
