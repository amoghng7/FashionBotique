package aviatorlab.xml;

import java.io.StringReader;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.xpath.XPathFactory;
import org.w3c.dom.Document;
import org.xml.sax.InputSource;

/** XML-005 (vulnerable + safe twin): XPath InputSource internal parsing. */
public class XPathInputSourceService {
    public String evaluate(String xml, String expression) throws Exception {
        // Vulnerable: XPath.evaluate(expr, InputSource) creates an unhardened parser internally.
        return XPathFactory.newInstance().newXPath().evaluate(expression, new InputSource(new StringReader(xml)));
    }

    public static final class SafeControl {
        public String evaluate(String xml, String expression) throws Exception {
            DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
            dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
            dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            Document doc = dbf.newDocumentBuilder().parse(new InputSource(new StringReader(xml)));
            return XPathFactory.newInstance().newXPath().evaluate(expression, doc);
        }
    }
}
