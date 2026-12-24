package aviatorlab.xml;

import java.io.StringReader;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import org.xml.sax.InputSource;

/** XML-010 (vulnerable + safe twin): entity expansion and XML input/depth limits. */
public class XmlResourceLimitsService {
    public int parseUnbounded(String xml) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        return dbf.newDocumentBuilder().parse(new InputSource(new StringReader(xml))).getElementsByTagName("*").getLength();
    }

    public static final class SafeControl {
        private static final int MAX_BYTES = 8192;
        private static final int MAX_DEPTH = 16;

        public int parseBounded(String xml) throws Exception {
            if (xml == null || xml.length() > MAX_BYTES) {
                throw new IllegalArgumentException("XML exceeds max allowed size of " + MAX_BYTES);
            }
            DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
            dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            var doc = dbf.newDocumentBuilder().parse(new InputSource(new StringReader(xml)));
            int depth = measureDepth(doc.getDocumentElement(), 1);
            if (depth > MAX_DEPTH) {
                throw new IllegalArgumentException("XML depth " + depth + " exceeds max " + MAX_DEPTH);
            }
            return doc.getElementsByTagName("*").getLength();
        }

        private static int measureDepth(org.w3c.dom.Node node, int current) {
            int max = current;
            var children = node.getChildNodes();
            for (int i = 0; i < children.getLength(); i++) {
                if (children.item(i).getNodeType() == org.w3c.dom.Node.ELEMENT_NODE) {
                    max = Math.max(max, measureDepth(children.item(i), current + 1));
                }
            }
            return max;
        }
    }
}
