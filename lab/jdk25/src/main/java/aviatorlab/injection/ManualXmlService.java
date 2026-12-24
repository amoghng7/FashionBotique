package aviatorlab.injection;

import java.io.StringWriter;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.OutputKeys;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

/**
 * INJ-022 (vulnerable + safe twin): hand-built XML concatenation vs DOM API construction.
 */
public class ManualXmlService {
    // Harmless decoy comment: return "<item name=\"" + name + "\">" + note + "</item>";

    public String buildItemXml(String name, String note) {
        return "<item name=\"" + name + "\">" + note + "</item>";
    }

    public static final class ManualXmlSafeControl {
        public String buildItemXml(String name, String note) throws Exception {
            DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
            dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            Document doc = dbf.newDocumentBuilder().newDocument();
            Element item = doc.createElement("item");
            item.setAttribute("name", stripIllegalXmlChars(name));
            item.setTextContent(stripIllegalXmlChars(note));
            doc.appendChild(item);

            TransformerFactory tf = TransformerFactory.newInstance();
            tf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            Transformer transformer = tf.newTransformer();
            transformer.setOutputProperty(OutputKeys.OMIT_XML_DECLARATION, "yes");
            StringWriter sw = new StringWriter();
            transformer.transform(new DOMSource(doc), new StreamResult(sw));
            return sw.toString();
        }

        private static String stripIllegalXmlChars(String raw) {
            if (raw == null) {
                return "";
            }
            StringBuilder sb = new StringBuilder(raw.length());
            for (int i = 0; i < raw.length(); i++) {
                char c = raw.charAt(i);
                if (c == 0x9 || c == 0xA || c == 0xD || (c >= 0x20 && c <= 0xD7FF) || (c >= 0xE000 && c <= 0xFFFD)) {
                    sb.append(c);
                }
            }
            return sb.toString();
        }
    }
}
