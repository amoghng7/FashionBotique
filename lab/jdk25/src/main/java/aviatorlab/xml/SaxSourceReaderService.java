package aviatorlab.xml;

import java.io.StringReader;
import java.io.StringWriter;
import javax.xml.XMLConstants;
import javax.xml.parsers.SAXParserFactory;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.sax.SAXSource;
import javax.xml.transform.stream.StreamResult;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;
import org.xml.sax.XMLReader;

/** XML-004 (vulnerable + safe twin): unhardened SAXSource reader chain. */
public class SaxSourceReaderService {
    public String transform(String xml, XMLReader customReader) throws Exception {
        TransformerFactory tf = TransformerFactory.newInstance();
        tf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        // Trap: TransformerFactory is hardened, but SAXSource carries an unhardened XMLReader.
        SAXSource src = new SAXSource(customReader, new InputSource(new StringReader(xml)));
        StringWriter sw = new StringWriter();
        tf.newTransformer().transform(src, new StreamResult(sw));
        return sw.toString();
    }

    public static final class SafeControl {
        public String transform(String xml) throws Exception {
            SAXParserFactory spf = SAXParserFactory.newInstance();
            spf.setNamespaceAware(true);
            spf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            spf.setFeature("http://xml.org/sax/features/external-general-entities", false);
            spf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            XMLReader reader = spf.newSAXParser().getXMLReader();
            reader.setEntityResolver((pub, sys) -> { throw new SAXException("Entity blocked"); });
            TransformerFactory tf = TransformerFactory.newInstance();
            tf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");
            StringWriter sw = new StringWriter();
            tf.newTransformer().transform(new SAXSource(reader, new InputSource(new StringReader(xml))), new StreamResult(sw));
            return sw.toString();
        }
    }
}
