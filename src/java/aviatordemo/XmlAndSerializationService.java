package aviatordemo;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.StringReader;
import java.io.StringWriter;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.parsers.SAXParser;
import javax.xml.parsers.SAXParserFactory;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerException;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.stream.StreamResult;
import javax.xml.transform.stream.StreamSource;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;
import org.xml.sax.helpers.DefaultHandler;

/**
 * Intentionally vulnerable XML processing and object deserialization service
 * demonstrating SAX XXE, XSLT XXE/injection, and unsafe ObjectInputStream deserialization.
 * For local Fortify Aviator remediation testing only.
 */
final class XmlAndSerializationService {
    String parseWithSax(String xml)
            throws ParserConfigurationException, SAXException, IOException {
        final StringBuffer elements = new StringBuffer();
        SAXParserFactory factory = SAXParserFactory.newInstance();
        SAXParser parser = factory.newSAXParser();
        parser.parse(new InputSource(new StringReader(xml)), new DefaultHandler() {
            @Override
            public void startElement(String uri, String localName, String qName,
                    org.xml.sax.Attributes attributes) {
                elements.append(qName).append(',');
            }
        });
        return elements.toString();
    }

    String transformCatalogXml(String xml, String xslt) throws TransformerException {
        TransformerFactory factory = TransformerFactory.newInstance();
        Transformer transformer = factory.newTransformer(new StreamSource(new StringReader(xslt)));
        StringWriter output = new StringWriter();
        transformer.transform(new StreamSource(new StringReader(xml)), new StreamResult(output));
        return output.toString();
    }

    Object restorePreferences(String serializedHex) throws IOException, ClassNotFoundException {
        byte[] raw = decodeHex(serializedHex);
        ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(raw));
        try {
            return ois.readObject();
        } finally {
            ois.close();
        }
    }

    private byte[] decodeHex(String hex) {
        if (hex == null || hex.length() % 2 != 0) {
            throw new IllegalArgumentException("Expected even-length hexadecimal payload");
        }
        int length = hex.length();
        byte[] result = new byte[length / 2];
        for (int i = 0; i < length; i += 2) {
            int high = Character.digit(hex.charAt(i), 16);
            int low = Character.digit(hex.charAt(i + 1), 16);
            if (high < 0 || low < 0) {
                throw new IllegalArgumentException("Invalid hexadecimal character");
            }
            result[i / 2] = (byte) ((high << 4) + low);
        }
        return result;
    }
}
