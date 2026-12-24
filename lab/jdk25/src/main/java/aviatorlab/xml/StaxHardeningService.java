package aviatorlab.xml;

import java.io.StringReader;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLResolver;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamReader;

/** XML-001 (vulnerable + safe twin): StAX partial DTD/entity hardening. */
public class StaxHardeningService {
    public String readText(String xml, XMLResolver recorder) throws XMLStreamException {
        XMLInputFactory f = XMLInputFactory.newInstance();
        f.setProperty(XMLInputFactory.SUPPORT_DTD, Boolean.TRUE);
        f.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, Boolean.TRUE);
        if (recorder != null) f.setXMLResolver(recorder);
        return collect(f.createXMLStreamReader(new StringReader(xml)));
    }

    public static final class SafeControl {
        public String readText(String xml) throws XMLStreamException {
            XMLInputFactory f = XMLInputFactory.newInstance();
            f.setProperty(XMLInputFactory.SUPPORT_DTD, Boolean.FALSE);
            f.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, Boolean.FALSE);
            f.setXMLResolver((publicID, systemID, baseURI, namespace) -> {
                throw new XMLStreamException("External XML entity resolution forbidden: " + systemID);
            });
            return collect(f.createXMLStreamReader(new StringReader(xml)));
        }
    }

    private static String collect(XMLStreamReader r) throws XMLStreamException {
        StringBuilder sb = new StringBuilder();
        try {
            while (r.hasNext()) {
                if (r.next() == XMLStreamReader.CHARACTERS) sb.append(r.getText());
            }
        } finally {
            r.close();
        }
        return sb.toString();
    }
}
