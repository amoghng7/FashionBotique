package aviatorlab.frameworks.parsers;

import java.io.StringReader;
import javax.xml.bind.JAXBContext;
import javax.xml.bind.Unmarshaller;
import javax.xml.bind.annotation.XmlRootElement;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamReader;
import javax.xml.transform.stream.StreamSource;

/** XML-003 (vulnerable + safe twin): JAXB raw StreamSource unmarshal vs hardened StAX reader. */
public class JaxbStaxService {
    @XmlRootElement(name = "item")
    public static class ItemXml {
        public String name;
        public ItemXml() {}
    }

    public ItemXml unmarshalRaw(String xml) throws Exception {
        JAXBContext ctx = JAXBContext.newInstance(ItemXml.class);
        Unmarshaller u = ctx.createUnmarshaller();
        return (ItemXml) u.unmarshal(new StreamSource(new StringReader(xml)));
    }

    public static final class SafeControl {
        public ItemXml unmarshalHardened(String xml) throws Exception {
            XMLInputFactory f = XMLInputFactory.newInstance();
            f.setProperty(XMLInputFactory.SUPPORT_DTD, Boolean.FALSE);
            f.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, Boolean.FALSE);
            f.setXMLResolver((pub, sys, base, ns) -> { throw new XMLStreamException("External entity forbidden"); });
            XMLStreamReader r = f.createXMLStreamReader(new StringReader(xml));
            try {
                JAXBContext ctx = JAXBContext.newInstance(ItemXml.class);
                return (ItemXml) ctx.createUnmarshaller().unmarshal(r);
            } finally {
                r.close();
            }
        }
    }
}
