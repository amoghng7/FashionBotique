package aviatorlab.xml;

import javax.xml.XMLConstants;
import javax.xml.transform.TransformerFactory;

/** XML-007 (vulnerable + safe twin): XSLT external stylesheets/documents/extensions. */
public class XsltExternalAccessService {
    public TransformerFactory createVulnerableFactory() {
        return TransformerFactory.newInstance();
    }

    public static final class SafeControl {
        public TransformerFactory createSafeFactory() throws Exception {
            TransformerFactory tf = TransformerFactory.newInstance();
            tf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");
            return tf;
        }
    }
}
