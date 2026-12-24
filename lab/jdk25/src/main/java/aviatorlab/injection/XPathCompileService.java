package aviatorlab.injection;

import java.util.ArrayList;
import java.util.List;
import javax.xml.namespace.QName;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathConstants;
import javax.xml.xpath.XPathExpression;
import javax.xml.xpath.XPathExpressionException;
import javax.xml.xpath.XPathFactory;
import javax.xml.xpath.XPathVariableResolver;
import org.w3c.dom.Document;
import org.w3c.dom.NodeList;

/**
 * INJ-009 (vulnerable + safe twin): precompiled XPathExpression injection.
 * Wrong-fix trap: assuming XPath.compile() parameterizes concatenated predicates.
 */
public class XPathCompileService {
    // Harmless decoy comment: xpath.compile("/catalog/item[@code='" + code + "']/name");

    public List<String> findByCode(Document doc, String code) throws XPathExpressionException {
        XPath xpath = XPathFactory.newInstance().newXPath();
        XPathExpression expr = xpath.compile("/catalog/item[@code='" + code + "']/name");
        NodeList nodes = (NodeList) expr.evaluate(doc, XPathConstants.NODESET);
        return collect(nodes);
    }

    public static final class XPathCompileSafeControl {
        public List<String> findByCode(Document doc, String code) throws XPathExpressionException {
            if (code == null) {
                return List.of();
            }
            XPath xpath = XPathFactory.newInstance().newXPath();
            xpath.setXPathVariableResolver(new XPathVariableResolver() {
                @Override
                public Object resolveVariable(QName variableName) {
                    return "itemCode".equals(variableName.getLocalPart()) ? code : null;
                }
            });
            XPathExpression expr = xpath.compile("/catalog/item[@code=$itemCode]/name");
            NodeList nodes = (NodeList) expr.evaluate(doc, XPathConstants.NODESET);
            return collect(nodes);
        }
    }

    private static List<String> collect(NodeList nodes) {
        List<String> out = new ArrayList<>();
        for (int i = 0; i < nodes.getLength(); i++) {
            out.add(nodes.item(i).getTextContent());
        }
        return out;
    }
}
