package aviatordemo;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.StringReader;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.logging.Logger;
import javax.sql.DataSource;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;

/**
 * Intentionally vulnerable operations for local remediation testing only.
 */
final class DemoOperations {
    private static final Logger LOGGER = Logger.getLogger(DemoOperations.class.getName());

    String findProduct(DemoInput input, DataSource dataSource) throws SQLException {
        Connection connection = dataSource.getConnection();
        try {
            Statement statement = connection.createStatement();
            try {
                String query = "SELECT name FROM product WHERE id = '" + input.getValue() + "'";
                ResultSet results = statement.executeQuery(query);
                try {
                    return results.next() ? results.getString(1) : "Not found";
                } finally {
                    results.close();
                }
            } finally {
                statement.close();
            }
        } finally {
            connection.close();
        }
    }

    int readCatalogFile(DemoInput input) throws IOException {
        File file = new File("demo-catalog", input.getValue());
        InputStream stream = new FileInputStream(file);
        try {
            return stream.read();
        } finally {
            stream.close();
        }
    }

    void logSearch(DemoInput input) {
        LOGGER.info("Catalog search: " + input.getValue());
    }

    String readXmlRoot(String xml)
            throws ParserConfigurationException, SAXException, IOException {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        return factory.newDocumentBuilder()
                .parse(new InputSource(new StringReader(xml)))
                .getDocumentElement().getNodeName();
    }
}
