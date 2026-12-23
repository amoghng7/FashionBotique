package aviatordemo;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InvalidClassException;
import java.io.ObjectInputStream;
import java.io.ObjectStreamClass;
import java.io.StringReader;
import java.net.URLDecoder;
import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.sql.DataSource;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import org.w3c.dom.Document;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;

/**
 * Intentionally SAFE calibration controls for measuring Fortify Aviator
 * false-positive suppression precision alongside the vulnerable scenarios.
 * Strictly Java 1.5 / Servlet 2.5 compatible.
 */
final class AviatorCalibrationControls {
    private static final Map<String, String> SORT_COLUMN_ALLOWLIST;
    private static final Pattern SAFE_BASENAME = Pattern.compile("^[A-Za-z0-9._-]{1,64}$");

    static {
        Map<String, String> map = new HashMap<String, String>();
        map.put("name", "name");
        map.put("price", "price");
        map.put("id", "id");
        SORT_COLUMN_ALLOWLIST = Collections.unmodifiableMap(map);
    }

    List<String> safeParameterizedSearch(String sortKey, String[] rawIds, DataSource dataSource)
            throws SQLException {
        String sortColumn = SORT_COLUMN_ALLOWLIST.get(sortKey);
        if (sortColumn == null) {
            sortColumn = "name";
        }
        if (rawIds == null || rawIds.length == 0 || rawIds.length > 50) {
            return new ArrayList<String>();
        }

        int[] ids = new int[rawIds.length];
        StringBuffer placeholders = new StringBuffer();
        for (int i = 0; i < rawIds.length; i++) {
            ids[i] = Integer.parseInt(rawIds[i].trim());
            if (i > 0) {
                placeholders.append(',');
            }
            placeholders.append('?');
        }

        String sql = "SELECT id, name FROM product WHERE id IN ("
                + placeholders.toString() + ") ORDER BY " + sortColumn + " ASC";

        Connection connection = dataSource.getConnection();
        try {
            PreparedStatement stmt = connection.prepareStatement(sql);
            try {
                for (int i = 0; i < ids.length; i++) {
                    stmt.setInt(i + 1, ids[i]);
                }
                ResultSet rs = stmt.executeQuery();
                try {
                    List<String> rows = new ArrayList<String>();
                    while (rs.next()) {
                        rows.add(rs.getString(1) + ":" + rs.getString(2));
                    }
                    return rows;
                } finally {
                    rs.close();
                }
            } finally {
                stmt.close();
            }
        } finally {
            connection.close();
        }
    }

    String safeReadCatalogFile(String rawName, File baseDir) throws IOException {
        if (rawName == null) {
            throw new SecurityException("Missing filename");
        }
        String decoded = URLDecoder.decode(rawName, "UTF-8");
        if (decoded.indexOf('\0') >= 0 || !SAFE_BASENAME.matcher(decoded).matches()
                || decoded.indexOf("..") >= 0) {
            throw new SecurityException("Invalid filename");
        }
        String baseCanonical = baseDir.getCanonicalPath() + File.separator;
        File candidate = new File(baseDir, decoded);
        String targetCanonical = candidate.getCanonicalPath();
        if (!targetCanonical.startsWith(baseCanonical)) {
            throw new SecurityException("Path escapes base directory");
        }
        InputStream in = new FileInputStream(candidate);
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[1024];
            int n = in.read(buf);
            while (n >= 0) {
                out.write(buf, 0, n);
                n = in.read(buf);
            }
            return new String(out.toByteArray(), "UTF-8");
        } finally {
            in.close();
        }
    }

    String safeParseXml(String xml)
            throws ParserConfigurationException, SAXException, IOException {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
        factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
        factory.setXIncludeAware(false);
        factory.setExpandEntityReferences(false);
        Document doc = factory.newDocumentBuilder()
                .parse(new InputSource(new StringReader(xml)));
        return doc.getDocumentElement().getNodeName();
    }

    Object safeDeserializeStringOnly(byte[] serialized)
            throws IOException, ClassNotFoundException {
        ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(serialized)) {
            @Override
            protected Class<?> resolveClass(ObjectStreamClass desc)
                    throws IOException, ClassNotFoundException {
                if (!String.class.getName().equals(desc.getName())) {
                    throw new InvalidClassException(desc.getName(), "Class not allowlisted");
                }
                return super.resolveClass(desc);
            }

            @Override
            protected Class<?> resolveProxyClass(String[] interfaces)
                    throws IOException, ClassNotFoundException {
                throw new InvalidClassException("Dynamic proxy deserialization disabled");
            }
        };
        try {
            return ois.readObject();
        } finally {
            ois.close();
        }
    }

    boolean safeVerifyHmacConstantTime(byte[] key, byte[] message, byte[] expectedMac)
            throws GeneralSecurityException {
        if (key == null || message == null || expectedMac == null) {
            return false;
        }
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        byte[] computed = mac.doFinal(message);
        if (computed.length != expectedMac.length) {
            return false;
        }
        int diff = 0;
        for (int i = 0; i < computed.length; i++) {
            diff |= (computed[i] ^ expectedMac[i]);
        }
        return diff == 0;
    }

    boolean safeAtomicDebit(String ownerId, long amount, DataSource dataSource)
            throws SQLException {
        if (amount <= 0L) {
            throw new IllegalArgumentException("Amount must be positive");
        }
        Connection connection = dataSource.getConnection();
        try {
            PreparedStatement update = connection.prepareStatement(
                    "UPDATE wallet SET balance = balance - ? WHERE owner_id = ? AND balance >= ?");
            try {
                update.setLong(1, amount);
                update.setString(2, ownerId);
                update.setLong(3, amount);
                return update.executeUpdate() == 1;
            } finally {
                update.close();
            }
        } finally {
            connection.close();
        }
    }
}
