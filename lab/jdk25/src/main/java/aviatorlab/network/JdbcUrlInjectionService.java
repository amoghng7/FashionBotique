package aviatorlab.network;

import java.util.Map;

/** SSRF-031 (vulnerable + safe twin): user-controlled JDBC URL/driver/property injection. */
public class JdbcUrlInjectionService {
    public String buildJdbcUrl(String host, String dbName, String extraParams) {
        return "jdbc:mysql://" + host + "/" + dbName + (extraParams == null ? "" : "?" + extraParams);
    }

    public static final class SafeControl {
        private static final Map<String, String> LOGICAL_DATASOURCES = Map.of(
                "catalog-ro", "jdbc:h2:mem:catalog_ro;MODE=STRICT",
                "orders-ro", "jdbc:h2:mem:orders_ro;MODE=STRICT"
        );

        public String resolveDatasource(String logicalId) {
            String url = LOGICAL_DATASOURCES.get(logicalId);
            if (url == null) {
                throw new SecurityException("Unknown datasource ID: " + logicalId);
            }
            return url;
        }
    }
}
