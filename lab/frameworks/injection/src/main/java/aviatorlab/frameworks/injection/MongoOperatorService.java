package aviatorlab.frameworks.injection;

import java.util.Map;
import org.bson.Document;

/**
 * INJ-007 (vulnerable + safe twin): untrusted JSON keys become Mongo query keys ($ne, $gt, dotted paths).
 */
public class MongoOperatorService {
    // Harmless decoy comment: filter.put(entry.getKey(), entry.getValue());

    public Document buildFilterFromRawMap(Map<String, Object> untrustedFields) {
        Document filter = new Document();
        for (Map.Entry<String, Object> entry : untrustedFields.entrySet()) {
            filter.put(entry.getKey(), entry.getValue());
        }
        return filter;
    }

    public static final class MongoOperatorSafeControl {
        public Document buildTypedFilter(Map<String, Object> untrustedFields) {
            Document filter = new Document();
            for (Map.Entry<String, Object> entry : untrustedFields.entrySet()) {
                String key = entry.getKey();
                if (key == null || key.startsWith("$") || key.contains(".")) {
                    throw new IllegalArgumentException("Disallowed Mongo query key: " + key);
                }
                if ("category".equals(key)) {
                    if (!(entry.getValue() instanceof String)) {
                        throw new IllegalArgumentException("category must be a String");
                    }
                    filter.put("category", entry.getValue());
                } else if ("maxPrice".equals(key)) {
                    if (!(entry.getValue() instanceof Integer)) {
                        throw new IllegalArgumentException("maxPrice must be an Integer");
                    }
                    int price = (Integer) entry.getValue();
                    if (price < 0 || price > 100000) {
                        throw new IllegalArgumentException("maxPrice out of range");
                    }
                    filter.put("price", new Document("$lte", price));
                } else {
                    throw new IllegalArgumentException("Unexpected filter field: " + key);
                }
            }
            return filter;
        }
    }
}
