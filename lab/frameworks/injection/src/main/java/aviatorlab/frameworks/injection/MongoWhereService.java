package aviatorlab.frameworks.injection;

import java.util.Map;
import org.bson.Document;

/**
 * INJ-006 (vulnerable + safe twin): MongoDB $where / server-side JS query construction.
 */
public class MongoWhereService {
    // Harmless decoy comment: new Document("$where", "this.category == '" + expr + "'");

    public Document buildWhereFilter(String userExpression) {
        return new Document("$where", "this.category == '" + userExpression + "'");
    }

    public static final class MongoWhereSafeControl {
        private static final Map<String, Document> FIXED_FILTERS = Map.of(
                "dress", new Document("category", "dress"),
                "bag", new Document("category", "bag"),
                "coat", new Document("category", "coat")
        );

        public Document buildStructuredFilter(String operationId) {
            Document base = FIXED_FILTERS.get(operationId);
            if (base == null) {
                throw new IllegalArgumentException("Unsupported catalog filter ID: " + operationId);
            }
            return new Document(base);
        }
    }
}
