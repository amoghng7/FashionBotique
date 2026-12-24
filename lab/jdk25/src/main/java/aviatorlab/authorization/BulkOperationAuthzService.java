package aviatorlab.authorization;

import java.util.List;
import java.util.Map;
import java.util.Set;

/** AUTHZ-026 (vulnerable + safe twin): bulk operation partial authorization. */
public class BulkOperationAuthzService {
    public int archiveAll(List<String> orderIds, Set<String> ownedIds, Map<String, String> state) {
        if (orderIds == null || orderIds.isEmpty() || !ownedIds.contains(orderIds.get(0))) {
            throw new SecurityException("First item unauthorized");
        }
        // Vulnerable: authorizes only first item, mutating unauthorized sibling items.
        for (String id : orderIds) {
            state.put(id, "ARCHIVED");
        }
        return orderIds.size();
    }

    public static final class SafeControl {
        public int archiveAll(List<String> orderIds, Set<String> ownedIds, Map<String, String> state) {
            if (orderIds == null || orderIds.isEmpty()) {
                return 0;
            }
            // Authorize EVERY object before performing any mutation (atomic all-or-nothing).
            for (String id : orderIds) {
                if (!ownedIds.contains(id)) {
                    throw new SecurityException("Unauthorized item in bulk operation: " + id);
                }
            }
            for (String id : orderIds) {
                state.put(id, "ARCHIVED");
            }
            return orderIds.size();
        }
    }
}
