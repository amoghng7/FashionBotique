package aviatorlab.authorization;

import java.util.Map;

/** AUTHZ-025 (vulnerable + safe twin): nested tenant/parent-child IDOR. */
public class TenantOrderAuthzService {
    public record Order(String id, String tenantId, String ownerId) {}

    public Order getOrder(Map<String, Order> orders, String sessionTenant, String sessionUser, String pathTenant, String orderId) {
        // Vulnerable: checks orderId exists without enforcing tenant or owner match.
        return orders.get(orderId);
    }

    public static final class SafeControl {
        public Order getOrder(Map<String, Order> orders, String sessionTenant, String sessionUser, String pathTenant, String orderId) {
            if (sessionTenant == null || sessionUser == null || !sessionTenant.equals(pathTenant)) {
                throw new SecurityException("Cross-tenant access denied");
            }
            Order order = orders.get(orderId);
            if (order == null || !sessionTenant.equals(order.tenantId()) || !sessionUser.equals(order.ownerId())) {
                throw new SecurityException("Order access denied");
            }
            return order;
        }
    }
}
