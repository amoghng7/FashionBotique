package aviatorlab.frameworks.injection;

import java.util.List;
import java.util.Map;
import javax.persistence.EntityManager;
import javax.persistence.Query;

/**
 * INJ-005 (vulnerable + safe twin): JPA/JPQL/native query string concatenation & dynamic sort field.
 */
public class JpaQueryService {
    // Harmless decoy comment: em.createQuery("SELECT p FROM Product p WHERE p.name = '" + name + "' ORDER BY " + sort);

    public List<?> findProductsJpql(EntityManager em, String name, String sortBy) {
        String jpql = "SELECT p FROM Product p WHERE p.name = '" + name + "' ORDER BY p." + sortBy;
        Query q = em.createQuery(jpql);
        return q.getResultList();
    }

    public List<?> findProductsNative(EntityManager em, String category) {
        String sql = "SELECT id, name FROM products WHERE category = '" + category + "'";
        return em.createNativeQuery(sql).getResultList();
    }

    public static final class JpaQuerySafeControl {
        private static final Map<String, String> ALLOWED_SORTS = Map.of(
                "id", "p.id",
                "name", "p.name",
                "price", "p.price"
        );

        public List<?> findProductsJpql(EntityManager em, String name, String sortBy) {
            String orderExpr = ALLOWED_SORTS.getOrDefault(sortBy, "p.id");
            Query q = em.createQuery("SELECT p FROM Product p WHERE p.name = :name ORDER BY " + orderExpr);
            q.setParameter("name", name == null ? "" : name);
            return q.getResultList();
        }
    }
}
