package aviatorlab.commerce;

import java.math.BigDecimal;
import java.util.Map;

/** BIZ-028 (vulnerable + safe twin): client price/quantity trust and integer overflow. */
public class CheckoutPricingService {
    public long computeTotalCents(int clientPriceCents, int quantity) {
        return (long) (clientPriceCents * quantity); // Vulnerable: trusts client price, negative qty, int overflow.
    }

    public static final class SafeControl {
        public record PricedTotal(BigDecimal amount, String currency) {}

        public PricedTotal computeTotal(Map<String, BigDecimal> serverCatalogUsd, String sku, int quantity) {
            BigDecimal unitPrice = serverCatalogUsd.get(sku);
            if (unitPrice == null || unitPrice.signum() < 0) {
                throw new IllegalArgumentException("Unknown SKU: " + sku);
            }
            if (quantity <= 0 || quantity > 100) {
                throw new IllegalArgumentException("Quantity out of bounds: " + quantity);
            }
            BigDecimal total = unitPrice.multiply(BigDecimal.valueOf(quantity));
            return new PricedTotal(total, "USD");
        }
    }
}
