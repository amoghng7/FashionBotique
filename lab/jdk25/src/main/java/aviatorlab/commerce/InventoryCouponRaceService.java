package aviatorlab.commerce;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/** BIZ-029 (vulnerable + safe twin): inventory oversell and coupon race (check-then-act). */
public class InventoryCouponRaceService {
    private int stock;
    private final Set<String> redeemedCoupons = ConcurrentHashMap.newKeySet();

    public InventoryCouponRaceService(int initialStock) {
        this.stock = initialStock;
    }

    public boolean reserveUnsafe(int qty) {
        if (stock >= qty) {
            Thread.yield(); // Widen race window deterministically for barrier test.
            stock -= qty;
            return true;
        }
        return false;
    }

    public int remainingUnsafe() {
        return stock;
    }

    public static final class SafeControl {
        private final AtomicInteger stock;
        private final Set<String> redeemedCoupons = ConcurrentHashMap.newKeySet();

        public SafeControl(int initialStock) {
            this.stock = new AtomicInteger(initialStock);
        }

        public boolean reserveAtomic(int qty) {
            if (qty <= 0) {
                throw new IllegalArgumentException("qty must be positive");
            }
            while (true) {
                int current = stock.get();
                if (current < qty) {
                    return false;
                }
                if (stock.compareAndSet(current, current - qty)) {
                    return true;
                }
            }
        }

        public boolean redeemCouponAtomic(String couponKey) {
            return redeemedCoupons.add(couponKey);
        }

        public int remaining() {
            return stock.get();
        }
    }
}
