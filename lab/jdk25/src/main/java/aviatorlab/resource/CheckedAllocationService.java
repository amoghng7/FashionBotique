package aviatorlab.resource;

/** DOS-023 (vulnerable + safe twin): Unchecked size/count multiplication overflow vs Math.multiplyExact + cap. */
public class CheckedAllocationService {
    public int computeUncheckedSize(int count, int itemSize) {
        // Vulnerable: negative values or integer overflow wrap silently before allocation.
        return count * itemSize;
    }

    public static final class SafeControl {
        private static final int MAX_TOTAL_BYTES = 1024;

        public byte[] allocateChecked(int count, int itemSize) {
            if (count <= 0 || itemSize <= 0) {
                throw new SecurityException("Allocation count and itemSize must be positive");
            }
            int total;
            try {
                total = Math.multiplyExact(count, itemSize);
            } catch (ArithmeticException ex) {
                throw new SecurityException("Allocation size overflow", ex);
            }
            if (total > MAX_TOTAL_BYTES) {
                throw new SecurityException("Allocation exceeds cap: " + total);
            }
            return new byte[total];
        }
    }
}
