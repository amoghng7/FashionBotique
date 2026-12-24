package aviatorlab.deserialization;

import java.io.ByteArrayInputStream;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;

/** DESER-012 (vulnerable + safe twin): ObjectInputFilter installed after first readObject(). */
public class FilterInstallOrderService {
    public Object readFilterTooLate(byte[] data) throws Exception {
        try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(data))) {
            Object first = ois.readObject(); // Vulnerable: executes before filter is set!
            try {
                ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter(
                        FilterDefaultRejectService.SafeItemDto.class.getName() + ";!*"));
            } catch (IllegalStateException ignored) {
                // Too late: JDK rejects setting a filter after an object has already been read.
            }
            return first;
        }
    }

    public static final class SafeControl {
        public Object readFilterBeforeRead(byte[] data) throws Exception {
            try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(data))) {
                ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter(
                        "maxdepth=2;maxrefs=10;maxarray=16;maxbytes=4096;"
                                + FilterDefaultRejectService.SafeItemDto.class.getName() + ";!*"));
                return ois.readObject();
            }
        }
    }
}
