package aviatorlab.deserialization;

import java.io.ByteArrayInputStream;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;

/** DESER-015 (vulnerable + safe twin): readUnshared() sibling left unfiltered beside readObject(). */
public class ReadUnsharedSiblingService {
    public Object readUnsharedVulnerable(byte[] data) throws Exception {
        try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(data))) {
            return ois.readUnshared(); // Vulnerable: no filter installed on readUnshared path.
        }
    }

    public static final class SafeControl {
        public Object readUnsharedSafe(byte[] data) throws Exception {
            try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(data))) {
                ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter(
                        "maxdepth=2;maxrefs=10;maxarray=16;maxbytes=4096;"
                                + FilterDefaultRejectService.SafeItemDto.class.getName() + ";!*"));
                return ois.readUnshared();
            }
        }
    }
}
