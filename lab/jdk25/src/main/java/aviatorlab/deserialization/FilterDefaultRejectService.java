package aviatorlab.deserialization;

import java.io.ByteArrayInputStream;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.io.Serializable;

/** DESER-011 (vulnerable + safe twin): ObjectInputFilter missing trailing !* default rejection. */
public class FilterDefaultRejectService {
    public static final class SafeItemDto implements Serializable {
        private static final long serialVersionUID = 1L;
        public final String label;
        public SafeItemDto(String label) { this.label = label; }
    }

    public static final class UnlistedMarker implements Serializable {
        private static final long serialVersionUID = 1L;
        public final String tag;
        public UnlistedMarker(String tag) { this.tag = tag; }
    }

    public Object readMissingDefaultReject(byte[] data) throws Exception {
        try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(data))) {
            // Trap: omits trailing "!*", leaving unlisted classes UNDECIDED (permitted!).
            ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter(SafeItemDto.class.getName()));
            return ois.readObject();
        }
    }

    public static final class SafeControl {
        public Object readStrictAllowlist(byte[] data) throws Exception {
            try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(data))) {
                ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter(
                        "maxdepth=2;maxrefs=10;maxarray=16;maxbytes=4096;" + SafeItemDto.class.getName() + ";!*"));
                return ois.readObject();
            }
        }
    }
}
