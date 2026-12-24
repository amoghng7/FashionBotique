package aviatorlab.deserialization;

import java.io.ByteArrayInputStream;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.io.Serializable;

/** DESER-013 (vulnerable + safe twin): class allowlist missing maxdepth/maxrefs/maxbytes/maxarray. */
public class FilterGraphLimitsService {
    public static final class Node implements Serializable {
        private static final long serialVersionUID = 1L;
        public final Node next;
        public Node(Node next) { this.next = next; }
    }

    public Object readWithoutGraphLimits(byte[] data) throws Exception {
        try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(data))) {
            ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter(Node.class.getName() + ";!*"));
            return ois.readObject();
        }
    }

    public static final class SafeControl {
        public Object readWithGraphLimits(byte[] data) throws Exception {
            try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(data))) {
                ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter(
                        "maxdepth=3;maxrefs=16;maxarray=16;maxbytes=4096;" + Node.class.getName() + ";!*"));
                return ois.readObject();
            }
        }
    }
}
