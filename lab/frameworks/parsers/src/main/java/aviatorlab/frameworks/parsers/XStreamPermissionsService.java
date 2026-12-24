package aviatorlab.frameworks.parsers;

import com.thoughtworks.xstream.XStream;
import com.thoughtworks.xstream.security.AnyTypePermission;
import com.thoughtworks.xstream.security.NoTypePermission;

/** DESER-018 (vulnerable + safe twin): XStream permissive permissions vs NoTypePermission + explicit allowlist. */
public class XStreamPermissionsService {
    public static class SafeRecord {
        public String label;
        public SafeRecord() {}
    }

    public static class UnlistedRecord {
        public String marker;
        public UnlistedRecord() {}
    }

    public Object fromXmlUnsafe(String xml) {
        XStream xs = new XStream();
        xs.addPermission(AnyTypePermission.ANY);
        return xs.fromXML(xml);
    }

    public static final class SafeControl {
        public SafeRecord fromXmlSafe(String xml) {
            XStream xs = new XStream();
            xs.addPermission(NoTypePermission.NONE);
            xs.allowTypes(new Class<?>[]{SafeRecord.class});
            xs.alias("safe", SafeRecord.class);
            return (SafeRecord) xs.fromXML(xml);
        }
    }
}
