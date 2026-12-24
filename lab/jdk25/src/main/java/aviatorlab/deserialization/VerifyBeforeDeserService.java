package aviatorlab.deserialization;

import java.io.ByteArrayInputStream;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.security.MessageDigest;
import java.util.Arrays;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** DESER-019 (vulnerable + safe twin): deserializes bytes BEFORE verifying HMAC signature. */
public class VerifyBeforeDeserService {
    public Object readBeforeVerify(byte[] payload, byte[] mac, byte[] key) throws Exception {
        Object obj;
        try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(payload))) {
            obj = ois.readObject(); // Vulnerable: parses untrusted object stream BEFORE HMAC check!
        }
        if (!MessageDigest.isEqual(hmac(payload, key), mac)) {
            throw new SecurityException("MAC mismatch");
        }
        return obj;
    }

    public static byte[] hmac(byte[] payload, byte[] key) throws Exception {
        Mac m = Mac.getInstance("HmacSHA256");
        m.init(new SecretKeySpec(key, "HmacSHA256"));
        return m.doFinal(payload);
    }

    public static final class SafeControl {
        public Object readAfterVerify(byte[] payload, byte[] mac, byte[] key) throws Exception {
            if (payload == null || payload.length > 4096 || mac == null) {
                throw new IllegalArgumentException("Payload out of bounds");
            }
            if (!MessageDigest.isEqual(hmac(payload, key), mac)) {
                throw new SecurityException("MAC mismatch; stream never constructed");
            }
            try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(payload))) {
                ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter(
                        "maxdepth=2;maxrefs=10;maxarray=16;maxbytes=4096;"
                                + FilterDefaultRejectService.SafeItemDto.class.getName() + ";!*"));
                return ois.readObject();
            }
        }
    }
}
