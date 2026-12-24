package aviatorlab.deserialization;

import java.io.ObjectInputFilter;

/** DESER-014 (vulnerable + safe twin): local filter overwrites global filter instead of merging. */
public class FilterCompositionService {
    public ObjectInputFilter composeOverwrite(ObjectInputFilter global, ObjectInputFilter local) {
        return local; // Vulnerable: silently discards global rejection policy!
    }

    public static final class SafeControl {
        public ObjectInputFilter composeMerged(ObjectInputFilter global, ObjectInputFilter local) {
            ObjectInputFilter merged = ObjectInputFilter.merge(local, global);
            return info -> {
                ObjectInputFilter.Status st = merged.checkInput(info);
                return st == ObjectInputFilter.Status.ALLOWED ? ObjectInputFilter.Status.ALLOWED : ObjectInputFilter.Status.REJECTED;
            };
        }
    }
}
