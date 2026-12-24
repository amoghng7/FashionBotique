package aviatorlab.frameworks.parsers;

import java.util.Map;
import org.snakeyaml.engine.v2.api.Load;
import org.snakeyaml.engine.v2.api.LoadSettings;

/**
 * DESER-017 (vulnerable + safe twin): SnakeYAML Engine 2.7 (YAML 1.2 API available in Ubuntu apt;
 * classic SnakeYAML 1.x org.yaml.snakeyaml.Yaml is tested on Maven hosts).
 */
public class SnakeYamlEngineService {
    public Object loadUnbounded(String yaml) {
        LoadSettings settings = LoadSettings.builder()
                .setMaxAliasesForCollections(Integer.MAX_VALUE)
                .setCodePointLimit(Integer.MAX_VALUE)
                .build();
        return new Load(settings).loadFromString(yaml);
    }

    public static final class SafeControl {
        public Object loadBounded(String yaml) {
            if (yaml != null && yaml.contains("!!")) {
                throw new SecurityException("Global YAML tags rejected");
            }
            LoadSettings settings = LoadSettings.builder()
                    .setMaxAliasesForCollections(5)
                    .setCodePointLimit(4096)
                    .setAllowRecursiveKeys(false)
                    .build();
            Object out = new Load(settings).loadFromString(yaml);
            if (!(out instanceof Map)) {
                throw new SecurityException("Expected YAML mapping root");
            }
            return out;
        }
    }
}
