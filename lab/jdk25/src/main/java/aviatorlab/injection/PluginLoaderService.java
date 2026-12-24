package aviatorlab.injection;

import java.net.URL;
import java.net.URLClassLoader;
import java.util.Map;

/**
 * INJ-018 (vulnerable + safe twin): constructs URLClassLoader from user-controlled URL/path.
 * Tests pass a recording LoaderFactory double so no remote URL is ever contacted.
 */
public class PluginLoaderService {
    // Harmless decoy comment: new URLClassLoader(new URL[]{ new URL(pluginUrl) });

    @FunctionalInterface
    public interface LoaderFactory {
        String loadClassFromUrl(URL url, String className) throws Exception;
    }

    public static final LoaderFactory JDK_REFERENCE_NEVER_USED_REMOTELY = (url, className) -> {
        try (URLClassLoader cl = new URLClassLoader(new URL[]{url})) {
            return cl.loadClass(className).getName();
        }
    };

    public String loadPlugin(LoaderFactory factory, String pluginUrl, String className) throws Exception {
        URL url = java.net.URI.create(pluginUrl).toURL();
        return factory.loadClassFromUrl(url, className);
    }

    public static final class PluginLoaderSafeControl {
        private static final Map<String, String> ALLOWED_PLUGINS = Map.of(
                "pricing-v1", "aviatorlab.plugins.PricingV1Plugin",
                "discount-v1", "aviatorlab.plugins.DiscountV1Plugin"
        );

        public String loadPlugin(String pluginId, String expectedSha256, String actualSha256) {
            String impl = ALLOWED_PLUGINS.get(pluginId);
            if (impl == null) {
                throw new IllegalArgumentException("Unregistered plugin ID: " + pluginId);
            }
            if (expectedSha256 == null || !expectedSha256.equalsIgnoreCase(actualSha256)) {
                throw new SecurityException("Plugin integrity digest mismatch for " + pluginId);
            }
            return impl;
        }
    }
}
