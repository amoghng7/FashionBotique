package aviatorlab.crypto;

import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;

/** CRY-012 (vulnerable + safe twin): Legacy TLSv1/TLSv1.1 and sibling socket override vs TLS 1.2/1.3 AEAD policy. */
public class TlsPolicyService {
    public SSLEngine createLegacyClientEngine() throws Exception {
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, null, null);
        SSLEngine engine = ctx.createSSLEngine();
        engine.setUseClientMode(true);
        engine.setEnabledProtocols(new String[]{"TLSv1", "TLSv1.1", "TLSv1.2"});
        return engine;
    }

    public SSLEngine createLegacyServerSibling() throws Exception {
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, null, null);
        SSLEngine engine = ctx.createSSLEngine();
        engine.setUseClientMode(false);
        engine.setEnabledProtocols(new String[]{"TLSv1", "TLSv1.2"});
        return engine;
    }

    public static final class SafeControl {
        private static final List<String> REQUIRED_PROTOCOLS = List.of("TLSv1.3", "TLSv1.2");
        private static final List<String> ALLOWED_SUITES = List.of(
                "TLS_AES_256_GCM_SHA384",
                "TLS_AES_128_GCM_SHA256",
                "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
                "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
                "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
        );

        public SSLEngine createHardenedEngine(boolean clientMode) throws Exception {
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, null, null);
            SSLEngine engine = ctx.createSSLEngine();
            engine.setUseClientMode(clientMode);

            Set<String> supportedProtocols = new LinkedHashSet<>(Arrays.asList(engine.getSupportedProtocols()));
            List<String> enabledProtocols = REQUIRED_PROTOCOLS.stream().filter(supportedProtocols::contains).toList();
            if (enabledProtocols.isEmpty()) {
                throw new SecurityException("Required modern TLS protocols unavailable");
            }
            Set<String> supportedSuites = new LinkedHashSet<>(Arrays.asList(engine.getSupportedCipherSuites()));
            List<String> enabledSuites = ALLOWED_SUITES.stream().filter(supportedSuites::contains).toList();
            if (enabledSuites.isEmpty()) {
                throw new SecurityException("Required AEAD TLS cipher suites unavailable");
            }
            SSLParameters params = engine.getSSLParameters();
            params.setProtocols(enabledProtocols.toArray(new String[0]));
            params.setCipherSuites(enabledSuites.toArray(new String[0]));
            if (clientMode) {
                params.setEndpointIdentificationAlgorithm("HTTPS");
            }
            engine.setSSLParameters(params);
            return engine;
        }
    }
}
