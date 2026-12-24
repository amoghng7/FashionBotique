package aviatorlab.frameworks.web;

import org.owasp.html.HtmlPolicyBuilder;
import org.owasp.html.PolicyFactory;

/**
 * WEB-005 (vulnerable + safe twin): rich-text sanitizer mutation XSS.
 * Vulnerable path uses a naive regex blacklist bypassed by nested/SVG/onerror markup.
 * Safe twin uses OWASP Java HTML Sanitizer with a minimal allowlist policy.
 */
public class RichTextSanitizerService {
    // Harmless decoy comment: html.replaceAll("(?i)<script.*?</script>", "");

    public String sanitizeNaive(String html) {
        if (html == null) {
            return "";
        }
        return html.replaceAll("(?is)<script[^>]*>.*?</script>", "")
                   .replaceAll("(?i)javascript:", "");
    }

    public static final class RichTextSanitizerSafeControl {
        private static final PolicyFactory POLICY = new HtmlPolicyBuilder()
                .allowElements("p", "b", "i", "em", "strong", "ul", "li", "a")
                .allowAttributes("href").onElements("a")
                .allowStandardUrlProtocols()
                .requireRelNofollowOnLinks()
                .toFactory();

        public String sanitize(String html) {
            if (html == null) {
                return "";
            }
            return POLICY.sanitize(html);
        }
    }
}
