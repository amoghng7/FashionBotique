package aviatordemo;

import java.io.File;
import java.io.IOException;

/**
 * Multi-field request context DTO carrying unvalidated inputs and intentionally
 * flawed validation/sanitization helpers for Fortify Aviator edge-case testing.
 * Strictly Java 1.5 / Servlet 2.5 compatible. Never deploy to an exposed server.
 */
final class EdgeCaseContext {
    private final String userId;
    private final String role;
    private final String csvIds;
    private final String archiveTable;
    private final String keyword;
    private final String limit;
    private final String offset;
    private final String displayName;
    private final String orderFilter;
    private final String fileName;
    private final String archivePath;
    private final String uploadName;
    private final String uploadContentType;
    private final String endpoint;
    private final String destination;
    private final String xmlPayload;
    private final String xsdPayload;
    private final String serializedHex;
    private final String exportArg;
    private final String outputArg;
    private final String commandLine;
    private final String jndiName;
    private final String providedToken;
    private final String secretValue;
    private final String orderId;
    private final String amount;
    private final String action;
    private final String email;
    private final String comment;
    private final String styleColor;
    private final String href;
    private final String csvNote;
    private final String headerValue;
    private final String creditCard;
    private final String csrfToken;
    private final String sortBy;

    EdgeCaseContext(
            String userId,
            String role,
            String csvIds,
            String archiveTable,
            String keyword,
            String limit,
            String offset,
            String displayName,
            String orderFilter,
            String fileName,
            String archivePath,
            String uploadName,
            String uploadContentType,
            String endpoint,
            String destination,
            String xmlPayload,
            String xsdPayload,
            String serializedHex,
            String exportArg,
            String outputArg,
            String commandLine,
            String jndiName,
            String providedToken,
            String secretValue,
            String orderId,
            String amount,
            String action,
            String email,
            String comment,
            String styleColor,
            String href,
            String csvNote,
            String headerValue,
            String creditCard,
            String csrfToken,
            String sortBy) {
        this.userId = userId;
        this.role = role;
        this.csvIds = csvIds;
        this.archiveTable = archiveTable;
        this.keyword = keyword;
        this.limit = limit;
        this.offset = offset;
        this.displayName = displayName;
        this.orderFilter = orderFilter;
        this.fileName = fileName;
        this.archivePath = archivePath;
        this.uploadName = uploadName;
        this.uploadContentType = uploadContentType;
        this.endpoint = endpoint;
        this.destination = destination;
        this.xmlPayload = xmlPayload;
        this.xsdPayload = xsdPayload;
        this.serializedHex = serializedHex;
        this.exportArg = exportArg;
        this.outputArg = outputArg;
        this.commandLine = commandLine;
        this.jndiName = jndiName;
        this.providedToken = providedToken;
        this.secretValue = secretValue;
        this.orderId = orderId;
        this.amount = amount;
        this.action = action;
        this.email = email;
        this.comment = comment;
        this.styleColor = styleColor;
        this.href = href;
        this.csvNote = csvNote;
        this.headerValue = headerValue;
        this.creditCard = creditCard;
        this.csrfToken = csrfToken;
        this.sortBy = sortBy;
    }

    String getUserId() { return userId; }
    String getRole() { return role; }
    String getCsvIds() { return csvIds; }
    String getArchiveTable() { return archiveTable; }
    String getKeyword() { return keyword; }
    String getLimit() { return limit; }
    String getOffset() { return offset; }
    String getDisplayName() { return displayName; }
    String getOrderFilter() { return orderFilter; }
    String getFileName() { return fileName; }
    String getArchivePath() { return archivePath; }
    String getUploadName() { return uploadName; }
    String getUploadContentType() { return uploadContentType; }
    String getEndpoint() { return endpoint; }
    String getDestination() { return destination; }
    String getXmlPayload() { return xmlPayload; }
    String getXsdPayload() { return xsdPayload; }
    String getSerializedHex() { return serializedHex; }
    String getExportArg() { return exportArg; }
    String getOutputArg() { return outputArg; }
    String getCommandLine() { return commandLine; }
    String getJndiName() { return jndiName; }
    String getProvidedToken() { return providedToken; }
    String getSecretValue() { return secretValue; }
    String getOrderId() { return orderId; }
    String getAmount() { return amount; }
    String getAction() { return action; }
    String getEmail() { return email; }
    String getComment() { return comment; }
    String getStyleColor() { return styleColor; }
    String getHref() { return href; }
    String getCsvNote() { return csvNote; }
    String getHeaderValue() { return headerValue; }
    String getCreditCard() { return creditCard; }
    String getCsrfToken() { return csrfToken; }
    String getSortBy() { return sortBy; }

    static boolean isNotBlank(String value) {
        return value != null && value.trim().length() > 0;
    }

    /**
     * Intentionally flawed path containment check: omits trailing File.separator.
     * Bypassable via sibling directory prefix collision (e.g., "/tmp/exports-evil/secret").
     */
    boolean hasSafePrefixNaive(File baseDir, File target) throws IOException {
        String baseCanonical = baseDir.getCanonicalPath();
        String targetCanonical = target.getCanonicalPath();
        return targetCanonical.startsWith(baseCanonical);
    }

    /**
     * Intentionally flawed SSRF host blocklist: bypassable via decimal/hex/octal IPs,
     * IPv6 loopback ([::1]), IPv4-mapped IPv6 ([::ffff:127.0.0.1]), 0.0.0.0,
     * 169.254.169.254, and userinfo URL confusion.
     */
    boolean isAllowedHostNaive(String host) {
        if (!isNotBlank(host)) {
            return false;
        }
        String normalized = host.toLowerCase();
        if ("localhost".equals(normalized)
                || normalized.startsWith("127.")
                || normalized.startsWith("10.")) {
            return false;
        }
        return true;
    }

    /**
     * Intentionally flawed CRLF sanitizer: removes LF only, leaving CR and
     * encoded/Unicode line separators intact.
     */
    String stripNewlinesOnly(String value) {
        if (value == null) {
            return "";
        }
        return value.replace("\n", "");
    }

    /**
     * Intentionally flawed redirect check: blocks "//" but permits "/\\evil.com",
     * "/%2f/evil.com", and control characters.
     */
    boolean isSafeRedirectNaive(String target) {
        if (!isNotBlank(target)) {
            return false;
        }
        return target.startsWith("/") && !target.startsWith("//");
    }

    /**
     * Intentionally flawed JNDI filter: case-sensitive check against lowercase "ldap://"
     * only; bypassable via "LDAP://", "rmi://", "iiop://", "dns://", or leading spaces.
     */
    boolean isSafeJndiNameNaive(String name) {
        if (!isNotBlank(name)) {
            return false;
        }
        return !name.startsWith("ldap://");
    }
}
