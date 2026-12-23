package aviatordemo;

/**
 * Multi-field request context DTO carrying intentionally unvalidated inputs
 * and flawed helper methods for Fortify Aviator remediation testing only.
 * Never deploy this package to an exposed server.
 */
final class DemoRequestContext {
    private final String userId;
    private final String category;
    private final String keyword;
    private final String minPrice;
    private final String sortBy;
    private final String sortDir;
    private final String endpoint;
    private final String reportFormat;
    private final String targetName;
    private final String archivePath;
    private final String exportName;
    private final String serializedHex;
    private final String department;
    private final String sku;
    private final String tier;
    private final String payload;
    private final String xslt;
    private final String destination;
    private final String handlerClass;
    private final String role;
    private final String theme;

    DemoRequestContext(
            String userId,
            String category,
            String keyword,
            String minPrice,
            String sortBy,
            String sortDir,
            String endpoint,
            String reportFormat,
            String targetName,
            String archivePath,
            String exportName,
            String serializedHex,
            String department,
            String sku,
            String tier,
            String payload,
            String xslt,
            String destination,
            String handlerClass,
            String role,
            String theme) {
        this.userId = userId;
        this.category = category;
        this.keyword = keyword;
        this.minPrice = minPrice;
        this.sortBy = sortBy;
        this.sortDir = sortDir;
        this.endpoint = endpoint;
        this.reportFormat = reportFormat;
        this.targetName = targetName;
        this.archivePath = archivePath;
        this.exportName = exportName;
        this.serializedHex = serializedHex;
        this.department = department;
        this.sku = sku;
        this.tier = tier;
        this.payload = payload;
        this.xslt = xslt;
        this.destination = destination;
        this.handlerClass = handlerClass;
        this.role = role;
        this.theme = theme;
    }

    String getUserId() {
        return userId;
    }

    String getCategory() {
        return category;
    }

    String getKeyword() {
        return keyword;
    }

    String getMinPrice() {
        return minPrice;
    }

    String getSortBy() {
        return sortBy;
    }

    String getSortDir() {
        return sortDir;
    }

    String getEndpoint() {
        return endpoint;
    }

    String getReportFormat() {
        return reportFormat;
    }

    String getTargetName() {
        return targetName;
    }

    String getArchivePath() {
        return archivePath;
    }

    String getExportName() {
        return exportName;
    }

    String getSerializedHex() {
        return serializedHex;
    }

    String getDepartment() {
        return department;
    }

    String getSku() {
        return sku;
    }

    String getTier() {
        return tier;
    }

    String getPayload() {
        return payload;
    }

    String getXslt() {
        return xslt;
    }

    String getDestination() {
        return destination;
    }

    String getHandlerClass() {
        return handlerClass;
    }

    String getRole() {
        return role;
    }

    String getTheme() {
        return theme;
    }

    static boolean isNotBlank(String value) {
        return value != null && value.trim().length() > 0;
    }

    /**
     * Intentionally flawed single-pass sanitizer: bypassable via inputs like "....//".
     */
    String stripTraversalOnce(String value) {
        if (value == null) {
            return "";
        }
        return value.replace("../", "").replace("..\\", "");
    }

    /**
     * Intentionally flawed redirect check: bypassable via "//evil.com" or
     * "https://evil.com/?fashionbotique.example".
     */
    boolean looksLikeInternalRedirect(String target) {
        if (!isNotBlank(target)) {
            return false;
        }
        return target.startsWith("/") || target.indexOf("fashionbotique.example") >= 0;
    }
}
