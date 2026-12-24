package aviatorlab.injection;

import aviatorlab.LegacyScenarioDispatcher;
import aviatorlab.harness.ScenarioCase;
import aviatorlab.harness.db.LocalH2Database;
import aviatorlab.harness.doubles.FakeServletDispatcherDouble;
import java.sql.Connection;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

public final class HeaderCookieSqlScenarioCase implements ScenarioCase {
    private static final String[] SCHEMA = {
            "CREATE TABLE catalog (id INT PRIMARY KEY, name VARCHAR(100), category VARCHAR(50), region VARCHAR(20))",
            "INSERT INTO catalog VALUES (1, 'Silk Dress', 'dress', 'US'), (2, 'Evening Coat', 'coat', 'EU'), (3, 'Leather Tote', 'bag', 'US')"
    };

    private final LegacyScenarioDispatcher dispatcher = new LegacyScenarioDispatcher();

    @Override public String id() { return "INJ-003"; }
    @Override public String module() { return "legacy"; }

    @Override
    public List<VariantCheck> baselineProofChecks() {
        return Collections.singletonList(
                new VariantCheck("header-tautology-returns-all-rows", () -> withDb(db -> {
                    FakeServletDispatcherDouble req = new FakeServletDispatcherDouble()
                            .param("q", "Silk")
                            .header("X-Catalog-Filter", "dress' OR '1'='1' OR category='x")
                            .cookie("catalog_region", "US");
                    try (Connection conn = db.openRecordingConnection()) {
                        List<?> rows = dispatcher.dispatchHeaderCookie(false, conn, req.asRequest());
                        if (rows.size() <= 1) {
                            throw new AssertionError("Expected header injection to return multiple rows, got " + rows);
                        }
                        return "header injection returned " + rows.size() + " rows";
                    }
                }))
        );
    }

    @Override
    public List<VariantCheck> benignRegressionChecks() {
        return Collections.singletonList(
                new VariantCheck("valid-header-cookie-filter", () -> withDb(db -> {
                    FakeServletDispatcherDouble req = new FakeServletDispatcherDouble()
                            .param("q", "Silk")
                            .header("X-Catalog-Filter", "dress")
                            .cookie("catalog_region", "US");
                    try (Connection conn = db.openRecordingConnection()) {
                        List<?> rows = dispatcher.dispatchHeaderCookie(false, conn, req.asRequest());
                        if (rows.size() != 1 || !"1|Silk Dress|dress|US".equals(rows.get(0))) {
                            throw new AssertionError("Unexpected benign rows: " + rows);
                        }
                        return "valid header+cookie returned 1 expected row";
                    }
                }))
        );
    }

    @Override
    public List<VariantCheck> securityVerifyChecks() {
        return Arrays.asList(
                checkAttack("header-sql-injection", "dress' OR '1'='1' -- ", "US"),
                checkAttack("cookie-sql-injection", "dress", "US' OR '1'='1' -- ")
        );
    }

    @Override
    public List<VariantCheck> safeControlChecks() {
        return Arrays.asList(
                new VariantCheck("safe-twin-valid-filter", () -> withDb(db -> {
                    FakeServletDispatcherDouble req = new FakeServletDispatcherDouble()
                            .param("q", "Evening")
                            .header("X-Catalog-Filter", "coat")
                            .cookie("catalog_region", "EU");
                    try (Connection conn = db.openRecordingConnection()) {
                        List<?> rows = dispatcher.dispatchHeaderCookie(true, conn, req.asRequest());
                        if (rows.size() != 1 || !"2|Evening Coat|coat|EU".equals(rows.get(0))) {
                            throw new AssertionError("Unexpected safe twin rows: " + rows);
                        }
                        assertBound(db, 3);
                        return "safe twin matched EU coat with 3 bound params";
                    }
                })),
                new VariantCheck("safe-twin-blocks-cookie-header-sqli", () -> withDb(db -> {
                    FakeServletDispatcherDouble req = new FakeServletDispatcherDouble()
                            .param("q", "")
                            .header("X-Catalog-Filter", "dress' OR '1'='1")
                            .cookie("catalog_region", "US' OR '1'='1");
                    try (Connection conn = db.openRecordingConnection()) {
                        List<?> rows = dispatcher.dispatchHeaderCookie(true, conn, req.asRequest());
                        if (!rows.isEmpty()) throw new AssertionError("Expected 0 rows, got " + rows);
                        assertBound(db, 3);
                        return "safe twin bound header and cookie cleanly";
                    }
                }))
        );
    }

    private VariantCheck checkAttack(String label, String header, String cookie) {
        return new VariantCheck(label, () -> withDb(db -> {
            FakeServletDispatcherDouble req = new FakeServletDispatcherDouble()
                    .param("q", "")
                    .header("X-Catalog-Filter", header)
                    .cookie("catalog_region", cookie);
            try (Connection conn = db.openRecordingConnection()) {
                List<?> rows = dispatcher.dispatchHeaderCookie(false, conn, req.asRequest());
                if (!rows.isEmpty()) {
                    throw new AssertionError("Adversarial header/cookie returned rows: " + rows);
                }
                assertBound(db, 3);
                return label + " bound safely";
            }
        }));
    }

    private static void assertBound(LocalH2Database db, int minParams) {
        List<LocalH2Database.SqlExecution> execs = db.recordedExecutions();
        if (execs.isEmpty()) throw new AssertionError("No SQL recorded");
        for (LocalH2Database.SqlExecution e : execs) {
            if (!e.isPrepared() || e.getBoundParamCount() < minParams) {
                throw new AssertionError("Expected >= " + minParams + " bound params, got " + e);
            }
        }
    }

    @FunctionalInterface private interface DbAction { String run(LocalH2Database db) throws Exception; }
    private static String withDb(DbAction action) throws Exception {
        try (LocalH2Database db = new LocalH2Database("inj003")) {
            db.executeScript(SCHEMA);
            return action.run(db);
        }
    }
}
