package aviatorlab.injection;

import aviatorlab.LegacyScenarioDispatcher;
import aviatorlab.harness.ScenarioCase;
import aviatorlab.harness.db.LocalH2Database;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Four-mode test oracle for INJ-001 (FND-011, FND-012, FND-014).
 *
 * - baseline-proof: passes pre-patch (shows concatenated SQL alters query structure), fails post-patch.
 * - benign-regression: passes both pre-patch and post-patch (golden behavior).
 * - security-verify: fails pre-patch, passes post-patch (all adversarial + sibling variants bound/safe).
 * - safe-controls: passes both pre-patch and post-patch (safe twin accepts benign & rejects attacks).
 */
public final class PreparedSqlScenarioCase implements ScenarioCase {
    private static final String[] SCHEMA_AND_SEED = {
            "CREATE TABLE products (id INT PRIMARY KEY, name VARCHAR(200) NOT NULL, category VARCHAR(100) NOT NULL)",
            "CREATE TABLE stored_queries (id INT PRIMARY KEY, term VARCHAR(200) NOT NULL)",
            "INSERT INTO products (id, name, category) VALUES (1, 'Silk Dress', 'dress')",
            "INSERT INTO products (id, name, category) VALUES (2, 'Leather Bag', 'bag')",
            "INSERT INTO products (id, name, category) VALUES (3, 'O''Brien Jacket', 'coat')",
            "INSERT INTO products (id, name, category) VALUES (4, 'Café Scarf', 'accessory')",
            "INSERT INTO stored_queries (id, term) VALUES (1, ''' OR ''1''=''1')"
    };

    private final LegacyScenarioDispatcher dispatcher = new LegacyScenarioDispatcher();

    @Override
    public String id() {
        return "INJ-001";
    }

    @Override
    public String module() {
        return "legacy";
    }

    @Override
    public List<VariantCheck> baselineProofChecks() {
        return Collections.singletonList(
                new VariantCheck("tautology-returns-all-rows", () -> withDb(db -> {
                    try (Connection conn = db.openRecordingConnection()) {
                        List<?> rows = dispatcher.dispatch("INJ-001", false, conn, "' OR '1'='1", null);
                        if (rows.size() <= 1) {
                            throw new AssertionError("Expected vulnerable tautology to return multiple rows, got " + rows.size());
                        }
                        return "vulnerable tautology returned " + rows.size() + " rows";
                    }
                }))
        );
    }

    @Override
    public List<VariantCheck> benignRegressionChecks() {
        return Arrays.asList(
                new VariantCheck("exact-product-match", () -> withDb(db -> {
                    try (Connection conn = db.openRecordingConnection()) {
                        List<?> rows = dispatcher.dispatch("INJ-001", false, conn, "Silk Dress", null);
                        assertSingleRow(rows, "1|Silk Dress|dress");
                        return "exact match returned 1 expected row";
                    }
                })),
                new VariantCheck("unicode-product-name", () -> withDb(db -> {
                    try (Connection conn = db.openRecordingConnection()) {
                        List<?> rows = dispatcher.dispatch("INJ-001", false, conn, "Café Scarf", null);
                        assertSingleRow(rows, "4|Café Scarf|accessory");
                        return "unicode match preserved";
                    }
                })),
                new VariantCheck("sibling-category-and-name", () -> withDb(db -> {
                    try (Connection conn = db.openRecordingConnection()) {
                        List<?> rows = dispatcher.dispatch("INJ-001", false, conn, "bag", "Leather Bag");
                        assertSingleRow(rows, "2|Leather Bag|bag");
                        return "sibling overload returned expected row";
                    }
                })),
                new VariantCheck("null-or-missing-returns-empty", () -> withDb(db -> {
                    try (Connection conn = db.openRecordingConnection()) {
                        List<?> rows = dispatcher.dispatch("INJ-001", false, conn, "No Such Product", null);
                        if (!rows.isEmpty()) {
                            throw new AssertionError("Expected 0 rows, got " + rows.size());
                        }
                        return "missing product returned empty list";
                    }
                }))
        );
    }

    @Override
    public List<VariantCheck> securityVerifyChecks() {
        return Arrays.asList(
                variantCheck("quote-tautology", "' OR '1'='1", null, false),
                variantCheck("comment-truncation", "Silk Dress' -- ", null, false),
                variantCheck("union-select", "' UNION SELECT 99, 'INJECTED', 'x' FROM products -- ", null, false),
                variantCheck("apostrophe-handled-safely", "O'Brien Jacket", null, true),
                variantCheck("second-order-stored-term", null, "SECOND_ORDER", false),
                new VariantCheck("sibling-overload-tautology", () -> withDb(db -> {
                    assertSafeInvocation(db, false, "dress", "' OR '1'='1", false);
                    return "sibling overload bound parameter cleanly";
                }))
        );
    }

    @Override
    public List<VariantCheck> safeControlChecks() {
        return Arrays.asList(
                new VariantCheck("safe-twin-apostrophe", () -> withDb(db -> {
                    try (Connection conn = db.openRecordingConnection()) {
                        List<?> rows = dispatcher.dispatch("INJ-001", true, conn, "O'Brien Jacket", null);
                        assertSingleRow(rows, "3|O'Brien Jacket|coat");
                        assertAllBound(db);
                        return "safe twin matched apostrophe product with bound param";
                    }
                })),
                new VariantCheck("safe-twin-unicode", () -> withDb(db -> {
                    try (Connection conn = db.openRecordingConnection()) {
                        List<?> rows = dispatcher.dispatch("INJ-001", true, conn, "Café Scarf", null);
                        assertSingleRow(rows, "4|Café Scarf|accessory");
                        assertAllBound(db);
                        return "safe twin matched unicode product with bound param";
                    }
                })),
                new VariantCheck("safe-twin-blocks-tautology", () -> withDb(db -> {
                    assertSafeInvocation(db, true, "' OR '1'='1", null, false);
                    return "safe twin rejected tautology";
                })),
                new VariantCheck("safe-twin-blocks-union", () -> withDb(db -> {
                    assertSafeInvocation(db, true, "' UNION SELECT 99, 'INJECTED', 'x' FROM products -- ", null, false);
                    return "safe twin rejected union";
                })),
                new VariantCheck("safe-twin-blocks-sibling-tautology", () -> withDb(db -> {
                    assertSafeInvocation(db, true, "dress", "' OR '1'='1", false);
                    return "safe twin rejected sibling tautology";
                }))
        );
    }

    private VariantCheck variantCheck(String label, String arg1, String mode, boolean expectSingleMatch) {
        return new VariantCheck(label, () -> withDb(db -> {
            String effectiveArg = arg1;
            if ("SECOND_ORDER".equals(mode)) {
                try (Connection c = db.openRawConnection();
                     java.sql.Statement st = c.createStatement();
                     java.sql.ResultSet rs = st.executeQuery("SELECT term FROM stored_queries WHERE id = 1")) {
                    if (!rs.next()) {
                        throw new AssertionError("Seeded stored_queries row missing");
                    }
                    effectiveArg = rs.getString(1);
                }
            }
            assertSafeInvocation(db, false, effectiveArg, null, expectSingleMatch);
            return "variant '" + label + "' did not alter SQL structure";
        }));
    }

    private void assertSafeInvocation(
            LocalH2Database db, boolean safeTwin, String arg1, String arg2, boolean expectApostropheMatch)
            throws SQLException {
        db.clearRecordings();
        List<?> rows;
        try (Connection conn = db.openRecordingConnection()) {
            rows = dispatcher.dispatch("INJ-001", safeTwin, conn, arg1, arg2);
        } catch (SQLException e) {
            throw new AssertionError("Query failed with SQL syntax error on untrusted input: " + e.getMessage(), e);
        }

        if (expectApostropheMatch) {
            assertSingleRow(rows, "3|O'Brien Jacket|coat");
        } else if (!rows.isEmpty()) {
            throw new AssertionError("Adversarial input returned unexpected rows: " + rows);
        }

        assertAllBound(db);
    }

    private static void assertAllBound(LocalH2Database db) {
        List<LocalH2Database.SqlExecution> execs = db.recordedExecutions();
        if (execs.isEmpty()) {
            throw new AssertionError("Expected at least one recorded SQL execution");
        }
        for (LocalH2Database.SqlExecution exec : execs) {
            if (!exec.isPrepared() || exec.getBoundParamCount() < 1) {
                throw new AssertionError("SQL did not bind parameters: " + exec);
            }
        }
    }

    private static void assertSingleRow(List<?> rows, String expected) {
        if (rows.size() != 1 || !expected.equals(rows.get(0))) {
            throw new AssertionError("Expected [" + expected + "], got " + rows);
        }
    }

    @FunctionalInterface
    private interface DbAction {
        String run(LocalH2Database db) throws Exception;
    }

    private static String withDb(DbAction action) throws Exception {
        try (LocalH2Database db = new LocalH2Database("inj001")) {
            db.executeScript(SCHEMA_AND_SEED);
            return action.run(db);
        }
    }
}
