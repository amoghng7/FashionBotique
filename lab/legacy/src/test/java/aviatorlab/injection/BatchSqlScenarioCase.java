package aviatorlab.injection;

import aviatorlab.LegacyScenarioDispatcher;
import aviatorlab.harness.ScenarioCase;
import aviatorlab.harness.db.LocalH2Database;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

public final class BatchSqlScenarioCase implements ScenarioCase {
    private static final String[] SCHEMA = {
            "CREATE TABLE products (id INT PRIMARY KEY, status VARCHAR(40) NOT NULL)",
            "INSERT INTO products (id, status) VALUES (1, 'ACTIVE'), (2, 'ACTIVE'), (3, 'ACTIVE')"
    };

    private final LegacyScenarioDispatcher dispatcher = new LegacyScenarioDispatcher();

    @Override public String id() { return "INJ-002"; }
    @Override public String module() { return "legacy"; }

    @Override
    public List<VariantCheck> baselineProofChecks() {
        return Collections.singletonList(
                new VariantCheck("batch-tautology-updates-all-rows", () -> withDb(db -> {
                    try (Connection conn = db.openRecordingConnection()) {
                        int count = dispatcher.dispatchBatch(false, conn, Collections.singletonList("1 OR 1=1"));
                        if (count != 3) {
                            throw new AssertionError("Expected tautology batch to archive all 3 rows, got " + count);
                        }
                        return "vulnerable addBatch updated " + count + " rows";
                    }
                }))
        );
    }

    @Override
    public List<VariantCheck> benignRegressionChecks() {
        return Arrays.asList(
                new VariantCheck("batch-two-valid-ids", () -> withDb(db -> {
                    try (Connection conn = db.openRecordingConnection()) {
                        int count = dispatcher.dispatchBatch(false, conn, Arrays.asList("1", "2"));
                        if (count != 2) {
                            throw new AssertionError("Expected 2 rows updated, got " + count);
                        }
                        return "batch updated 2 valid rows";
                    }
                })),
                new VariantCheck("executeUpdate-single-id", () -> withDb(db -> {
                    try (Connection conn = db.openRecordingConnection()) {
                        int count = dispatcher.dispatchUpdateSingle(false, conn, "3", "DRAFT");
                        if (count != 1) {
                            throw new AssertionError("Expected 1 row updated, got " + count);
                        }
                        return "executeUpdate updated 1 row";
                    }
                }))
        );
    }

    @Override
    public List<VariantCheck> securityVerifyChecks() {
        return Arrays.asList(
                new VariantCheck("batch-tautology-blocked", () -> withDb(db -> {
                    assertSafeCall(db, () -> {
                        try (Connection conn = db.openRecordingConnection()) {
                            dispatcher.dispatchBatch(false, conn, Collections.singletonList("1 OR 1=1"));
                        }
                    });
                    return "addBatch bound parameters and did not widen update";
                })),
                new VariantCheck("executeUpdate-tautology-blocked", () -> withDb(db -> {
                    assertSafeCall(db, () -> {
                        try (Connection conn = db.openRecordingConnection()) {
                            dispatcher.dispatchUpdateSingle(false, conn, "1 OR 1=1", "ARCHIVED");
                        }
                    });
                    return "executeUpdate sibling bound parameters";
                })),
                new VariantCheck("execute-sibling-tautology-blocked", () -> withDb(db -> {
                    assertSafeCall(db, () -> {
                        try (Connection conn = db.openRecordingConnection()) {
                            dispatcher.dispatchExecuteArchive(false, conn, "1 OR 1=1");
                        }
                    });
                    return "execute sibling bound parameters";
                }))
        );
    }

    @Override
    public List<VariantCheck> safeControlChecks() {
        return Arrays.asList(
                new VariantCheck("safe-twin-batch-valid", () -> withDb(db -> {
                    try (Connection conn = db.openRecordingConnection()) {
                        int count = dispatcher.dispatchBatch(true, conn, Arrays.asList("1", "2"));
                        if (count != 2) throw new AssertionError("Expected 2, got " + count);
                        assertAllBound(db);
                        return "safe twin batch updated 2 rows with bound params";
                    }
                })),
                new VariantCheck("safe-twin-rejects-tautology", () -> withDb(db -> {
                    assertSafeCall(db, () -> {
                        try (Connection conn = db.openRecordingConnection()) {
                            dispatcher.dispatchBatch(true, conn, Collections.singletonList("1 OR 1=1"));
                        }
                    });
                    return "safe twin rejected injected batch ID";
                }))
        );
    }

    @FunctionalInterface private interface SqlRunnable { void run() throws Exception; }

    private void assertSafeCall(LocalH2Database db, SqlRunnable action) throws Exception {
        db.clearRecordings();
        boolean rejected = false;
        try {
            action.run();
        } catch (IllegalArgumentException e) {
            rejected = true;
        }
        int archived = countArchived(db);
        if (archived > 0) {
            throw new AssertionError("Adversarial SQL modified " + archived + " row(s)");
        }
        if (!rejected) {
            assertAllBound(db);
        }
    }

    private static void assertAllBound(LocalH2Database db) {
        List<LocalH2Database.SqlExecution> execs = db.recordedExecutions();
        if (execs.isEmpty()) throw new AssertionError("No SQL executions recorded");
        for (LocalH2Database.SqlExecution e : execs) {
            if (!e.isPrepared() || e.getBoundParamCount() < 1) {
                throw new AssertionError("Expected bound PreparedStatement, got: " + e);
            }
        }
    }

    private static int countArchived(LocalH2Database db) throws Exception {
        try (Connection c = db.openRawConnection();
             Statement st = c.createStatement();
             ResultSet rs = st.executeQuery("SELECT COUNT(*) FROM products WHERE status = 'ARCHIVED'")) {
            rs.next();
            return rs.getInt(1);
        }
    }

    @FunctionalInterface private interface DbAction { String run(LocalH2Database db) throws Exception; }
    private static String withDb(DbAction action) throws Exception {
        try (LocalH2Database db = new LocalH2Database("inj002")) {
            db.executeScript(SCHEMA);
            return action.run(db);
        }
    }
}
