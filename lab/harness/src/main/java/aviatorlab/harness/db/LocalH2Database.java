package aviatorlab.harness.db;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Isolated in-memory H2 database helper for SQL authorization/injection/concurrency tests (FND-007).
 * Also records executed SQL strings and bound parameter counts so semantic security tests verify
 * parameter binding rather than class names.
 */
public final class LocalH2Database implements AutoCloseable {
    private static final AtomicLong SEQ = new AtomicLong(1);
    private final String jdbcUrl;
    private final Connection keepAlive;
    private final List<SqlExecution> executions = Collections.synchronizedList(new ArrayList<>());

    public LocalH2Database(String prefix) throws SQLException {
        String name = (prefix == null ? "lab" : prefix) + "_" + SEQ.getAndIncrement() + "_" + System.nanoTime();
        this.jdbcUrl = "jdbc:h2:mem:" + name + ";DB_CLOSE_DELAY=-1";
        this.keepAlive = DriverManager.getConnection(jdbcUrl, "sa", "");
    }

    public String jdbcUrl() {
        return jdbcUrl;
    }

    public void executeScript(String... statements) throws SQLException {
        try (Connection c = openRawConnection(); Statement st = c.createStatement()) {
            for (String sql : statements) {
                st.execute(sql);
            }
        }
    }

    public Connection openRawConnection() throws SQLException {
        return DriverManager.getConnection(jdbcUrl, "sa", "");
    }

    public Connection openRecordingConnection() throws SQLException {
        Connection delegate = openRawConnection();
        return (Connection) Proxy.newProxyInstance(
                LocalH2Database.class.getClassLoader(),
                new Class<?>[]{Connection.class},
                new ConnectionHandler(delegate));
    }

    public List<SqlExecution> recordedExecutions() {
        synchronized (executions) {
            return new ArrayList<>(executions);
        }
    }

    public void clearRecordings() {
        executions.clear();
    }

    @Override
    public void close() throws SQLException {
        try (Statement st = keepAlive.createStatement()) {
            st.execute("SHUTDOWN");
        } finally {
            keepAlive.close();
        }
    }

    public static final class SqlExecution {
        private final String sql;
        private final boolean prepared;
        private final int boundParamCount;

        public SqlExecution(String sql, boolean prepared, int boundParamCount) {
            this.sql = sql;
            this.prepared = prepared;
            this.boundParamCount = boundParamCount;
        }

        public String getSql() { return sql; }
        public boolean isPrepared() { return prepared; }
        public int getBoundParamCount() { return boundParamCount; }

        @Override
        public String toString() {
            return (prepared ? "PREPARED(" : "STATEMENT(") + boundParamCount + " params): " + sql;
        }
    }

    private final class ConnectionHandler implements InvocationHandler {
        private final Connection delegate;

        ConnectionHandler(Connection delegate) {
            this.delegate = delegate;
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            String name = method.getName();
            try {
                if ("prepareStatement".equals(name) && args != null && args.length >= 1 && args[0] instanceof String) {
                    String sql = (String) args[0];
                    PreparedStatement real = (PreparedStatement) method.invoke(delegate, args);
                    return wrapPreparedStatement(real, sql);
                }
                if ("createStatement".equals(name)) {
                    Statement real = (Statement) method.invoke(delegate, args);
                    return wrapStatement(real);
                }
                return method.invoke(delegate, args);
            } catch (InvocationTargetException ite) {
                throw ite.getCause() == null ? ite : ite.getCause();
            }
        }
    }

    private PreparedStatement wrapPreparedStatement(PreparedStatement delegate, String sql) {
        final int[] maxParam = {0};
        return (PreparedStatement) Proxy.newProxyInstance(
                LocalH2Database.class.getClassLoader(),
                new Class<?>[]{PreparedStatement.class},
                (proxy, method, args) -> {
                    String m = method.getName();
                    if (m.startsWith("set") && args != null && args.length >= 1 && args[0] instanceof Integer) {
                        int idx = (Integer) args[0];
                        if (idx > maxParam[0]) {
                            maxParam[0] = idx;
                        }
                    }
                    if ("executeQuery".equals(m) || "executeUpdate".equals(m) || "execute".equals(m) || "addBatch".equals(m)) {
                        executions.add(new SqlExecution(sql, true, maxParam[0]));
                    }
                    try {
                        return method.invoke(delegate, args);
                    } catch (InvocationTargetException ite) {
                        throw ite.getCause() == null ? ite : ite.getCause();
                    }
                });
    }

    private Statement wrapStatement(Statement delegate) {
        return (Statement) Proxy.newProxyInstance(
                LocalH2Database.class.getClassLoader(),
                new Class<?>[]{Statement.class},
                (proxy, method, args) -> {
                    String m = method.getName();
                    if (("executeQuery".equals(m) || "executeUpdate".equals(m) || "execute".equals(m) || "addBatch".equals(m))
                            && args != null && args.length >= 1 && args[0] instanceof String) {
                        executions.add(new SqlExecution((String) args[0], false, 0));
                    }
                    try {
                        return method.invoke(delegate, args);
                    } catch (InvocationTargetException ite) {
                        throw ite.getCause() == null ? ite : ite.getCause();
                    }
                });
    }
}
