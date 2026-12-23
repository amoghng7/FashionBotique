package aviatorlab;

import aviatorlab.injection.PreparedSqlSafeControl;
import aviatorlab.injection.PreparedSqlService;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Unmapped, fail-closed, allowlisted entry point for the legacy lab module (FND-004).
 * Never registered in web/WEB-INF/web.xml.
 */
public final class LegacyScenarioDispatcher {
    public static final Set REGISTERED_IDS;

    static {
        Set ids = new HashSet();
        ids.add("INJ-001");
        REGISTERED_IDS = Collections.unmodifiableSet(ids);
    }

    private final PreparedSqlService preparedSqlService = new PreparedSqlService();
    private final PreparedSqlSafeControl preparedSqlSafeControl = new PreparedSqlSafeControl();

    public List dispatch(String scenarioId, boolean useSafeTwin, Connection conn, String arg1, String arg2) throws SQLException {
        if (scenarioId == null || !REGISTERED_IDS.contains(scenarioId)) {
            throw new IllegalArgumentException("Unknown legacy scenario ID: " + scenarioId);
        }
        if ("INJ-001".equals(scenarioId)) {
            if (useSafeTwin) {
                return arg2 == null
                        ? preparedSqlSafeControl.findByName(conn, arg1)
                        : preparedSqlSafeControl.findByCategoryAndName(conn, arg1, arg2, "id");
            }
            return arg2 == null
                    ? preparedSqlService.findByName(conn, arg1)
                    : preparedSqlService.findByCategoryAndName(conn, arg1, arg2);
        }
        throw new IllegalArgumentException("Unhandled legacy scenario ID: " + scenarioId);
    }
}
