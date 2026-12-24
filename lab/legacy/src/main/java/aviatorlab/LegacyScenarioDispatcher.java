package aviatorlab;

import aviatorlab.injection.BatchSqlSafeControl;
import aviatorlab.injection.BatchSqlService;
import aviatorlab.injection.DynamicDispatchSafeControl;
import aviatorlab.injection.DynamicDispatchService;
import aviatorlab.injection.HeaderCookieSqlSafeControl;
import aviatorlab.injection.HeaderCookieSqlService;
import aviatorlab.injection.LdapDnSafeControl;
import aviatorlab.injection.LdapDnService;
import aviatorlab.injection.PreparedSqlSafeControl;
import aviatorlab.injection.PreparedSqlService;
import java.io.IOException;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import javax.naming.NamingException;
import javax.naming.directory.DirContext;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/**
 * Unmapped, fail-closed, allowlisted entry point for the legacy lab module (FND-004).
 * Never registered in web/WEB-INF/web.xml.
 */
public final class LegacyScenarioDispatcher {
    public static final Set REGISTERED_IDS;

    static {
        Set ids = new HashSet();
        ids.add("INJ-001");
        ids.add("INJ-002");
        ids.add("INJ-003");
        ids.add("INJ-008");
        ids.add("INJ-019");
        ids.add("WEB-014");
        ids.add("WEB-015");
        ids.add("WEB-016");
        ids.add("WEB-017");
        ids.add("WEB-018");
        ids.add("WEB-019");
        ids.add("WEB-023");
        ids.add("WEB-024");
        ids.add("WEB-025");
        REGISTERED_IDS = Collections.unmodifiableSet(ids);
    }

    private final PreparedSqlService preparedSqlService = new PreparedSqlService();
    private final PreparedSqlSafeControl preparedSqlSafeControl = new PreparedSqlSafeControl();
    private final BatchSqlService batchSqlService = new BatchSqlService();
    private final BatchSqlSafeControl batchSqlSafeControl = new BatchSqlSafeControl();
    private final HeaderCookieSqlService headerCookieSqlService = new HeaderCookieSqlService();
    private final HeaderCookieSqlSafeControl headerCookieSqlSafeControl = new HeaderCookieSqlSafeControl();
    private final LdapDnService ldapDnService = new LdapDnService();
    private final LdapDnSafeControl ldapDnSafeControl = new LdapDnSafeControl();
    private final DynamicDispatchService dynamicDispatchService = new DynamicDispatchService();
    private final DynamicDispatchSafeControl dynamicDispatchSafeControl = new DynamicDispatchSafeControl();

    public List dispatch(String scenarioId, boolean useSafeTwin, Connection conn, String arg1, String arg2) throws SQLException {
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
        throw new IllegalArgumentException("Unknown or mismatched legacy SQL scenario ID: " + scenarioId);
    }

    public int dispatchBatch(boolean useSafeTwin, Connection conn, List ids) throws SQLException {
        return useSafeTwin ? batchSqlSafeControl.archiveBatch(conn, ids) : batchSqlService.archiveBatch(conn, ids);
    }

    public int dispatchUpdateSingle(boolean useSafeTwin, Connection conn, String id, String status) throws SQLException {
        return useSafeTwin ? batchSqlSafeControl.updateSingleStatus(conn, id, status) : batchSqlService.updateSingleStatus(conn, id, status);
    }

    public boolean dispatchExecuteArchive(boolean useSafeTwin, Connection conn, String id) throws SQLException {
        return useSafeTwin ? batchSqlSafeControl.executeArchiveCommand(conn, id) : batchSqlService.executeArchiveCommand(conn, id);
    }

    public List dispatchHeaderCookie(boolean useSafeTwin, Connection conn, HttpServletRequest request) throws SQLException {
        return useSafeTwin ? headerCookieSqlSafeControl.findCatalog(conn, request) : headerCookieSqlService.findCatalog(conn, request);
    }

    public String dispatchLdapDn(boolean useSafeTwin, DirContext ctx, String orgUnit) throws NamingException {
        return useSafeTwin ? ldapDnSafeControl.lookupDepartment(ctx, orgUnit) : ldapDnService.lookupDepartment(ctx, orgUnit);
    }

    public void dispatchForward(boolean useSafeTwin, HttpServletRequest req, HttpServletResponse resp, String target, String role)
            throws ServletException, IOException {
        if (useSafeTwin) {
            dynamicDispatchSafeControl.forwardToView(req, resp, target, role);
        } else {
            dynamicDispatchService.forwardToView(req, resp, target);
        }
    }

    public void dispatchInclude(boolean useSafeTwin, HttpServletRequest req, HttpServletResponse resp, String target)
            throws ServletException, IOException {
        if (useSafeTwin) {
            dynamicDispatchSafeControl.includePartial(req, resp, target);
        } else {
            dynamicDispatchService.includePartial(req, resp, target);
        }
    }
}
