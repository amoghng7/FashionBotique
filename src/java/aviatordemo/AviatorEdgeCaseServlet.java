package aviatordemo;

import java.io.File;
import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.List;
import javax.naming.InitialContext;
import javax.naming.NamingException;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.sql.DataSource;
import javax.xml.parsers.ParserConfigurationException;
import org.xml.sax.SAXException;

/**
 * Intentionally vulnerable and unmapped servlet dispatching advanced edge-case,
 * remediation-trap, and false-positive calibration scenarios for Fortify Aviator.
 * Strictly Java 1.5 / Servlet 2.5 compatible. Never deploy to an exposed server.
 */
public final class AviatorEdgeCaseServlet extends HttpServlet {
    private static final long serialVersionUID = 1L;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {
        dispatch(request, response);
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {
        dispatch(request, response);
    }

    private void dispatch(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        String scenario = request.getParameter("scenario");
        EdgeCaseContext ctx = buildContext(request);

        SqlEdgeCasesService sqlService = new SqlEdgeCasesService();
        PathAndArchiveEdgeCaseService pathService = new PathAndArchiveEdgeCaseService();
        SsrfAndTlsEdgeCaseService ssrfService = new SsrfAndTlsEdgeCaseService();
        XmlDeserExecEdgeCaseService xmlService = new XmlDeserExecEdgeCaseService();
        CryptoAuthConcurrencyService authService = new CryptoAuthConcurrencyService();
        OutputAndHeaderEdgeCaseRenderer renderer = new OutputAndHeaderEdgeCaseRenderer();
        AviatorCalibrationControls controls = new AviatorCalibrationControls();

        try {
            if ("sql-in-clause".equals(scenario)) {
                List<String> rows = sqlService.findProductsByIdsInClause(ctx, lookupDataSource());
                response.getWriter().println(rows.toString());
            } else if ("sql-identifier-like".equals(scenario)) {
                List<String> rows = sqlService.searchArchiveTableWithLikeAndLimit(
                        ctx, lookupDataSource());
                response.getWriter().println(rows.toString());
            } else if ("sql-second-order".equals(scenario)) {
                DataSource ds = lookupDataSource();
                sqlService.saveUserDisplayName(ctx, ds);
                List<String> orders = sqlService.lookupOrdersByStoredDisplayName(ctx, ds);
                response.getWriter().println(orders.toString());
            } else if ("sql-callable-dynamic".equals(scenario)) {
                List<String> rows = sqlService.searchOrdersViaCallable(ctx, lookupDataSource());
                response.getWriter().println(rows.toString());
            } else if ("sql-variant-trap".equals(scenario)) {
                DataSource ds = lookupDataSource();
                List<String> a = sqlService.queryOrdersVariantViaHelper(ctx, ds);
                List<String> b = sqlService.queryOrdersVariantInline(ctx, ds);
                response.getWriter().println(a.toString() + "|" + b.toString());
            } else if ("path-sibling-prefix".equals(scenario)) {
                String data = pathService.readWithSiblingPrefixBug(ctx, new File("demo-exports"));
                response.getWriter().println(data);
            } else if ("path-decode-after-check".equals(scenario)) {
                String data = pathService.readWithDecodeAfterCheck(ctx, new File("demo-exports"));
                response.getWriter().println(data);
            } else if ("zip-bomb-and-entry".equals(scenario)) {
                File zipFile = new File("demo-uploads", ctx.getArchivePath());
                List<String> files = pathService.extractZipWithoutBombProtection(
                        zipFile, new File("demo-extracted"));
                response.getWriter().println(files.toString());
            } else if ("upload-mime-ext".equals(scenario)) {
                byte[] bytes = (ctx.getXmlPayload() != null ? ctx.getXmlPayload() : "")
                        .getBytes("UTF-8");
                String saved = pathService.saveUploadedAvatarNaive(
                        ctx, bytes, new File("web-uploads"));
                response.getWriter().println(saved);
            } else if ("ssrf-naive-blocklist".equals(scenario)) {
                response.getWriter().println(ssrfService.fetchWithNaiveBlocklist(ctx));
            } else if ("ssrf-dns-rebind-redirect".equals(scenario)) {
                response.getWriter().println(
                        ssrfService.fetchWithDnsRebindAndManualRedirect(ctx));
            } else if ("tls-trust-all-hostname".equals(scenario)) {
                response.getWriter().println(
                        ssrfService.fetchWithDisabledTlsAndHostnameCheck(ctx));
            } else if ("redirect-backslash-encode".equals(scenario)) {
                ssrfService.sendRedirectBackslashBypass(response, ctx);
            } else if ("xxe-incomplete-fsp".equals(scenario)) {
                response.getWriter().println(xmlService.parseWithOnlySecureProcessing(ctx));
            } else if ("xml-alt-parsers".equals(scenario)) {
                response.getWriter().println(xmlService.parseWithXmlReaderAndSchema(ctx));
            } else if ("xml-decoder-rce".equals(scenario)) {
                Object obj = xmlService.decodeXmlBeanUnsafe(ctx);
                response.getWriter().println(String.valueOf(obj));
            } else if ("deserialize-denylist-proxy".equals(scenario)) {
                Object obj = xmlService.deserializeWithDenylistAndProxyGap(ctx);
                response.getWriter().println(String.valueOf(obj));
            } else if ("cmd-arg-injection".equals(scenario)) {
                String a = xmlService.exportWithProcessBuilderArgInjection(ctx);
                String b = xmlService.runLegacyCommandString(ctx);
                response.getWriter().println(a + "\n" + b);
            } else if ("jndi-partial-filter".equals(scenario)) {
                Object obj = xmlService.lookupWithPartialJndiFilter(ctx);
                response.getWriter().println(String.valueOf(obj));
            } else if ("timing-attack-token".equals(scenario)) {
                boolean ok = authService.verifyApiTokenNonConstantTime(
                        "demo-expected-token-value", ctx.getProvidedToken());
                response.getWriter().println("valid=" + ok);
            } else if ("password-hash-sha256".equals(scenario)) {
                String hash = authService.hashPasswordWeakSha256(
                        ctx.getSecretValue() != null ? ctx.getSecretValue() : "");
                String code = authService.generatePredictableResetCode();
                response.getWriter().println(hash + "|" + code);
            } else if ("hardcoded-fallback-secret".equals(scenario)) {
                byte[] encrypted = authService.encryptWithFallbackSecretCbc(
                        ctx.getSecretValue() != null ? ctx.getSecretValue() : "");
                response.getWriter().println("bytes=" + encrypted.length);
            } else if ("idor-auth-vs-authz".equals(scenario)) {
                String details = authService.fetchOrderDetailsIdor(
                        request, ctx, lookupDataSource());
                response.getWriter().println(details);
            } else if ("csrf-and-hpp".equals(scenario)) {
                response.getWriter().println(authService.handleActionWithHppAndNoCsrf(request));
            } else if ("mass-assignment-beanutils".equals(scenario)) {
                CryptoAuthConcurrencyService.AccountProfileBean profile =
                        authService.updateProfileMassAssignment(request);
                response.getWriter().println(profile.getRole() + ":" + profile.getIsAdmin());
            } else if ("toctou-race-condition".equals(scenario)) {
                boolean ok = authService.withdrawWalletToctou(ctx, lookupDataSource());
                response.getWriter().println("withdrawn=" + ok);
            } else if ("fail-open-auth".equals(scenario)) {
                boolean ok = authService.verifySignedHeaderFailOpen(
                        "deadbeef", ctx.getProvidedToken());
                response.getWriter().println("verified=" + ok);
            } else if ("redos-validator".equals(scenario)) {
                boolean valid = authService.isValidEmailRedos(ctx);
                response.getWriter().println("emailValid=" + valid);
            } else if ("xss-advanced-contexts".equals(scenario)) {
                response.setContentType("text/html;charset=UTF-8");
                renderer.renderAdvancedXssContexts(
                        response.getWriter(), ctx, ctx.getComment());
            } else if ("csv-formula-injection".equals(scenario)) {
                renderer.writeCsvExport(response.getWriter(), response, ctx);
            } else if ("header-crlf-and-cookie".equals(scenario)) {
                renderer.writePartialHeaderAndInsecureCookie(response, ctx);
            } else if ("session-fixation-s25".equals(scenario)) {
                renderer.loginWithoutSessionRotation(request, ctx);
                response.getWriter().println("logged-in");
            } else if ("error-and-log-leak".equals(scenario)) {
                renderer.writeJsonErrorAndLogSensitive(
                        response, ctx, new IllegalStateException("SQL failure on secret table"));
            } else if ("control-sql-safe".equals(scenario)) {
                String[] rawIds = ctx.getCsvIds() != null
                        ? ctx.getCsvIds().split(",") : new String[0];
                List<String> rows = controls.safeParameterizedSearch(
                        ctx.getSortBy(), rawIds, lookupDataSource());
                response.getWriter().println(rows.toString());
            } else if ("control-path-safe".equals(scenario)) {
                String data = controls.safeReadCatalogFile(
                        ctx.getFileName(), new File("demo-exports"));
                response.getWriter().println(data);
            } else if ("control-xxe-safe".equals(scenario)) {
                response.getWriter().println(controls.safeParseXml(ctx.getXmlPayload()));
            } else if ("control-deser-safe".equals(scenario)) {
                byte[] bytes = decodeHex(ctx.getSerializedHex());
                Object obj = controls.safeDeserializeStringOnly(bytes);
                response.getWriter().println(String.valueOf(obj));
            } else if ("control-hmac-safe".equals(scenario)) {
                byte[] key = "demo-hmac-key".getBytes("UTF-8");
                byte[] msg = (ctx.getKeyword() != null ? ctx.getKeyword() : "").getBytes("UTF-8");
                byte[] expected = (ctx.getProvidedToken() != null ? ctx.getProvidedToken() : "")
                        .getBytes("UTF-8");
                response.getWriter().println("hmac=" + controls.safeVerifyHmacConstantTime(
                        key, msg, expected));
            } else if ("control-atomic-debit".equals(scenario)) {
                long amount = Long.parseLong(
                        EdgeCaseContext.isNotBlank(ctx.getAmount()) ? ctx.getAmount() : "0");
                response.getWriter().println("debited=" + controls.safeAtomicDebit(
                        ctx.getUserId(), amount, lookupDataSource()));
            } else {
                response.sendError(HttpServletResponse.SC_BAD_REQUEST,
                        "Unknown edge-case demo scenario");
            }
        } catch (NamingException e) {
            renderer.writeJsonErrorAndLogSensitive(response, ctx, e);
        } catch (SQLException e) {
            renderer.writeJsonErrorAndLogSensitive(response, ctx, e);
        } catch (ParserConfigurationException e) {
            renderer.writeJsonErrorAndLogSensitive(response, ctx, e);
        } catch (SAXException e) {
            renderer.writeJsonErrorAndLogSensitive(response, ctx, e);
        } catch (GeneralSecurityException e) {
            renderer.writeJsonErrorAndLogSensitive(response, ctx, e);
        } catch (ClassNotFoundException e) {
            renderer.writeJsonErrorAndLogSensitive(response, ctx, e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            renderer.writeJsonErrorAndLogSensitive(response, ctx, e);
        } catch (IllegalAccessException e) {
            renderer.writeJsonErrorAndLogSensitive(response, ctx, e);
        } catch (InvocationTargetException e) {
            renderer.writeJsonErrorAndLogSensitive(response, ctx, e);
        }
    }

    private DataSource lookupDataSource() throws NamingException {
        return (DataSource) new InitialContext().lookup("java:comp/env/Account");
    }

    private EdgeCaseContext buildContext(HttpServletRequest request) {
        return new EdgeCaseContext(
                request.getParameter("userId"),
                request.getParameter("role"),
                request.getParameter("csvIds"),
                request.getParameter("archiveTable"),
                request.getParameter("keyword"),
                request.getParameter("limit"),
                request.getParameter("offset"),
                request.getParameter("displayName"),
                request.getParameter("orderFilter"),
                request.getParameter("fileName"),
                request.getParameter("archivePath"),
                request.getParameter("uploadName"),
                request.getParameter("uploadContentType"),
                request.getParameter("endpoint"),
                request.getParameter("destination"),
                request.getParameter("xmlPayload"),
                request.getParameter("xsdPayload"),
                request.getParameter("serializedHex"),
                request.getParameter("exportArg"),
                request.getParameter("outputArg"),
                request.getParameter("commandLine"),
                request.getParameter("jndiName"),
                request.getParameter("providedToken"),
                request.getParameter("secretValue"),
                request.getParameter("orderId"),
                request.getParameter("amount"),
                request.getParameter("action"),
                request.getParameter("email"),
                request.getParameter("comment"),
                request.getParameter("styleColor"),
                request.getParameter("href"),
                request.getParameter("csvNote"),
                request.getParameter("headerValue"),
                request.getParameter("creditCard"),
                request.getParameter("csrfToken"),
                request.getParameter("sortBy"));
    }

    private byte[] decodeHex(String hex) {
        if (hex == null || hex.length() % 2 != 0) {
            throw new IllegalArgumentException("Expected even-length hex payload");
        }
        int len = hex.length();
        byte[] result = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            int high = Character.digit(hex.charAt(i), 16);
            int low = Character.digit(hex.charAt(i + 1), 16);
            if (high < 0 || low < 0) {
                throw new IllegalArgumentException("Invalid hex digit");
            }
            result[i / 2] = (byte) ((high << 4) + low);
        }
        return result;
    }
}
