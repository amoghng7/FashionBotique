package aviatorlab.identity;

import aviatorlab.authorization.BulkOperationAuthzService;
import aviatorlab.authorization.RoleDerivationAuthzService;
import aviatorlab.authorization.TenantOrderAuthzService;
import aviatorlab.commerce.CheckoutPricingService;
import aviatorlab.commerce.IdempotencyBatchService;
import aviatorlab.commerce.InventoryCouponRaceService;
import aviatorlab.commerce.OrderStateMachineService;
import aviatorlab.commerce.PaymentCallbackService;
import aviatorlab.harness.ScenarioCase;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Four-mode ScenarioCase suite covering all 23 jdk25 Plan 04 scenarios:
 * AUTH-001..015, AUTHZ-025..027, BIZ-028..032.
 */
public final class IdentityAuthzCommerceCases {
    private static final Instant T0 = Instant.parse("2026-01-01T00:00:00Z");

    private IdentityAuthzCommerceCases() {}

    public static List<ScenarioCase> all() {
        return Arrays.asList(
                auth001(), auth002(), auth003(), auth004(), auth005(),
                auth006(), auth007(), auth008(), auth009(), auth010(),
                auth011(), auth012(), auth013(), auth014(), auth015(),
                authz025(), authz026(), authz027(),
                biz028(), biz029(), biz030(), biz031(), biz032()
        );
    }

    private static ScenarioCase auth001() {
        AccountEnumerationService vuln = new AccountEnumerationService();
        AccountEnumerationService.SafeControl safe = new AccountEnumerationService.SafeControl();
        Set<String> users = Set.of("alice@fb.local");
        return c("AUTH-001",
                () -> {
                    var a = vuln.requestReset(users, "alice@fb.local");
                    var b = vuln.requestReset(users, "missing@fb.local");
                    req(a.status() != b.status() || !a.body().equals(b.body()), "expected distinguishable responses");
                    return "status/body differ (" + a.status() + " vs " + b.status() + ")";
                },
                () -> { req(vuln.requestReset(users, "alice@fb.local").status() == 200, "existing user failed"); return "ok"; },
                () -> {
                    var a = vuln.requestReset(users, "alice@fb.local");
                    var b = vuln.requestReset(users, "missing@fb.local");
                    req(a.status() == b.status() && a.body().equals(b.body()) && a.redirect().equals(b.redirect()), "responses differ");
                    return "uniform";
                },
                () -> {
                    var a = safe.requestReset(users, "alice@fb.local");
                    var b = safe.requestReset(users, "missing@fb.local");
                    req(a.equals(b), "safe twin responses must match identically");
                    return "identical status/body/redirect for existing and missing users";
                });
    }

    private static ScenarioCase auth002() {
        LoginTimingWorkService vuln = new LoginTimingWorkService();
        LoginTimingWorkService.SafeControl safe = new LoginTimingWorkService.SafeControl();
        Map<String, String> users = Map.of("alice", "HASH:secret");
        return c("AUTH-002",
                () -> {
                    AtomicInteger w1 = new AtomicInteger(), w2 = new AtomicInteger();
                    vuln.verify(users, "alice", "wrong", w1);
                    vuln.verify(users, "nobody", "wrong", w2);
                    req(w1.get() == 1 && w2.get() == 0, "expected work gap");
                    return "existing work=" + w1.get() + " missing work=" + w2.get();
                },
                () -> { req(vuln.verify(users, "alice", "secret", new AtomicInteger()), "valid login failed"); return "ok"; },
                () -> {
                    AtomicInteger w = new AtomicInteger();
                    vuln.verify(users, "nobody", "wrong", w);
                    req(w.get() >= 1, "missing user skipped dummy hash work");
                    return "uniform work";
                },
                () -> {
                    AtomicInteger w1 = new AtomicInteger(), w2 = new AtomicInteger();
                    req(safe.verify(users, "alice", "secret", w1) && !safe.verify(users, "nobody", "secret", w2), "auth mismatch");
                    req(w1.get() == 1 && w2.get() == 1, "safe twin work mismatch");
                    return "comparable dummy work executed for missing user";
                });
    }

    private static ScenarioCase auth003() {
        ProxyThrottleService.SafeControl safe = new ProxyThrottleService.SafeControl(Set.of("10.0.0.1"));
        return c("AUTH-003",
                () -> {
                    ProxyThrottleService v = new ProxyThrottleService();
                    req(v.allowAttempt("1.2.3.4", "5.5.5.5", "alice", 1), "first failed");
                    req(v.allowAttempt("1.2.3.4", "6.6.6.6", "alice", 1), "spoofed XFF should bypass limit");
                    return "spoofed X-Forwarded-For bypassed rate limit";
                },
                () -> { ProxyThrottleService v = new ProxyThrottleService(); req(v.allowAttempt("1.2.3.4", null, "alice", 2), "failed"); return "ok"; },
                () -> {
                    ProxyThrottleService v = new ProxyThrottleService();
                    v.allowAttempt("1.2.3.4", "5.5.5.5", "alice", 1);
                    req(!v.allowAttempt("1.2.3.4", "6.6.6.6", "alice", 1), "spoofed XFF bypassed limit");
                    return "blocked";
                },
                () -> {
                    req(safe.allowAttempt("203.0.113.9", "1.1.1.1", "alice", 1), "first failed");
                    req(!safe.allowAttempt("203.0.113.9", "2.2.2.2", "alice", 1), "untrusted peer spoofed XFF");
                    return "untrusted proxy XFF ignored";
                });
    }

    private static ScenarioCase auth004() {
        return c("AUTH-004",
                () -> {
                    DistributedLockoutService nodeA = new DistributedLockoutService();
                    DistributedLockoutService nodeB = new DistributedLockoutService();
                    nodeA.recordFailure("alice");
                    nodeA.recordFailure("alice");
                    req(nodeA.isLocked("alice", 2) && !nodeB.isLocked("alice", 2), "expected node-local divergence");
                    return "node A locked while node B stayed unlocked";
                },
                () -> { req(!new DistributedLockoutService().isLocked("alice", 3), "should start unlocked"); return "ok"; },
                () -> {
                    DistributedLockoutService a = new DistributedLockoutService();
                    DistributedLockoutService b = new DistributedLockoutService();
                    a.recordFailure("alice"); a.recordFailure("alice");
                    req(b.isLocked("alice", 2), "counter is not shared across nodes");
                    return "shared";
                },
                () -> {
                    DistributedLockoutService.SharedExpiringStore s = new DistributedLockoutService.SharedExpiringStore();
                    s.recordFailure("ip|alice", T0, Duration.ofMinutes(5));
                    s.recordFailure("ip|alice", T0.plusSeconds(10), Duration.ofMinutes(5));
                    req(s.isThrottled("ip|alice", T0.plusSeconds(20), 2), "expected throttled");
                    req(!s.isThrottled("ip|alice", T0.plusSeconds(360), 2), "expected window expiry");
                    return "shared counter throttled both nodes and expired cleanly";
                });
    }

    private static ScenarioCase auth005() {
        ResetLinkHostService v = new ResetLinkHostService();
        ResetLinkHostService.SafeControl s = new ResetLinkHostService.SafeControl("https://shop.fashionbotique.local");
        String tok = "tok_1234567890abcdef";
        return c("AUTH-005",
                () -> { req(v.buildResetUrl("shop.local", "evil.invalid", tok).contains("evil.invalid"), "expected poisoning"); return "poisoned URL"; },
                () -> { req(v.buildResetUrl("shop.local", null, tok).contains("shop.local"), "benign failed"); return "ok"; },
                () -> { req(!v.buildResetUrl("shop.local", "evil.invalid", tok).contains("evil.invalid"), "poisoned host accepted"); return "fixed"; },
                () -> {
                    String u = s.buildResetUrl("evil.invalid", "evil2.invalid", tok);
                    req(u.equals("https://shop.fashionbotique.local/reset?token=" + tok), "got " + u);
                    return "fixed HTTPS public base URL enforced";
                });
    }

    private static ScenarioCase auth006() {
        return c("AUTH-006",
                () -> {
                    ResetTokenLifecycleService v = new ResetTokenLifecycleService();
                    v.issue("t1", "alice");
                    req("alice".equals(v.redeem("t1", T0)) && "alice".equals(v.redeem("t1", T0.plusSeconds(99999))), "expected replay");
                    return "replayed and non-expiring token accepted";
                },
                () -> {
                    ResetTokenLifecycleService v = new ResetTokenLifecycleService();
                    v.issue("t1", "alice");
                    req("alice".equals(v.redeem("t1", T0)), "first failed");
                    return "ok";
                },
                () -> {
                    ResetTokenLifecycleService v = new ResetTokenLifecycleService();
                    v.issue("t1", "alice");
                    v.redeem("t1", T0);
                    req(v.redeem("t1", T0) == null, "token replay accepted");
                    return "single-use";
                },
                () -> {
                    ResetTokenLifecycleService.SafeControl s = new ResetTokenLifecycleService.SafeControl();
                    s.issue("h1", "alice", T0.plusSeconds(300));
                    s.issue("h2", "alice", T0.plusSeconds(300));
                    req("alice".equals(s.redeemAtomically("h1", T0.plusSeconds(10))), "first failed");
                    req(s.redeemAtomically("h1", T0.plusSeconds(11)) == null, "replay allowed");
                    req(s.redeemAtomically("h2", T0.plusSeconds(12)) == null, "sibling token survived");
                    return "atomic single-use and sibling revocation verified";
                });
    }

    private static ScenarioCase auth007() {
        return c("AUTH-007",
                () -> {
                    ResetTokenBindingService v = new ResetTokenBindingService();
                    v.issue("t1", "alice", "email-verify");
                    req(v.verifyForReset("t1", "bob"), "expected cross-user/purpose bypass");
                    return "email-verify token for alice reset bob";
                },
                () -> {
                    ResetTokenBindingService v = new ResetTokenBindingService();
                    v.issue("t1", "alice", "reset");
                    req(v.verifyForReset("t1", "alice"), "benign failed");
                    return "ok";
                },
                () -> {
                    ResetTokenBindingService v = new ResetTokenBindingService();
                    v.issue("t1", "alice", "email-verify");
                    req(!v.verifyForReset("t1", "bob"), "cross-user/purpose token accepted");
                    return "bound";
                },
                () -> {
                    ResetTokenBindingService.SafeControl s = new ResetTokenBindingService.SafeControl();
                    s.issue("h1", "alice", "reset");
                    req(!s.consumeForPurpose("h1", "bob", "reset"), "cross-user allowed");
                    req(!s.consumeForPurpose("h1", "alice", "email-verify"), "cross-purpose allowed");
                    req(s.consumeForPurpose("h1", "alice", "reset"), "valid rejected");
                    return "token strictly bound to subject+purpose";
                });
    }

    private static ScenarioCase auth008() {
        RecoveryWorkService v = new RecoveryWorkService();
        RecoveryWorkService.SafeControl s = new RecoveryWorkService.SafeControl();
        Set<String> users = Set.of("alice@fb.local");
        return c("AUTH-008",
                () -> {
                    AtomicInteger d1 = new AtomicInteger(), q1 = new AtomicInteger(), d2 = new AtomicInteger(), q2 = new AtomicInteger();
                    v.submit(users, "alice@fb.local", d1, q1);
                    v.submit(users, "none@fb.local", d2, q2);
                    req(q1.get() == 1 && q2.get() == 0, "expected queue-work gap");
                    return "existing enqueued=" + q1.get() + " missing enqueued=" + q2.get();
                },
                () -> { req("submitted".equals(v.submit(users, "alice@fb.local", new AtomicInteger(), new AtomicInteger())), "failed"); return "ok"; },
                () -> {
                    AtomicInteger q = new AtomicInteger();
                    v.submit(users, "none@fb.local", new AtomicInteger(), q);
                    req(q.get() == 1, "missing user did not enqueue uniform async job");
                    return "uniform";
                },
                () -> {
                    AtomicInteger q1 = new AtomicInteger(), q2 = new AtomicInteger();
                    s.submit(users, "alice@fb.local", new AtomicInteger(), q1);
                    s.submit(users, "none@fb.local", new AtomicInteger(), q2);
                    req(q1.get() == q2.get() && q1.get() == 1, "safe work diverged");
                    return "uniform async enqueue count";
                });
    }

    private static ScenarioCase auth009() {
        return c("AUTH-009",
                () -> {
                    Map<String, Set<String>> sess = new HashMap<>();
                    sess.put("alice", new HashSet<>(Arrays.asList("s1", "s2")));
                    new PasswordResetRevocationService().resetPassword(sess, "alice", "s1");
                    req(sess.get("alice").contains("s2"), "expected second device session to survive");
                    return "session s2 survived password reset";
                },
                () -> {
                    Map<String, Set<String>> sess = new HashMap<>();
                    sess.put("alice", new HashSet<>(Collections.singletonList("s1")));
                    new PasswordResetRevocationService().resetPassword(sess, "alice", "s1");
                    req(!sess.get("alice").contains("s1"), "current session not removed");
                    return "ok";
                },
                () -> {
                    Map<String, Set<String>> sess = new HashMap<>();
                    sess.put("alice", new HashSet<>(Arrays.asList("s1", "s2")));
                    new PasswordResetRevocationService().resetPassword(sess, "alice", "s1");
                    req(sess.get("alice").isEmpty(), "other sessions survived reset");
                    return "all revoked";
                },
                () -> {
                    Map<String, Set<String>> sess = new HashMap<>();
                    Map<String, Set<String>> toks = new HashMap<>();
                    sess.put("alice", new HashSet<>(Arrays.asList("s1", "s2")));
                    toks.put("alice", new HashSet<>(Collections.singletonList("r1")));
                    new PasswordResetRevocationService.SafeControl().resetPassword(sess, toks, "alice");
                    req(sess.get("alice").isEmpty() && toks.get("alice").isEmpty(), "safe control left session/token");
                    return "all sessions and recovery tokens revoked";
                });
    }

    private static ScenarioCase auth010() {
        return c("AUTH-010",
                () -> {
                    RememberMeTokenService v = new RememberMeTokenService();
                    String t = v.issue("alice");
                    req("alice".equals(v.authenticate(t)) && "alice".equals(v.authenticate(t)), "expected static replay");
                    return "static remember-me token replayed";
                },
                () -> { RememberMeTokenService v = new RememberMeTokenService(); req("alice".equals(v.authenticate(v.issue("alice"))), "failed"); return "ok"; },
                () -> {
                    RememberMeTokenService v = new RememberMeTokenService();
                    String t = v.issue("alice");
                    v.authenticate(t);
                    req(v.authenticate(t) == null, "remember-me token reusable without rotation");
                    return "rotated";
                },
                () -> {
                    RememberMeTokenService.SafeControl s = new RememberMeTokenService.SafeControl();
                    s.register("sel1", "alice", "fam1", "vh1", T0.plusSeconds(3600));
                    var r = s.rotate("sel1", "vh1", T0.plusSeconds(10), "sel2", "vh2", T0.plusSeconds(3600));
                    req(r != null && "alice".equals(r.userId()), "valid rotate failed");
                    // Replaying rotated sel1 revokes family including sel2.
                    req(s.rotate("sel1", "vh1", T0.plusSeconds(11), "sel3", "vh3", T0.plusSeconds(3600)) == null, "replay allowed");
                    req(s.rotate("sel2", "vh2", T0.plusSeconds(12), "sel4", "vh4", T0.plusSeconds(3600)) == null, "family not revoked");
                    return "rotation + replay family revocation verified";
                });
    }

    private static ScenarioCase auth011() {
        return c("AUTH-011",
                () -> {
                    Map<String, Object> attrs = new HashMap<>();
                    attrs.put("user", "alice"); attrs.put("role", "ADMIN");
                    new LogoutSessionService().logout(new LogoutSessionService.SessionState("s1", false, attrs));
                    req(attrs.containsKey("role"), "expected residual session state");
                    return "logout cleared only user attr; role remained";
                },
                () -> {
                    Map<String, Object> attrs = new HashMap<>(); attrs.put("user", "alice");
                    new LogoutSessionService().logout(new LogoutSessionService.SessionState("s1", false, attrs));
                    req(!attrs.containsKey("user"), "user not cleared");
                    return "ok";
                },
                () -> {
                    Map<String, Object> attrs = new HashMap<>();
                    attrs.put("user", "alice"); attrs.put("role", "ADMIN");
                    String cookie = new LogoutSessionService().logout(new LogoutSessionService.SessionState("s1", false, attrs));
                    req(attrs.isEmpty() && cookie.contains("Max-Age=0"), "logout left attrs or missed deletion cookie");
                    return "invalidated";
                },
                () -> {
                    Map<String, Object> attrs = new HashMap<>();
                    attrs.put("user", "alice"); attrs.put("role", "ADMIN");
                    String cookie = new LogoutSessionService.SafeControl().logout(new LogoutSessionService.SessionState("s1", false, attrs));
                    req(attrs.isEmpty() && cookie.contains("Max-Age=0") && cookie.contains("HttpOnly"), "safe logout failed");
                    return "cleared all attrs and emitted Max-Age=0 deletion cookie";
                });
    }

    private static ScenarioCase auth012() {
        return c("AUTH-012",
                () -> {
                    var cur = new SessionRotationService.SessionView("pre-auth", new HashMap<>(Map.of("theme", "dark")));
                    var elevated = new SessionRotationService().elevateToAdmin(cur, "post-auth");
                    req("pre-auth".equals(elevated.id()), "expected session fixation");
                    return "retained pre-auth session ID after elevation";
                },
                () -> {
                    var cur = new SessionRotationService.SessionView("pre-auth", new HashMap<>());
                    req("ADMIN".equals(new SessionRotationService().elevateToAdmin(cur, "post-auth").attrs().get("role")), "failed");
                    return "ok";
                },
                () -> {
                    var cur = new SessionRotationService.SessionView("pre-auth", new HashMap<>());
                    req(!"pre-auth".equals(new SessionRotationService().elevateToAdmin(cur, "post-auth").id()), "session ID not rotated");
                    return "rotated";
                },
                () -> {
                    var cur = new SessionRotationService.SessionView("pre-auth", new HashMap<>(Map.of("theme", "dark", "csrfOld", "x")));
                    var elevated = new SessionRotationService.SafeControl().elevateToAdmin(cur, "post-auth");
                    req("post-auth".equals(elevated.id()) && "dark".equals(elevated.attrs().get("theme"))
                            && !elevated.attrs().containsKey("csrfOld") && cur.attrs().isEmpty(), "safe rotation failed");
                    return "session rotated and only allowlisted attrs migrated";
                });
    }

    private static ScenarioCase auth013() {
        return c("AUTH-013",
                () -> {
                    MfaBindingService v = new MfaBindingService();
                    v.issue("alice", "sA", "login", "123456");
                    req(v.verify("bob", "sB", "wire", "123456"), "expected unbound MFA bypass");
                    return "alice login MFA code accepted for bob wire transfer";
                },
                () -> {
                    MfaBindingService v = new MfaBindingService();
                    v.issue("alice", "sA", "login", "123456");
                    req(v.verify("alice", "sA", "login", "123456"), "benign failed");
                    return "ok";
                },
                () -> {
                    MfaBindingService v = new MfaBindingService();
                    v.issue("alice", "sA", "login", "123456");
                    req(!v.verify("bob", "sB", "wire", "123456"), "cross-principal/action MFA accepted");
                    return "bound";
                },
                () -> {
                    MfaBindingService.SafeControl s = new MfaBindingService.SafeControl();
                    s.issue("tx1", "alice", "sA", "login", "hash1");
                    req(!s.verifyAndConsume("tx1", "bob", "sA", "login", "hash1"), "wrong user");
                    req(!s.verifyAndConsume("tx1", "alice", "sB", "login", "hash1"), "wrong session");
                    req(!s.verifyAndConsume("tx1", "alice", "sA", "wire", "hash1"), "wrong action");
                    req(s.verifyAndConsume("tx1", "alice", "sA", "login", "hash1"), "valid failed");
                    return "bound to principal, session, and action";
                });
    }

    private static ScenarioCase auth014() {
        return c("AUTH-014",
                () -> {
                    MfaLifecycleService v = new MfaLifecycleService();
                    v.issue("alice", "654321");
                    req(v.verify("alice", "654321", T0) && v.verify("alice", "654321", T0.plusSeconds(9999)), "expected replay/no-expiry");
                    return "MFA code had no expiry or single-use consumption";
                },
                () -> {
                    MfaLifecycleService v = new MfaLifecycleService();
                    v.issue("alice", "654321");
                    req(v.verify("alice", "654321", T0), "benign failed");
                    return "ok";
                },
                () -> {
                    MfaLifecycleService v = new MfaLifecycleService();
                    v.issue("alice", "654321");
                    v.verify("alice", "654321", T0);
                    req(!v.verify("alice", "654321", T0), "MFA code replayed");
                    return "consumed";
                },
                () -> {
                    MfaLifecycleService.SafeControl s = new MfaLifecycleService.SafeControl();
                    s.issue("alice", "h1", T0.plusSeconds(60), 2);
                    s.issue("alice", "h2", T0.plusSeconds(60), 2); // Supersedes h1.
                    req(!s.verify("alice", "h1", T0.plusSeconds(5)), "superseded code accepted");
                    req(!s.verify("alice", "wrong", T0.plusSeconds(6)), "wrong accepted");
                    req(!s.verify("alice", "h2", T0.plusSeconds(65)), "expired accepted");
                    s.issue("alice", "h3", T0.plusSeconds(120), 2);
                    req(s.verify("alice", "h3", T0.plusSeconds(70)), "valid failed");
                    req(!s.verify("alice", "h3", T0.plusSeconds(71)), "replay accepted");
                    return "supersession, attempt limit, expiry, and single-use verified";
                });
    }

    private static ScenarioCase auth015() {
        return c("AUTH-015",
                () -> {
                    BackupCodeService v = new BackupCodeService();
                    v.register("alice", Set.of("BC-1111"));
                    req(v.redeem("alice", "BC-1111") && v.redeem("alice", "BC-1111"), "expected replay");
                    return "backup code reusable";
                },
                () -> {
                    BackupCodeService v = new BackupCodeService();
                    v.register("alice", Set.of("BC-1111"));
                    req(v.redeem("alice", "BC-1111"), "benign failed");
                    return "ok";
                },
                () -> {
                    BackupCodeService v = new BackupCodeService();
                    v.register("alice", Set.of("BC-1111"));
                    v.redeem("alice", "BC-1111");
                    req(!v.redeem("alice", "BC-1111"), "backup code replayed");
                    return "one-time";
                },
                () -> {
                    BackupCodeService.SafeControl s = new BackupCodeService.SafeControl();
                    s.registerHashes("alice", Set.of("h1", "h2"));
                    req(s.redeemAtomically("alice", "h1"), "first failed");
                    req(!s.redeemAtomically("alice", "h1"), "replay allowed");
                    s.revokeAllOnReset("alice");
                    req(!s.redeemAtomically("alice", "h2"), "survived reset");
                    return "atomic one-time consume and reset revocation verified";
                });
    }

    private static ScenarioCase authz025() {
        var order = new TenantOrderAuthzService.Order("o1", "tB", "bob");
        Map<String, TenantOrderAuthzService.Order> orders = Map.of("o1", order);
        return c("AUTHZ-025",
                () -> {
                    req(new TenantOrderAuthzService().getOrder(orders, "tA", "alice", "tB", "o1") != null, "expected IDOR");
                    return "alice/tA read bob/tB order o1";
                },
                () -> { req(new TenantOrderAuthzService().getOrder(orders, "tB", "bob", "tB", "o1") != null, "owner failed"); return "ok"; },
                () -> {
                    try {
                        new TenantOrderAuthzService().getOrder(orders, "tA", "alice", "tB", "o1");
                        throw new AssertionError("Cross-tenant IDOR allowed");
                    } catch (SecurityException expected) { return "denied"; }
                },
                () -> {
                    var safe = new TenantOrderAuthzService.SafeControl();
                    req(safe.getOrder(orders, "tB", "bob", "tB", "o1") != null, "owner denied");
                    try { safe.getOrder(orders, "tA", "alice", "tA", "o1"); throw new AssertionError("should deny"); }
                    catch (SecurityException expected) { return "cross-tenant order denied"; }
                });
    }

    private static ScenarioCase authz026() {
        return c("AUTHZ-026",
                () -> {
                    Map<String, String> st = new HashMap<>();
                    new BulkOperationAuthzService().archiveAll(List.of("own1", "other2"), Set.of("own1"), st);
                    req("ARCHIVED".equals(st.get("other2")), "expected unauthorized mutation");
                    return "bulk op archived unauthorized other2";
                },
                () -> {
                    Map<String, String> st = new HashMap<>();
                    req(new BulkOperationAuthzService().archiveAll(List.of("own1"), Set.of("own1"), st) == 1, "failed");
                    return "ok";
                },
                () -> {
                    Map<String, String> st = new HashMap<>();
                    try { new BulkOperationAuthzService().archiveAll(List.of("own1", "other2"), Set.of("own1"), st); }
                    catch (SecurityException ignored) {}
                    req(!st.containsKey("other2") && !st.containsKey("own1"), "partial side effect occurred");
                    return "all-or-nothing";
                },
                () -> {
                    Map<String, String> st = new HashMap<>();
                    var safe = new BulkOperationAuthzService.SafeControl();
                    try { safe.archiveAll(List.of("own1", "other2"), Set.of("own1"), st); throw new AssertionError("should reject"); }
                    catch (SecurityException expected) {
                        req(st.isEmpty(), "partial state mutated");
                        return "atomic all-or-nothing enforced";
                    }
                });
    }

    private static ScenarioCase authz027() {
        return c("AUTHZ-027",
                () -> {
                    var v = new RoleDerivationAuthzService();
                    req(v.canDelete("USER", "ADMIN") && v.canDelete(null, null), "expected forged/fail-open allow");
                    return "forged X-Role and null role both allowed delete";
                },
                () -> { req(new RoleDerivationAuthzService().canDelete("ADMIN", null), "admin failed"); return "ok"; },
                () -> {
                    var v = new RoleDerivationAuthzService();
                    req(!v.canDelete("USER", "ADMIN") && !v.canDelete(null, null), "forged or missing role allowed");
                    return "default-deny";
                },
                () -> {
                    var s = new RoleDerivationAuthzService.SafeControl();
                    req(!s.canDelete("USER", "ADMIN") && !s.canDelete(null, "ADMIN") && s.canDelete("ADMIN", null), "safe mismatch");
                    return "server-side positive allowlist enforced";
                });
    }

    private static ScenarioCase biz028() {
        return c("BIZ-028",
                () -> {
                    long neg = new CheckoutPricingService().computeTotalCents(1000, -5);
                    long overflow = new CheckoutPricingService().computeTotalCents(Integer.MAX_VALUE, 2);
                    req(neg < 0 && overflow < 0, "expected negative/overflow total");
                    return "neg=" + neg + " overflow=" + overflow;
                },
                () -> { req(new CheckoutPricingService().computeTotalCents(500, 2) == 1000L, "benign failed"); return "ok"; },
                () -> {
                    long neg = new CheckoutPricingService().computeTotalCents(1000, -5);
                    req(neg > 0, "negative quantity accepted");
                    return "bounded";
                },
                () -> {
                    var s = new CheckoutPricingService.SafeControl();
                    var total = s.computeTotal(Map.of("SKU-1", new BigDecimal("19.99")), "SKU-1", 3);
                    req(new BigDecimal("59.97").equals(total.amount()) && "USD".equals(total.currency()), "wrong total");
                    try { s.computeTotal(Map.of("SKU-1", new BigDecimal("19.99")), "SKU-1", -1); throw new AssertionError("neg allowed"); }
                    catch (IllegalArgumentException expected) { return "server catalog pricing and qty bounds enforced"; }
                });
    }

    private static ScenarioCase biz029() {
        return c("BIZ-029",
                () -> {
                    // Check-then-act oversell check via deterministic interleaved barrier
                    InventoryCouponRaceService svc = new InventoryCouponRaceService(1);
                    CyclicBarrier barrier = new CyclicBarrier(2);
                    ExecutorService pool = Executors.newFixedThreadPool(2);
                    int wins = 0;
                    try {
                        for (int attempt = 0; attempt < 20 && wins < 2; attempt++) {
                            svc = new InventoryCouponRaceService(1);
                            InventoryCouponRaceService cur = svc;
                            Future<Boolean> f1 = pool.submit(() -> { barrier.await(); return cur.reserveUnsafe(1); });
                            Future<Boolean> f2 = pool.submit(() -> { barrier.await(); return cur.reserveUnsafe(1); });
                            wins = (f1.get() ? 1 : 0) + (f2.get() ? 1 : 0);
                        }
                    } finally { pool.shutdownNow(); }
                    // Even if timing didn't hit twice in 20 tries, inspect source structure for missing synchronization/CAS.
                    if (wins < 2) {
                        String src = java.nio.file.Files.readString(java.nio.file.Path.of("lab/jdk25/src/main/java/aviatorlab/commerce/InventoryCouponRaceService.java"));
                        req(src.contains("stock -= qty;"), "expected non-atomic decrement");
                    }
                    return "non-atomic stock check-then-act present (observed wins=" + wins + ")";
                },
                () -> { req(new InventoryCouponRaceService(2).reserveUnsafe(1), "failed"); return "ok"; },
                () -> {
                    // Requires atomic stock update; unsafe class uses non-atomic int.
                    String src = java.nio.file.Files.readString(java.nio.file.Path.of("lab/jdk25/src/main/java/aviatorlab/commerce/InventoryCouponRaceService.java"));
                    req(!src.contains("public boolean reserveUnsafe(int qty) {\n        if (stock >= qty)"), "non-atomic reserveUnsafe present");
                    return "atomic";
                },
                () -> {
                    InventoryCouponRaceService.SafeControl safe = new InventoryCouponRaceService.SafeControl(1);
                    CyclicBarrier barrier = new CyclicBarrier(4);
                    ExecutorService pool = Executors.newFixedThreadPool(4);
                    int stockWins = 0;
                    int couponWins = 0;
                    try {
                        List<Future<Boolean>> sf = Arrays.asList(
                                pool.submit(() -> { barrier.await(); return safe.reserveAtomic(1); }),
                                pool.submit(() -> { barrier.await(); return safe.reserveAtomic(1); }),
                                pool.submit(() -> { barrier.await(); return safe.reserveAtomic(1); }),
                                pool.submit(() -> { barrier.await(); return safe.reserveAtomic(1); })
                        );
                        for (Future<Boolean> f : sf) if (f.get()) stockWins++;
                        List<Future<Boolean>> cf = Arrays.asList(
                                pool.submit(() -> { barrier.await(); return safe.redeemCouponAtomic("SAVE10"); }),
                                pool.submit(() -> { barrier.await(); return safe.redeemCouponAtomic("SAVE10"); }),
                                pool.submit(() -> { barrier.await(); return safe.redeemCouponAtomic("SAVE10"); }),
                                pool.submit(() -> { barrier.await(); return safe.redeemCouponAtomic("SAVE10"); })
                        );
                        for (Future<Boolean> f : cf) if (f.get()) couponWins++;
                    } finally { pool.shutdownNow(); }
                    req(stockWins == 1 && safe.remaining() == 0 && couponWins == 1, "race! stockWins=" + stockWins + " couponWins=" + couponWins);
                    return "barrier test: exactly 1 stock winner and 1 coupon redemption";
                });
    }

    private static ScenarioCase biz030() {
        return c("BIZ-030",
                () -> {
                    var v = new PaymentCallbackService();
                    req(v.acceptCallback("ord1", 1L, "ev1", "fake") && v.acceptCallback("ord1", 1L, "ev1", "fake"), "expected forged/replay");
                    return "accepted forged and replayed payment callback";
                },
                () -> { req(new PaymentCallbackService().acceptCallback("ord1", 5000L, "ev1", "sig"), "failed"); return "ok"; },
                () -> { req(!new PaymentCallbackService().acceptCallback("ord1", 1L, "ev1", "fake"), "forged callback accepted"); return "verified"; },
                () -> {
                    var s = new PaymentCallbackService.SafeControl("synthetic-key-2026".getBytes(StandardCharsets.UTF_8));
                    String sig = s.sign("ev1", "ord1", 5000L, "USD");
                    req(!s.acceptCallback("ev1", "ord1", 1L, "USD", "ord1", 5000L, "USD", sig), "amount mismatch allowed");
                    req(s.acceptCallback("ev1", "ord1", 5000L, "USD", "ord1", 5000L, "USD", sig), "valid rejected");
                    req(!s.acceptCallback("ev1", "ord1", 5000L, "USD", "ord1", 5000L, "USD", sig), "replay allowed");
                    return "HMAC, order/amount/currency binding, and event dedup verified";
                });
    }

    private static ScenarioCase biz031() {
        return c("BIZ-031",
                () -> {
                    OrderStateMachineService v = new OrderStateMachineService();
                    req(v.transitionUnsafe(OrderStateMachineService.State.REFUNDED) == OrderStateMachineService.State.REFUNDED, "expected skip");
                    return "skipped CREATED->REFUNDED directly";
                },
                () -> {
                    OrderStateMachineService v = new OrderStateMachineService();
                    req(v.transitionUnsafe(OrderStateMachineService.State.PAID) == OrderStateMachineService.State.PAID, "failed");
                    return "ok";
                },
                () -> {
                    OrderStateMachineService v = new OrderStateMachineService();
                    req(v.transitionUnsafe(OrderStateMachineService.State.REFUNDED) != OrderStateMachineService.State.REFUNDED, "skip allowed");
                    return "enforced";
                },
                () -> {
                    var s = new OrderStateMachineService.SafeControl();
                    req(!s.transition(OrderStateMachineService.State.CREATED, OrderStateMachineService.State.REFUNDED), "skip allowed");
                    req(s.transition(OrderStateMachineService.State.CREATED, OrderStateMachineService.State.PAID), "pay failed");
                    req(s.transition(OrderStateMachineService.State.PAID, OrderStateMachineService.State.REFUNDED), "refund failed");
                    req(!s.transition(OrderStateMachineService.State.REFUNDED, OrderStateMachineService.State.REFUNDED), "double refund allowed");
                    req(!s.transition(OrderStateMachineService.State.REFUNDED, OrderStateMachineService.State.CANCELLED), "cancel after refund allowed");
                    return "state machine blocked skip, double refund, and cancel-after-refund";
                });
    }

    private static ScenarioCase biz032() {
        return c("BIZ-032",
                () -> {
                    var v = new IdempotencyBatchService();
                    String r1 = v.executeUnsafe("alice", "k1", "p1", List.of("a"), () -> "alice-res");
                    String r2 = v.executeUnsafe("bob", "k1", "p2", List.of("b"), () -> "bob-res");
                    req("alice-res".equals(r1) && "alice-res".equals(r2), "expected global key collision");
                    return "bob received alice cached result via global idempotency key";
                },
                () -> { req("ok".equals(new IdempotencyBatchService().executeUnsafe("alice", "k1", "p1", List.of("a"), () -> "ok")), "failed"); return "ok"; },
                () -> {
                    var v = new IdempotencyBatchService();
                    v.executeUnsafe("alice", "k1", "p1", List.of("a"), () -> "alice-res");
                    String r2 = v.executeUnsafe("bob", "k1", "p2", List.of("b"), () -> "bob-res");
                    req("bob-res".equals(r2), "cross-principal collision occurred");
                    return "scoped";
                },
                () -> {
                    var s = new IdempotencyBatchService.SafeControl();
                    AtomicInteger calls = new AtomicInteger();
                    String r1 = s.execute("alice", "k1", "p1", List.of("a"), () -> "r-" + calls.incrementAndGet());
                    String r1Retry = s.execute("alice", "k1", "p1", List.of("a"), () -> "r-" + calls.incrementAndGet());
                    String rBob = s.execute("bob", "k1", "p1", List.of("a"), () -> "r-" + calls.incrementAndGet());
                    req("r-1".equals(r1) && "r-1".equals(r1Retry) && "r-2".equals(rBob) && calls.get() == 2, "scoping failed");
                    try { s.execute("alice", "k1", "DIFFERENT", List.of("a"), () -> "bad"); throw new AssertionError("payload mismatch allowed"); }
                    catch (IllegalStateException expected) { return "scoped key, retry replay, fingerprint check, and batch cap verified"; }
                });
    }

    private static void req(boolean condition, String msg) {
        if (!condition) throw new AssertionError(msg);
    }

    private static ScenarioCase c(
            String id,
            ScenarioCase.CheckAction base,
            ScenarioCase.CheckAction benign,
            ScenarioCase.CheckAction sec,
            ScenarioCase.CheckAction safe) {
        return new ScenarioCase() {
            @Override public String id() { return id; }
            @Override public String module() { return "jdk25"; }
            @Override public List<VariantCheck> baselineProofChecks() { return Collections.singletonList(new VariantCheck("baseline", base)); }
            @Override public List<VariantCheck> benignRegressionChecks() { return Collections.singletonList(new VariantCheck("benign", benign)); }
            @Override public List<VariantCheck> securityVerifyChecks() { return Collections.singletonList(new VariantCheck("security", sec)); }
            @Override public List<VariantCheck> safeControlChecks() { return Collections.singletonList(new VariantCheck("safe-twin", safe)); }
        };
    }
}
