package aviatorlab.injection;

import aviatorlab.LegacyScenarioDispatcher;
import aviatorlab.harness.ScenarioCase;
import aviatorlab.harness.doubles.FakeLdapDirectory;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import javax.naming.ldap.LdapName;

public final class LdapDnScenarioCase implements ScenarioCase {
    private final LegacyScenarioDispatcher dispatcher = new LegacyScenarioDispatcher();

    @Override public String id() { return "INJ-008"; }
    @Override public String module() { return "legacy"; }

    @Override
    public List<VariantCheck> baselineProofChecks() {
        return Collections.singletonList(
                new VariantCheck("injected-comma-adds-rdn", () -> {
                    FakeLdapDirectory dir = new FakeLdapDirectory();
                    dispatcher.dispatchLdapDn(false, dir.asDirContext(), "sales,ou=admins");
                    String dn = dir.recordedCalls().get(0).baseDn;
                    int size = new LdapName(dn).size();
                    if (size <= 3) {
                        throw new AssertionError("Expected injected RDN to enlarge DN (>3 RDNs), got " + dn);
                    }
                    return "injected base DN parsed as " + size + " RDNs: " + dn;
                })
        );
    }

    @Override
    public List<VariantCheck> benignRegressionChecks() {
        return Collections.singletonList(
                new VariantCheck("valid-single-ou", () -> {
                    FakeLdapDirectory dir = new FakeLdapDirectory();
                    dispatcher.dispatchLdapDn(false, dir.asDirContext(), "sales");
                    String dn = dir.recordedCalls().get(0).baseDn;
                    if (!dn.equals("ou=sales,dc=fashionbotique,dc=local")) {
                        throw new AssertionError("Unexpected DN: " + dn);
                    }
                    return "valid DN preserved: " + dn;
                })
        );
    }

    @Override
    public List<VariantCheck> securityVerifyChecks() {
        return Arrays.asList(
                dnAttack("comma-rdn-injection", "sales,ou=admins"),
                dnAttack("plus-multi-rdn-injection", "sales+cn=root"),
                dnAttack("control-newline-injection", "sales\nou=admins")
        );
    }

    @Override
    public List<VariantCheck> safeControlChecks() {
        return Arrays.asList(
                new VariantCheck("safe-twin-escapes-special-chars", () -> {
                    FakeLdapDirectory dir = new FakeLdapDirectory();
                    dispatcher.dispatchLdapDn(true, dir.asDirContext(), "R&D, West+EU");
                    String dn = dir.recordedCalls().get(0).baseDn;
                    LdapName parsed = new LdapName(dn);
                    if (parsed.size() != 3) {
                        throw new AssertionError("Expected exactly 3 RDNs after escaping, got " + dn);
                    }
                    return "escaped DN kept 3 RDNs: " + dn;
                }),
                new VariantCheck("safe-twin-rejects-control-chars", () -> {
                    FakeLdapDirectory dir = new FakeLdapDirectory();
                    try {
                        dispatcher.dispatchLdapDn(true, dir.asDirContext(), "sales\r\nou=admins");
                        throw new AssertionError("Expected control characters to be rejected");
                    } catch (IllegalArgumentException expected) {
                        return "safe twin rejected CRLF in RDN";
                    }
                })
        );
    }

    private VariantCheck dnAttack(String label, String input) {
        return new VariantCheck(label, () -> {
            FakeLdapDirectory dir = new FakeLdapDirectory();
            try {
                dispatcher.dispatchLdapDn(false, dir.asDirContext(), input);
            } catch (IllegalArgumentException rejected) {
                return label + " rejected";
            }
            String dn = dir.recordedCalls().get(0).baseDn;
            javax.naming.ldap.LdapName parsed = new LdapName(dn);
            if (dn.contains("\n") || dn.contains("\r") || parsed.size() != 3 || parsed.getRdn(parsed.size() - 1).size() != 1) {
                throw new AssertionError("Unsafe LDAP DN constructed: " + dn);
            }
            return label + " safely escaped as single-valued RDN: " + dn;
        });
    }
}
