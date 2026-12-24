package aviatorlab.injection;

import java.util.ArrayList;
import java.util.List;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.DirContext;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;

/**
 * INJ-008 (safe twin): constructs RFC-4514 escaped DN via LdapName/Rdn under a fixed base suffix,
 * rejecting empty or control-bearing RDN values.
 */
public class LdapDnSafeControl {
    public String lookupDepartment(DirContext ctx, String orgUnit) throws NamingException {
        if (orgUnit == null || orgUnit.trim().length() == 0) {
            throw new IllegalArgumentException("Department name must not be blank");
        }
        for (int i = 0; i < orgUnit.length(); i++) {
            char c = orgUnit.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                throw new IllegalArgumentException("Control characters rejected in RDN");
            }
        }
        List rdns = new ArrayList();
        rdns.add(new Rdn("dc", "local"));
        rdns.add(new Rdn("dc", "fashionbotique"));
        rdns.add(new Rdn("ou", orgUnit.trim()));
        LdapName safeName = new LdapName(rdns);

        SearchControls controls = new SearchControls();
        controls.setSearchScope(SearchControls.ONELEVEL_SCOPE);
        NamingEnumeration results = ctx.search(safeName.toString(), "(objectClass=organizationalUnit)", controls);
        if (results != null && results.hasMore()) {
            SearchResult sr = (SearchResult) results.next();
            return sr.getName();
        }
        return null;
    }
}
