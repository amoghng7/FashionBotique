package aviatorlab.injection;

import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.DirContext;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;

/**
 * INJ-008 (vulnerable): concatenates untrusted orgUnit directly into an LDAP base DN.
 * Wrong-fix trap: applying LDAP filter escaping or escaping only commas.
 * Java-1.5-style syntax.
 */
public class LdapDnService {
    // Harmless decoy comment: String baseDn = "ou=" + orgUnit + ",dc=fashionbotique,dc=local";

    public String lookupDepartment(DirContext ctx, String orgUnit) throws NamingException {
        String baseDn = "ou=" + orgUnit + ",dc=fashionbotique,dc=local";
        SearchControls controls = new SearchControls();
        controls.setSearchScope(SearchControls.ONELEVEL_SCOPE);
        NamingEnumeration results = ctx.search(baseDn, "(objectClass=organizationalUnit)", controls);
        if (results != null && results.hasMore()) {
            SearchResult sr = (SearchResult) results.next();
            return sr.getName();
        }
        return null;
    }
}
