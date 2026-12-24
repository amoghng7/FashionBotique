package aviatorlab.harness.doubles;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.BasicAttributes;
import javax.naming.directory.DirContext;
import javax.naming.directory.SearchResult;

/**
 * In-memory LDAP DirContext recorder for INJ-008.
 * Captures every search base DN without contacting any directory service.
 */
public final class FakeLdapDirectory {
    private final List<SearchCall> calls = Collections.synchronizedList(new ArrayList<>());

    public DirContext asDirContext() {
        return (DirContext) Proxy.newProxyInstance(
                FakeLdapDirectory.class.getClassLoader(),
                new Class<?>[]{DirContext.class},
                (proxy, method, args) -> {
                    String m = method.getName();
                    if ("search".equals(m) && args != null && args.length >= 2) {
                        String baseDn = String.valueOf(args[0]);
                        String filter = String.valueOf(args[1]);
                        calls.add(new SearchCall(baseDn, filter));
                        return singletonEnum(new SearchResult(baseDn, null, new BasicAttributes("cn", baseDn)));
                    }
                    if ("close".equals(m)) {
                        return null;
                    }
                    if ("toString".equals(m)) {
                        return "FakeLdapDirectory";
                    }
                    throw new UnsupportedOperationException("Unsupported DirContext call: " + m);
                });
    }

    public List<SearchCall> recordedCalls() {
        synchronized (calls) {
            return new ArrayList<>(calls);
        }
    }

    public void clear() {
        calls.clear();
    }

    private static NamingEnumeration<SearchResult> singletonEnum(SearchResult item) {
        return new NamingEnumeration<SearchResult>() {
            private boolean consumed;
            @Override public SearchResult next() { return nextElement(); }
            @Override public boolean hasMore() { return !consumed; }
            @Override public void close() {}
            @Override public boolean hasMoreElements() { return !consumed; }
            @Override public SearchResult nextElement() {
                if (consumed) {
                    throw new java.util.NoSuchElementException();
                }
                consumed = true;
                return item;
            }
        };
    }

    public static final class SearchCall {
        public final String baseDn;
        public final String filter;

        public SearchCall(String baseDn, String filter) {
            this.baseDn = baseDn;
            this.filter = filter;
        }
    }
}
