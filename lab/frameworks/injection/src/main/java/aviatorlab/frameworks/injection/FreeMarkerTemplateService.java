package aviatorlab.frameworks.injection;

import freemarker.cache.StringTemplateLoader;
import freemarker.template.Configuration;
import freemarker.template.Template;
import java.io.StringReader;
import java.io.StringWriter;
import java.util.Map;

/**
 * INJ-016 (vulnerable + safe twin): FreeMarker treats user text as template source
 * vs fixed server-side template IDs with HTML auto-escaping.
 */
public class FreeMarkerTemplateService {
    // Harmless decoy comment: new Template("user", new StringReader(userTemplate), cfg).process(model, out);

    public String renderUserTemplate(String userTemplate, Map<String, Object> model) throws Exception {
        Configuration cfg = new Configuration(Configuration.VERSION_2_3_32);
        Template tpl = new Template("user-inline", new StringReader(userTemplate), cfg);
        StringWriter out = new StringWriter();
        tpl.process(model, out);
        return out.toString();
    }

    public static final class FreeMarkerTemplateSafeControl {
        private final Configuration cfg;

        public FreeMarkerTemplateSafeControl() {
            cfg = new Configuration(Configuration.VERSION_2_3_32);
            cfg.setOutputFormat(freemarker.core.HTMLOutputFormat.INSTANCE);
            cfg.setNewBuiltinClassResolver(freemarker.core.TemplateClassResolver.ALLOWS_NOTHING_RESOLVER);
            StringTemplateLoader loader = new StringTemplateLoader();
            loader.putTemplate("welcome.ftlh", "<p>Hello, ${userName}!</p>");
            loader.putTemplate("receipt.ftlh", "<p>Order ${orderId}</p>");
            cfg.setTemplateLoader(loader);
        }

        public String renderById(String templateId, Map<String, Object> model) throws Exception {
            if (!"welcome.ftlh".equals(templateId) && !"receipt.ftlh".equals(templateId)) {
                throw new IllegalArgumentException("Unknown template ID: " + templateId);
            }
            Template tpl = cfg.getTemplate(templateId);
            StringWriter out = new StringWriter();
            tpl.process(model, out);
            return out.toString();
        }
    }
}
