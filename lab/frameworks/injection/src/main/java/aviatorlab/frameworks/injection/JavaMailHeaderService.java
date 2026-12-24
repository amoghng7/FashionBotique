package aviatorlab.frameworks.injection;

import java.util.Properties;
import javax.mail.Message;
import javax.mail.Session;
import javax.mail.internet.InternetAddress;
import javax.mail.internet.MimeMessage;

/**
 * INJ-020 (vulnerable + safe twin): JavaMail subject/recipient/header injection.
 * Builds MimeMessage in-memory only; never contacts an SMTP server.
 */
public class JavaMailHeaderService {
    // Harmless decoy comment: msg.setHeader("X-Custom", customHeader); msg.setSubject(subject);

    public MimeMessage compose(String recipient, String subject, String customHeader) throws Exception {
        Session session = Session.getInstance(new Properties());
        MimeMessage msg = new MimeMessage(session);
        msg.setFrom(new InternetAddress("noreply@fashionbotique.local"));
        msg.addRecipients(Message.RecipientType.TO, InternetAddress.parse(recipient, false));
        msg.setSubject(subject);
        if (customHeader != null) {
            msg.setHeader("X-Note", customHeader);
        }
        msg.setText("Notification body");
        return msg;
    }

    public static final class JavaMailHeaderSafeControl {
        public MimeMessage compose(String recipient, String subject) throws Exception {
            assertNoControls(recipient, "recipient");
            assertNoControls(subject, "subject");
            InternetAddress[] parsed = InternetAddress.parse(recipient, true);
            if (parsed.length != 1) {
                throw new IllegalArgumentException("Exactly one valid recipient address required");
            }
            parsed[0].validate();
            Session session = Session.getInstance(new Properties());
            MimeMessage msg = new MimeMessage(session);
            msg.setFrom(new InternetAddress("noreply@fashionbotique.local"));
            msg.setRecipient(Message.RecipientType.TO, parsed[0]);
            msg.setSubject(subject, "UTF-8");
            msg.setText("Notification body", "UTF-8");
            return msg;
        }

        private static void assertNoControls(String value, String field) {
            if (value == null || value.trim().isEmpty()) {
                throw new IllegalArgumentException(field + " must not be blank");
            }
            for (int i = 0; i < value.length(); i++) {
                char c = value.charAt(i);
                if (c == '\r' || c == '\n' || c < 0x20 || c == 0x7F) {
                    throw new IllegalArgumentException("Control character rejected in " + field);
                }
            }
        }
    }
}
