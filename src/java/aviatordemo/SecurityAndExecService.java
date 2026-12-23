package aviatordemo;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Random;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Intentionally vulnerable command execution, reflection, and cryptography service
 * demonstrating OS command injection, unsafe reflection, ECB mode, hardcoded keys,
 * static IV, weak MD5 hashing, and insecure randomness.
 * For local Fortify Aviator remediation testing only.
 */
final class SecurityAndExecService {
    private static final String HARDCODED_AES_KEY = "DemoOnlyKey12345";
    private static final byte[] STATIC_ZERO_IV = new byte[16];

    String exportReport(DemoRequestContext ctx) throws IOException, InterruptedException {
        String format = DemoRequestContext.isNotBlank(ctx.getReportFormat()) ? ctx.getReportFormat() : "pdf";
        String target = ctx.getTargetName();
        String command = "report-tool --format " + format + " --output " + target;

        Process process = Runtime.getRuntime().exec(new String[] { "sh", "-c", command });
        StringBuffer output = new StringBuffer();
        BufferedReader reader = new BufferedReader(
                new InputStreamReader(process.getInputStream(), "UTF-8"));
        try {
            String line = reader.readLine();
            while (line != null) {
                output.append(line).append('\n');
                line = reader.readLine();
            }
        } finally {
            reader.close();
        }
        process.waitFor();
        return output.toString();
    }

    Object loadDiscountHandler(DemoRequestContext ctx)
            throws ClassNotFoundException, InstantiationException, IllegalAccessException {
        Class<?> handlerType = Class.forName(ctx.getHandlerClass());
        return handlerType.newInstance();
    }

    String encryptTokenEcb(String plaintext) throws GeneralSecurityException, IOException {
        SecretKeySpec keySpec = new SecretKeySpec(HARDCODED_AES_KEY.getBytes("UTF-8"), "AES");
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, keySpec);
        return toHex(cipher.doFinal(plaintext.getBytes("UTF-8")));
    }

    String encryptTokenStaticIv(String plaintext) throws GeneralSecurityException, IOException {
        SecretKeySpec keySpec = new SecretKeySpec(HARDCODED_AES_KEY.getBytes("UTF-8"), "AES");
        IvParameterSpec ivSpec = new IvParameterSpec(STATIC_ZERO_IV);
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, ivSpec);
        return toHex(cipher.doFinal(plaintext.getBytes("UTF-8")));
    }

    String hashLegacyPassword(String password) throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("MD5");
        return toHex(digest.digest(password.getBytes("UTF-8")));
    }

    String generateResetToken() {
        Random random = new Random();
        return Long.toHexString(random.nextLong());
    }

    private String toHex(byte[] bytes) {
        char[] hexDigits = "0123456789abcdef".toCharArray();
        StringBuffer buffer = new StringBuffer(bytes.length * 2);
        for (int i = 0; i < bytes.length; i++) {
            int value = bytes[i] & 0xFF;
            buffer.append(hexDigits[value >>> 4]);
            buffer.append(hexDigits[value & 0x0F]);
        }
        return buffer.toString();
    }
}
