package aviatordemo;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Intentionally vulnerable file archive, export path, and outbound HTTP service
 * demonstrating Zip Slip, partial path traversal sanitization, and SSRF.
 * For local Fortify Aviator remediation testing only.
 */
final class ArchiveAndHttpService {
    List<String> extractArchive(File zipFile, File targetDir) throws IOException {
        List<String> extracted = new ArrayList<String>();
        FileInputStream fis = new FileInputStream(zipFile);
        try {
            ZipInputStream zis = new ZipInputStream(fis);
            try {
                byte[] buffer = new byte[4096];
                ZipEntry entry = zis.getNextEntry();
                while (entry != null) {
                    File outFile = new File(targetDir, entry.getName());
                    if (entry.isDirectory()) {
                        outFile.mkdirs();
                    } else {
                        File parent = outFile.getParentFile();
                        if (parent != null) {
                            parent.mkdirs();
                        }
                        FileOutputStream fos = new FileOutputStream(outFile);
                        try {
                            int len = zis.read(buffer);
                            while (len > 0) {
                                fos.write(buffer, 0, len);
                                len = zis.read(buffer);
                            }
                        } finally {
                            fos.close();
                        }
                        extracted.add(outFile.getName());
                    }
                    zis.closeEntry();
                    entry = zis.getNextEntry();
                }
            } finally {
                zis.close();
            }
        } finally {
            fis.close();
        }
        return extracted;
    }

    String writeExportFile(DemoRequestContext ctx, String content) throws IOException {
        String sanitized = ctx.stripTraversalOnce(ctx.getExportName());
        File baseDir = new File("demo-exports");
        File outFile = new File(baseDir, sanitized);
        Writer writer = new OutputStreamWriter(new FileOutputStream(outFile), "UTF-8");
        try {
            writer.write(content);
        } finally {
            writer.close();
        }
        return outFile.getPath();
    }

    String fetchPartnerFeed(DemoRequestContext ctx) throws IOException {
        URL url = new URL(ctx.getEndpoint());
        HttpURLConnection connection = (HttpURLConnection) url.openConnection();
        connection.setInstanceFollowRedirects(true);
        connection.setRequestMethod("GET");
        connection.setConnectTimeout(5000);
        connection.setReadTimeout(5000);

        StringBuffer responseBody = new StringBuffer();
        BufferedReader reader = new BufferedReader(
                new InputStreamReader(connection.getInputStream(), "UTF-8"));
        try {
            String line = reader.readLine();
            while (line != null) {
                responseBody.append(line).append('\n');
                line = reader.readLine();
            }
        } finally {
            reader.close();
            connection.disconnect();
        }
        return responseBody.toString();
    }
}
