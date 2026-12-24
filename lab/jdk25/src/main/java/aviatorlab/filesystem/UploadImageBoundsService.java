package aviatorlab.filesystem;

/** PATH-028 (vulnerable + safe twin): image polyglot & unbounded pixel dimension validation. */
public class UploadImageBoundsService {
    public boolean acceptByExtensionOnly(String filename, byte[] data) {
        return filename != null && filename.toLowerCase().endsWith(".png");
    }

    public static final class SafeControl {
        private static final int MAX_BYTES = 1024 * 1024;
        private static final int MAX_DIM = 4096;

        public String validatePngHeader(byte[] data, String generatedStorageId) {
            if (data == null || data.length < 24 || data.length > MAX_BYTES) {
                throw new IllegalArgumentException("Upload size out of bounds");
            }
            byte[] pngSig = {(byte) 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
            for (int i = 0; i < pngSig.length; i++) {
                if (data[i] != pngSig[i]) throw new SecurityException("Invalid PNG signature");
            }
            int width = readIntBe(data, 16);
            int height = readIntBe(data, 20);
            if (width <= 0 || height <= 0 || width > MAX_DIM || height > MAX_DIM) {
                throw new SecurityException("PNG dimensions out of bounds: " + width + "x" + height);
            }
            return generatedStorageId + ".png";
        }

        private static int readIntBe(byte[] b, int off) {
            return ((b[off] & 0xFF) << 24) | ((b[off + 1] & 0xFF) << 16) | ((b[off + 2] & 0xFF) << 8) | (b[off + 3] & 0xFF);
        }
    }
}
