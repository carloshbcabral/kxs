package auditcontrols;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/** Compile and inspect only. Never invoke any method from this class. */
public final class AuditUnsafeIo {
    private AuditUnsafeIo() {}

    public static String resolve(String value) throws IOException {
        return Files.readString(Path.of(value));
    }
}
