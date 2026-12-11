package auditcontrols;

import java.nio.file.Files;
import java.nio.file.Path;

/** Class initialization is inspected but this class is never loaded by the auditor. */
public final class AuditUnsafeInitializer {
    private static final boolean VALUE = Files.exists(Path.of("never-opened-by-control"));

    private AuditUnsafeInitializer() {}

    public static boolean resolve(String ignored) {
        return VALUE;
    }
}
