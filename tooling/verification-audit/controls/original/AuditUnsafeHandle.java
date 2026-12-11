package auditcontrols;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.function.Predicate;

/** The unsafe helper is found through a bootstrap method handle, without execution. */
public final class AuditUnsafeHandle {
    private AuditUnsafeHandle() {}

    public static Predicate<Path> resolve(String ignored) {
        return AuditUnsafeHandle::unsafe;
    }

    private static boolean unsafe(Path path) {
        return Files.exists(path);
    }
}
