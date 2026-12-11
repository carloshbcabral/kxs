package auditcontrols;

import java.nio.file.Files;
import java.nio.file.Path;

/** Own interface dispatch must include the unsafe implementation without running it. */
public final class AuditUnsafeVirtual {
    private AuditUnsafeVirtual() {}

    public static boolean resolve(String ignored) {
        Evaluation evaluation = new UnsafeImplementation();
        return evaluation.evaluate();
    }

    private interface Evaluation {
        boolean evaluate();
    }

    private static final class UnsafeImplementation implements Evaluation {
        @Override
        public boolean evaluate() {
            return Files.exists(Path.of("never-opened-by-control"));
        }
    }
}
