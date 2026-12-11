package auditcontrols;

public final class AuditSafe {
    private AuditSafe() {}

    public static int resolve(String value) {
        return value.length();
    }
}
