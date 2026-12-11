package auditcontrols;

public final class AuditLongSafe {
    private final long value;

    private AuditLongSafe(long value) {
        this.value = value;
    }

    public static int resolve(Object input) {
        return input.hashCode();
    }

    @Override
    public int hashCode() {
        return Long.hashCode(value);
    }
}
