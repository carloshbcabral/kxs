package auditcontrols;

public final class AuditLongUnknown {
    private final long value;

    private AuditLongUnknown(long value) {
        this.value = value;
    }

    public static int resolve(Object input) {
        return input.hashCode();
    }

    @Override
    public int hashCode() {
        return Long.bitCount(value);
    }
}
