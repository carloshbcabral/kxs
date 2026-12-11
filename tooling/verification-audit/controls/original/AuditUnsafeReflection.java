package auditcontrols;

/** Compile and inspect only. Never invoke any method from this class. */
public final class AuditUnsafeReflection {
    private AuditUnsafeReflection() {}

    public static Class<?> resolve(String value) throws ClassNotFoundException {
        return Class.forName(value);
    }
}
