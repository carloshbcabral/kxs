package auditcontrols;

import java.util.Arrays;

/** Inspection-only fixtures: these application methods must never be invoked by the audit. */
public final class AuditPrimitiveArrays {
    private AuditPrimitiveArrays() {}

    public static int byteHash(String ignored) {
        return Arrays.hashCode(new byte[] {1, -2, 3});
    }

    public static String byteText(String ignored) {
        return Arrays.toString(new byte[] {1, -2, 3});
    }

    public static int objectHash(String value) {
        return Arrays.hashCode(new Object[] {value});
    }

    public static String objectText(String value) {
        return Arrays.toString(new Object[] {value});
    }
}
