package auditcontrols;

import java.util.UUID;

/** Compile and inspect only. Never invoke any method from this class. */
public final class AuditUnknownExternal {
    private AuditUnknownExternal() {}

    public static UUID resolve(String value) {
        return UUID.nameUUIDFromBytes(value.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }
}
