package kotlinxmlsigner

import java.security.PublicKey
import java.security.cert.X509Certificate
import kotlinxmlsigner.internal.saml.SamlAssertionTrust
import kotlinxmlsigner.internal.signatureapi.jcaSamlTrust
import kotlinxmlsigner.internal.signatureinput.signatureInputCopy

/**
 * Ordered verification keys authorized by the caller for the expected SAML metadata feed.
 *
 * The key list must contain one to eight entries. The verification operation tries the keys in
 * order, allowing overlapping keys during rotation. Key objects must remain stable during use. An
 * embedded KeyInfo does not change this configuration.
 */
public class XmlSamlMetadataTrust(publicKeys: List<PublicKey>) {
    internal val configured: SamlAssertionTrust<PublicKey> = jcaSamlTrust(publicKeys)

    /** Creates trust configuration from caller-authorized credentials. */
    public companion object {
        /**
         * Uses the public keys of certificates already authorized by the caller, in list order.
         *
         * The caller owns feed authority binding, certificate path, validity, revocation and
         * removal of retired keys. This factory does not evaluate certificates.
         */
        public fun fromCertificates(certificates: List<X509Certificate>): XmlSamlMetadataTrust {
            val owned =
                signatureInputCopy(
                    values = certificates,
                    maximumEntries = SamlAssertionTrust.MAX_TRUSTED_KEYS,
                    inputName = "trusted certificates",
                    validate = {},
                )
            return XmlSamlMetadataTrust(owned.map { certificate -> certificate.publicKey })
        }
    }
}
