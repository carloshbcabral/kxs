package kotlinxmlsigner

import kotlinxmlsigner.internal.collections.snapshotList

/** Inspection of all supported direct SignatureTimeStamp properties on one selected signature. */
public sealed class XmlXadesTimestamps
private constructor(
    /** Signature integrity, certificate binding, signed properties and required data coverage. */
    public val signedPrerequisites: XmlXadesSignedPrerequisites,
) {
    /**
     * One owned timestamp input per property, in XML order, bound to the same signing certificate.
     */
    public class Captured
    internal constructor(
        signedPrerequisites: XmlXadesSignedPrerequisites,
        inputs: List<XmlSignatureTimestampInput>,
        private val signingCertificateDer: ByteArray,
    ) : XmlXadesTimestamps(signedPrerequisites) {
        /** Read-only ordered inputs. Each contains one token for independent authentication. */
        public val inputs: List<XmlSignatureTimestampInput> = snapshotList(inputs)

        /** Returns an independent copy of the certificate whose signed binding matched the XML. */
        public fun copySigningCertificateDer(): ByteArray = signingCertificateDer.copyOf()
    }

    /** The verifier withheld the entire collection. */
    public class NotCaptured
    internal constructor(
        signedPrerequisites: XmlXadesSignedPrerequisites,
        observation: XmlXadesDirectTimestamp.NotCaptured,
    ) : XmlXadesTimestamps(signedPrerequisites) {
        /** Reason category for withholding the ordered inputs. */
        public val disposition: XmlXadesTimestampDisposition = observation.disposition

        /** Detail of the rejected, unsupported or unavailable property. */
        public val reasonCode: String? = observation.reasonCode
    }
}
