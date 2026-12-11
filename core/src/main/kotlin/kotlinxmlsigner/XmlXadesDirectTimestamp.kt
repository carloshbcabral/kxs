package kotlinxmlsigner

import kotlinxmlsigner.internal.xades.DirectTimeAbsence
import kotlinxmlsigner.internal.xades.DirectTimeInput

/**
 * Direct timestamp input from the selected signature or a reason the operation could not issue it.
 */
public sealed interface XmlXadesDirectTimestamp {
    /**
     * Owned single-token input bound to this signature's canonical SignatureValue and XML signer.
     * The embedded token still requires CMS authentication, imprint, policy and path verification.
     */
    public class Captured
    internal constructor(
        /** The exact canonical input and one embedded token, available through detached copies. */
        public val input: XmlSignatureTimestampInput,
        private val signingCertificateDer: ByteArray,
    ) : XmlXadesDirectTimestamp {
        /** Returns an independent copy of the certificate whose signed binding matched the XML. */
        public fun copySigningCertificateDer(): ByteArray = signingCertificateDer.copyOf()
    }

    /** No timestamp bytes were issued for this observation. */
    // Only the verifier issues outcomes; public copy/component operations would enlarge this
    // contract.
    @Suppress("UseDataClass")
    public class NotCaptured
    internal constructor(
        /** The reason category for withholding timestamp input. */
        public val disposition: XmlXadesTimestampDisposition,
        /** Library detail for a rejected or unsupported form or a processing failure. */
        public val reasonCode: String? = null,
    ) : XmlXadesDirectTimestamp
}

/** Reasons the operation did not capture a supported direct timestamp input. */
public enum class XmlXadesTimestampDisposition {
    /** A prerequisite, including signature selection or required data coverage, did not match. */
    NOT_ASSESSED,
    /** The selected QualifyingProperties has no UnsignedProperties wrapper. */
    UNSIGNED_PROPERTIES_ABSENT,
    /** An UnsignedProperties wrapper was present but empty. */
    UNSIGNED_PROPERTIES_EMPTY,
    /** A rule for the supported property form was violated. */
    REJECTED,
    /** The operation does not support this property form. */
    UNSUPPORTED,
    /** A processing constraint or consistency check stopped evaluation. */
    PROCESSING_FAILURE,
}

internal fun DirectTimeInput.observation(): XmlXadesDirectTimestamp =
    when (this) {
        is DirectTimeInput.Captured ->
            XmlXadesDirectTimestamp.Captured(inputs.single(), signingCertificateDer)
        is DirectTimeInput.Unavailable -> unavailable()
    }

internal fun DirectTimeInput.Unavailable.unavailable(): XmlXadesDirectTimestamp.NotCaptured =
    when (this) {
        DirectTimeInput.NotAssessed ->
            XmlXadesDirectTimestamp.NotCaptured(XmlXadesTimestampDisposition.NOT_ASSESSED)
        is DirectTimeInput.Missing ->
            XmlXadesDirectTimestamp.NotCaptured(
                when (reason) {
                    DirectTimeAbsence.UNSIGNED_PROPERTIES_ABSENT ->
                        XmlXadesTimestampDisposition.UNSIGNED_PROPERTIES_ABSENT
                    DirectTimeAbsence.UNSIGNED_PROPERTIES_EMPTY ->
                        XmlXadesTimestampDisposition.UNSIGNED_PROPERTIES_EMPTY
                },
            )
        is DirectTimeInput.Rejected ->
            XmlXadesDirectTimestamp.NotCaptured(XmlXadesTimestampDisposition.REJECTED, reason)
        is DirectTimeInput.Unsupported ->
            XmlXadesDirectTimestamp.NotCaptured(XmlXadesTimestampDisposition.UNSUPPORTED, reason)
        is DirectTimeInput.ProcessingFailure ->
            XmlXadesDirectTimestamp.NotCaptured(
                XmlXadesTimestampDisposition.PROCESSING_FAILURE,
                reason,
            )
    }
