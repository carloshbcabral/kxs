package kotlinxmlsigner.internal.asic

import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.signature.SignatureFailure

internal enum class AsicSignatureState {
    VALID,
    INVALID_SIGNATURE,
    INVALID_DIGEST,
    REJECTED,
}

internal enum class AsicVerificationRejection {
    NO_CONFIGURED_KEY,
    SIGNATURE_COUNT_LIMIT,
    PAYLOAD_WORK_LIMIT,
    UNSUPPORTED_REFERENCE_FORM,
    SIGNED_PROPERTIES,
    MANIFEST_TARGET,
    MANIFEST_REFERENCE_LIMIT,
    PAYLOAD_REQUIRED,
}

internal sealed interface AsicVerificationFault {
    data class Profile(val reason: AsicVerificationRejection) : AsicVerificationFault

    data class Primitive(val failure: SignatureFailure) : AsicVerificationFault

    data class Archive(val reason: AsicPackageRejection) : AsicVerificationFault

    data class Xml(val reason: XmlRejection) : AsicVerificationFault

    data class Reference(val reason: XmlReferenceRejection) : AsicVerificationFault
}

internal data class AsicMemberWitness(val path: String, val referenceIndexes: List<Int>)

internal data class AsicSignatureCheck(
    val documentPath: String,
    val signatureIndex: Int,
    val state: AsicSignatureState,
    val authenticatedPayloads: List<AsicMemberWitness> = emptyList(),
    val fault: AsicVerificationFault? = null,
)

internal data class AsicDocumentRejection(val path: String, val fault: AsicVerificationFault)

internal class AsicPackageVerification(
    private val container: AsicPackageSnapshot,
    val signatures: List<AsicSignatureCheck>,
    val documentsRejected: List<AsicDocumentRejection>,
    val coveredPayloads: List<String>,
    val uncoveredPayloads: List<String>,
) {
    fun copyAuthenticatedPayload(path: String): ByteArray? =
        if (path in coveredPayloads) container.copyPart(path) else null
}

internal class AsicVerificationException(val fault: AsicVerificationFault) :
    IllegalArgumentException("ASiC verification rejected")

internal fun rejectAsicVerification(reason: AsicVerificationRejection): Nothing =
    throw AsicVerificationException(AsicVerificationFault.Profile(reason))
