package kotlinxmlsigner

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinxmlsigner.internal.saml.METADATA_NAMESPACE
import kotlinxmlsigner.internal.saml.SamlSignatureElement
import kotlinxmlsigner.internal.signature.SignatureFailure
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signatureapi.SamlPayloadVerificationOperation
import kotlinxmlsigner.internal.signatureapi.SignaturePublicMapping
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationOptions

/** Bounded verification of an exact directly signed SAML 2.0 metadata descriptor on Android. */
public class XmlSamlMetadataVerifier(
    xmlLimits: XmlLimits = XmlLimits(),
    referenceLimits: XmlSignatureReferenceLimits = XmlSignatureReferenceLimits(),
    signatureLimits: XmlSignatureLimits = XmlSignatureLimits(),
    receiptLimits: XmlSignatureReceiptLimits = XmlSignatureReceiptLimits(),
    rsaPolicy: XmlSignatureRsaPolicy = XmlSignatureRsaPolicy(),
    workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    private val operation =
        SamlPayloadVerificationOperation(
            options =
                SignatureVerificationOptions(
                    xml = xmlLimits,
                    reference = referenceLimits,
                    signature = signatureLimits,
                    receipt = receiptLimits,
                    rsa = rsaPolicy,
                ),
            workerDispatcher = workerDispatcher,
        )

    /**
     * Checks the exact EntityDescriptor or EntitiesDescriptor and its sole direct Reference.
     *
     * Choose [trust] for the expected metadata feed independently of the input. Use the admitted
     * canonical payload to read any covered member. The caller applies desired entity identity,
     * freshness, cache, and role policy to that authenticated view. A checked child authenticates
     * only its own covered subtree. Role KeyDescriptors do not configure metadata signature trust.
     */
    public suspend fun verify(
        xml: String,
        requiredPayload: XmlPayloadRequirement,
        trust: XmlSamlMetadataTrust,
    ): XmlSamlMetadataVerification {
        currentCoroutineContext().ensureActive()
        val kind = metadataKind(requiredPayload.location.expectedName)
        if (kind == null) {
            return XmlSamlMetadataVerification(
                verification =
                    XmlSignatureRejected(
                        SignaturePublicMapping.failure(
                            SignatureFailure.Shape(SignatureRejection.SIGNATURE_SELECTION),
                        ),
                    ),
                trustedKeyIndex = null,
            )
        }
        val check =
            operation.check(
                xml = xml,
                requirement = requiredPayload,
                trust = trust.configured,
                kind = kind,
            )
        return XmlSamlMetadataVerification(check.verification, check.trustedKeyIndex)
    }
}

private fun metadataKind(name: XmlExpandedName): SamlSignatureElement? {
    if (name.namespaceUri != METADATA_NAMESPACE) return null
    return when (name.localName) {
        "EntityDescriptor" -> SamlSignatureElement.METADATA_ENTITY
        "EntitiesDescriptor" -> SamlSignatureElement.METADATA_GROUP
        else -> null
    }
}
