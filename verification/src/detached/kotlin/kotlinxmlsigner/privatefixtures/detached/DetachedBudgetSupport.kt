package kotlinxmlsigner.privatefixtures.detached

import kotlinxmlsigner.XmlCreatedDetachedSignature
import kotlinxmlsigner.XmlDetachedResourceLimits
import kotlinxmlsigner.XmlDetachedSignatureOptions
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSignatureCreator
import kotlinxmlsigner.XmlSignatureLimits
import kotlinxmlsigner.XmlSignatureReferenceLimits
import kotlinxmlsigner.XmlSignatureVerifier

internal data class DetachedBudgetConfig(
    val signature: XmlSignatureLimits = XmlSignatureLimits(maxTransformsPerReference = 0),
    val xml: XmlLimits = XmlLimits(),
    val reference: XmlSignatureReferenceLimits = XmlSignatureReferenceLimits(),
    val resource: XmlDetachedResourceLimits = XmlDetachedResourceLimits(),
    val uri: String = DETACHED_URI,
)

/** Configuration-derived hints are compared with the actual public resolver request. */
internal class DetachedBudgetSupport(private val fixture: DetachedFixture) {
    val original: DetachedOriginal
        get() = fixture.originals[DetachedBody.ALL256.ordinal]

    suspend fun create(config: DetachedBudgetConfig): XmlCreatedDetachedSignature =
        fixture.create(
            pair = original.pair,
            content = original.content,
            referenceUri = config.uri,
            configuration =
                DetachedCreationConfiguration(
                    creator = creator(config),
                    resourceLimits = config.resource,
                ),
        )

    suspend fun rejectCreation(config: DetachedBudgetConfig, expected: String): String {
        val sentinel = UnavailableDetachedKey()
        val result =
            creator(config)
                .createDetached(
                    content = original.content,
                    privateKey = sentinel,
                    publicKey = original.pair.public,
                    options = XmlDetachedSignatureOptions(referenceUri = config.uri),
                    resourceLimits = config.resource,
                )
        val actual = detachedCreationFailure(result)
        check(actual == expected && sentinel.reads.get() == 0) {
            "Expected $expected; observed $actual; privateReads=${sentinel.reads.get()}."
        }
        return actual
    }

    suspend fun verify(
        config: DetachedBudgetConfig,
        xml: String = original.xml,
        content: ByteArray = original.content,
    ): DetachedProbe =
        fixture.verify(
            xml = xml,
            key = original.pair.public,
            content = content,
            identity = DetachedUriRequirement(referenceUri = config.uri),
            configuration =
                DetachedVerificationConfiguration(
                    verifier =
                        XmlSignatureVerifier(
                            xmlLimits = config.xml,
                            referenceLimits = config.reference,
                            signatureLimits = config.signature,
                        ),
                    resourceLimits = config.resource,
                    expectedMaxBytes =
                        minOf(
                                a = config.resource.maxResourceBytes.toLong(),
                                b = config.signature.maxReferenceBytes.toLong(),
                                c = config.resource.maxDigestBytes,
                            )
                            .toInt(),
                ),
        )

    private fun creator(config: DetachedBudgetConfig): XmlSignatureCreator =
        XmlSignatureCreator(
            xmlLimits = config.xml,
            referenceLimits = config.reference,
            signatureLimits = config.signature,
        )
}
