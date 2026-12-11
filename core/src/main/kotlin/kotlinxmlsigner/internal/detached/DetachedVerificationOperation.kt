package kotlinxmlsigner.internal.detached

import java.security.MessageDigest
import java.security.PublicKey
import kotlinxmlsigner.XmlDetachedPayloadRequirement
import kotlinxmlsigner.XmlDetachedResourceLimits
import kotlinxmlsigner.XmlDetachedResourceResolver
import kotlinxmlsigner.XmlDetachedSignatureChecked
import kotlinxmlsigner.XmlPayloadCoverageState
import kotlinxmlsigner.XmlSignatureAssessments
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureReferenceRejection
import kotlinxmlsigner.XmlSignatureReferenceResult
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.JcaSignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureFailure
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signatureapi.SignaturePublicMapping
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationOptions

/**
 * Suspend materialization is explicit and occurs only after complete SignatureValue authentication.
 */
internal class DetachedVerificationOperation(
    private val options: SignatureVerificationOptions,
    private val work: XmlSelectionWork,
) {
    suspend fun verify(
        xml: String,
        key: PublicKey,
        requiredPayload: XmlDetachedPayloadRequirement,
        resolver: XmlDetachedResourceResolver,
        resourceLimits: XmlDetachedResourceLimits,
    ): XmlDetachedSignatureChecked {
        val requiredUri = DetachedReferenceUri.require(requiredPayload.referenceUri, work)
        val snapshot = XmlSnapshot.prepare(xml = xml, limits = options.xml, work = work)
        val tree = SignatureTree(snapshot, work)
        val shape = DetachedSignatureParser(tree, options.signature).parse()
        val crypto = JcaSignatureCrypto(options.rsa, work.checkpoint)
        val engine =
            DetachedSignatureEngine(
                tree = tree,
                canonical =
                    SignatureCanonicalWork(options.signature, options.xml.maxOutputBytes, work),
                crypto = crypto,
            )
        val isSignatureValid = engine.authenticate(shape, key)
        return when {
            !isSignatureValid ->
                checked(
                    shape.referenceUri,
                    requiredUri,
                    DetachedCheckOutcome(XmlSignatureCheckState.INVALID),
                )
            shape.referenceUri != requiredUri ->
                checked(
                    uri = shape.referenceUri,
                    requiredUri = requiredUri,
                    outcome =
                        DetachedCheckOutcome(
                            signature = XmlSignatureCheckState.VALID,
                            coverage = XmlPayloadCoverageState.MISMATCH,
                            failure =
                                XmlSignatureFailure.Reference(
                                    XmlSignatureReferenceRejection.LOCATION_MISMATCH,
                                ),
                        ),
                )
            else ->
                checkResource(
                    shape = shape,
                    requiredUri = requiredUri,
                    resolver = resolver,
                    resourceLimits = resourceLimits,
                    crypto = crypto,
                )
        }
    }

    private suspend fun checkResource(
        shape: DetachedSignatureShape,
        requiredUri: String,
        resolver: XmlDetachedResourceResolver,
        resourceLimits: XmlDetachedResourceLimits,
        crypto: JcaSignatureCrypto,
    ): XmlDetachedSignatureChecked {
        val resourceWork =
            DetachedResourceWork(
                resourceLimits,
                options.signature.maxReferenceBytes,
                work.checkpoint,
            )
        return try {
            val resource = resourceWork.resolve(shape.referenceUri, resolver)
            val digest = resource.digest(crypto, resourceWork)
            val isMatching = MessageDigest.isEqual(digest, shape.digestValue)
            work.checkpoint()
            checked(
                uri = shape.referenceUri,
                requiredUri = requiredUri,
                outcome =
                    DetachedCheckOutcome(
                        signature = XmlSignatureCheckState.VALID,
                        reference =
                            if (isMatching) {
                                XmlSignatureCheckState.VALID
                            } else {
                                XmlSignatureCheckState.INVALID
                            },
                        coverage =
                            if (isMatching) {
                                XmlPayloadCoverageState.MATCH
                            } else {
                                XmlPayloadCoverageState.NOT_EVALUATED
                            },
                        payload = if (isMatching) resource.protectedOctets(digest) else null,
                    ),
            )
        } catch (failure: XmlReferenceException) {
            resourceFailure(
                shape.referenceUri,
                requiredUri,
                SignatureFailure.Reference(failure.reason),
            )
        } catch (failure: SignatureOperationException) {
            resourceFailure(shape.referenceUri, requiredUri, SignatureFailure.Shape(failure.reason))
        }
    }

    private fun resourceFailure(
        uri: String,
        requiredUri: String,
        failure: SignatureFailure,
    ): XmlDetachedSignatureChecked =
        checked(
            uri = uri,
            requiredUri = requiredUri,
            outcome =
                DetachedCheckOutcome(
                    signature = XmlSignatureCheckState.VALID,
                    failure = SignaturePublicMapping.failure(failure),
                ),
        )

    private fun checked(
        uri: String,
        requiredUri: String,
        outcome: DetachedCheckOutcome,
    ): XmlDetachedSignatureChecked =
        XmlDetachedSignatureChecked(
            signature = outcome.signature,
            integrity =
                if (outcome.signature != XmlSignatureCheckState.VALID) {
                    outcome.signature
                } else {
                    outcome.reference
                },
            references =
                listOf(
                    XmlSignatureReferenceResult(
                        index = 0,
                        state = outcome.reference,
                        canonicalization = null,
                        failure = outcome.failure,
                    ),
                ),
            coverage = outcome.coverage,
            resource =
                DetachedCheckedResource(
                    referenceUri = uri,
                    requiredReferenceUri = requiredUri,
                    payload = outcome.payload,
                ),
            assessments = XmlSignatureAssessments(),
        )
}
