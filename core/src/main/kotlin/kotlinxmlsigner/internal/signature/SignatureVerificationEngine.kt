package kotlinxmlsigner.internal.signature

import kotlinxmlsigner.XmlSignatureManifestLimits
import kotlinxmlsigner.internal.collections.snapshotList
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** Operation-confined signature-first validation; cancellation never produces a partial result. */
internal class SignatureVerificationEngine<K : Any>(
    private val tree: SignatureTree,
    private val limits: SignatureOperationLimits,
    private val xmlOutputLimit: Int,
    private val crypto: VerificationOperations<K>,
    private val projection: SignatureProjectionRequest? = null,
    private val manifestLimits: XmlSignatureManifestLimits? = null,
) {
    private val signatureValue = SignatureValueVerification(tree, crypto)

    fun verify(signature: XmlNodeKey, key: K): SignatureEngineResult =
        verify(signature, key, allowExtendedTransforms = false)

    fun verify(
        signature: XmlNodeKey,
        key: K,
        allowExtendedTransforms: Boolean,
        canonicalWork: SignatureCanonicalWork = canonicalWork(),
    ): SignatureEngineResult =
        verifyDirect(
            signature = signature,
            key = key,
            allowExtendedTransforms = allowExtendedTransforms,
            wire = SignatureWireRules.Base,
            canonicalWork = canonicalWork,
        )

    fun verifyDirect(
        signature: XmlNodeKey,
        key: K,
        allowExtendedTransforms: Boolean,
        wire: SignatureWireRules,
        canonicalWork: SignatureCanonicalWork = canonicalWork(),
    ): SignatureEngineResult {
        val shape = parse(signature, allowExtendedTransforms, wire)
        val isValid = signatureValue.verify(shape, key, canonicalWork)
        return finish(
            shape = shape,
            signatureState = signatureState(isValid),
            allowExtendedTransforms = allowExtendedTransforms,
            canonicalWork = canonicalWork,
        )
    }

    /** Profile constraints run on the same parsed shape before any cryptographic provider call. */
    fun verifyProfile(
        signature: XmlNodeKey,
        trustedKeys: List<K>,
        validateShape: (SignatureShape) -> Unit,
    ): SignatureProfileVerification =
        verifyProjectedProfile(signature, trustedKeys) { shape ->
            validateShape(shape)
            emptyMap()
        }

    /** Projects several required parts during their original verified digest passes. */
    fun verifyProjectedProfile(
        signature: XmlNodeKey,
        trustedKeys: List<K>,
        prepare: (SignatureShape) -> Map<Int, SignatureProjectionRequest>,
    ): SignatureProfileVerification {
        val shape = parse(signature, allowExtendedTransforms = false)
        val projected = prepare(shape)
        for ((index, request) in projected) {
            check(index in shape.references.indices && request.referenceIndex == index)
            tree.snapshot.element(request.target)
        }
        val canonicalWork = canonicalWork()
        val keyIndex = signatureValue.select(shape, trustedKeys, canonicalWork)
        val result =
            finish(
                shape = shape,
                signatureState = signatureState(keyIndex != null),
                allowExtendedTransforms = false,
                canonicalWork = canonicalWork,
                projected = projected,
            )
        return SignatureProfileVerification(result = result, signatureKeyIndex = keyIndex)
    }

    private fun parse(
        signature: XmlNodeKey,
        allowExtendedTransforms: Boolean,
        wire: SignatureWireRules = SignatureWireRules.Base,
    ): SignatureShape {
        tree.work.checkpoint()
        if (projection != null) tree.snapshot.element(projection.target)
        return SignatureShapeParser(tree, limits, wire)
            .parse(signature, allowExtendedTransforms, allowManifest = manifestLimits != null)
    }

    private fun finish(
        shape: SignatureShape,
        signatureState: SignatureCheckState,
        allowExtendedTransforms: Boolean,
        canonicalWork: SignatureCanonicalWork,
        projected: Map<Int, SignatureProjectionRequest> = emptyMap(),
    ): SignatureEngineResult {
        val references =
            verifyReferences(
                shape = shape,
                state = signatureState,
                canonicalWork = canonicalWork,
                projected = projected,
            )
        val result = SignatureEngineResult(shape, signatureState, snapshotList(references))
        val areExtendedTransformsAllowed =
            allowExtendedTransforms && shape.canonicalization.inclusivePrefixes == null
        val manifest = verifyManifest(result, canonicalWork, areExtendedTransformsAllowed)
        tree.work.checkpoint()
        return if (manifest == null) result else result.copy(manifest = manifest)
    }

    fun canonicalWork(): SignatureCanonicalWork =
        SignatureCanonicalWork(
            limits = limits,
            xmlOutputLimit = xmlOutputLimit,
            work = tree.work,
        )

    private fun verifyReferences(
        shape: SignatureShape,
        state: SignatureCheckState,
        canonicalWork: SignatureCanonicalWork,
        projected: Map<Int, SignatureProjectionRequest>,
    ): List<SignatureReferenceCheck> {
        fun validator(request: SignatureProjectionRequest?): SignatureReferenceValidator =
            SignatureReferenceValidator(
                tree = tree,
                canonicalWork = canonicalWork,
                crypto = crypto,
                projection = request,
                isManifestAllowed = manifestLimits != null,
            )
        val defaultValidator = validator(projection)
        return shape.references.mapIndexed { index, reference ->
            tree.work.checkpoint()
            if (state == SignatureCheckState.VALID) {
                val checker = projected[index]?.let(::validator) ?: defaultValidator
                checker.check(reference, index)
            } else {
                SignatureReferenceCheck(
                    reference = reference,
                    state = SignatureCheckState.NOT_EVALUATED,
                )
            }
        }
    }

    private fun verifyManifest(
        result: SignatureEngineResult,
        canonicalWork: SignatureCanonicalWork,
        allowExtendedTransforms: Boolean,
    ): SignatureManifestResult? = manifestLimits?.let { policy ->
        val validator =
            SignatureReferenceValidator(
                tree = tree,
                canonicalWork = canonicalWork,
                crypto = crypto,
                isManifestAllowed = true,
            )
        SignatureManifestVerification(
                tree = tree,
                operationLimits = limits,
                manifestLimits = policy,
                validator = validator,
                areExtendedTransformsAllowed = allowExtendedTransforms,
            )
            .verify(result)
    }
}

private fun signatureState(isValid: Boolean): SignatureCheckState =
    if (isValid) SignatureCheckState.VALID else SignatureCheckState.INVALID

/**
 * The index identifies the configured key that verified SignedInfo, independently of references.
 */
internal data class SignatureProfileVerification(
    val result: SignatureEngineResult,
    val signatureKeyIndex: Int?,
)
