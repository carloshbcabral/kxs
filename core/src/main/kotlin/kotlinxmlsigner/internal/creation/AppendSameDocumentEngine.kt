package kotlinxmlsigner.internal.creation

import java.security.KeyPair
import kotlinxmlsigner.XmlAppendedSameDocumentSignature
import kotlinxmlsigner.XmlPreservedSignatureRequirement
import kotlinxmlsigner.XmlSameDocumentSignatureOptions
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.reference.rejectReference
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.signatureapi.SignatureLocationLookup
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationInputs
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlNodeKey

/**
 * Strict one-to-two append; no existing signature is removed, trusted implicitly or selected back.
 */
internal class AppendSameDocumentEngine(
    private val context: AppendCreationContext,
    private val inputs: SignatureVerificationInputs,
) {
    fun create(
        xml: String,
        keyPair: KeyPair,
        options: XmlSameDocumentSignatureOptions,
        preserved: XmlPreservedSignatureRequirement,
    ): XmlAppendedSameDocumentSignature {
        val references = AppendReferencePreparation(context)
        references.requireLimits(options)
        val source = context.parse(xml, isGenerated = false)
        val profile = AppendSignatureProfile(source, context.work)
        val cohort = profile.cohort(preserved.selection, expectedCount = 1)
        val targets =
            SameDocumentTargetSelection(source, context.work, inputs).resolve(options.targets)
        for (target in targets) profile.requireTarget(target.key, cohort)
        val old =
            context.evaluate(
                snapshot = source,
                signature = cohort.single(),
                signatures = cohort,
                key = preserved.key,
                requirement = preserved.requiredPayload,
            )
        val signing = signing(keyPair, options, preserved)
        val width = signing.signer.signatureWidth(keyPair.public)
        val prepared =
            prepare(
                input =
                    AppendGenerationInput(
                        source = source,
                        targets = targets,
                        preserved = preserved,
                        method = signing.method,
                        width = width,
                        original = old,
                    ),
                references = references,
            )
        return AppendSameDocumentCompletion(context)
            .complete(
                prepared = prepared,
                signing = signing,
            )
    }

    private fun prepare(
        input: AppendGenerationInput,
        references: AppendReferencePreparation,
    ): AppendPreparedSignature {
        val placeholder = placeholder(input, references)
        val parsed = context.parse(placeholder, isGenerated = true)
        val profile = AppendSignatureProfile(parsed, context.work)
        val cohort = profile.cohort(input.preserved.selection, expectedCount = SIGNATURE_COUNT)
        val oldKey =
            SignatureLocationLookup(parsed, context.work).signature(input.preserved.selection)
        val newKey = appendedKey(parsed, cohort, oldKey)
        val oldReplay =
            context.evaluate(
                snapshot = parsed,
                signature = oldKey,
                signatures = cohort,
                key = input.preserved.key,
            )
        requirePreservedSignature(original = input.original, current = oldReplay)
        val newReplay =
            references.replay(
                snapshot = parsed,
                signature = newKey,
                signatures = cohort,
                expectedReferenceCount = input.targets.size,
            )
        if (
            parsed.idClaimCount > context.work.limits.maxIdClaims - context.work.processedIdClaims
        ) {
            rejectReference(XmlReferenceRejection.ID_LIMIT)
        }
        context.ledger.reserve(
            newBytes = newReplay.canonicalBytes,
            oldBytes = oldReplay.canonicalBytes,
        )
        return AppendPreparedSignature(
            snapshot = parsed,
            oldSignature = input.original,
            newReplay = newReplay,
            newKey = newKey,
            width = input.width,
            outputBytes = placeholder.toByteArray(Charsets.UTF_8).size,
        )
    }

    private fun placeholder(
        input: AppendGenerationInput,
        references: AppendReferencePreparation,
    ): String {
        val digests = references.digest(input.source, input.targets)
        val method =
            checkNotNull(SignatureAlgorithms.canonicalization(SignatureAlgorithms.EXCLUSIVE))
        val builder = SameDocumentSignatureTree(method, input.method, context.work.checkpoint)
        val document = builder.append(input.source, digests, ByteArray(input.width))
        return context.documents.serialize(context.documents.snapshot(document).document)
    }

    private fun signing(
        keyPair: KeyPair,
        options: XmlSameDocumentSignatureOptions,
        preserved: XmlPreservedSignatureRequirement,
    ): AppendSigningPlan {
        val method = SignatureMethod.fromUri(options.signatureAlgorithm.uri)
        val signer =
            CreationJca(
                policy = context.limits.rsa,
                method = method,
                maximumSignatureBytes = context.limits.signature.maxSignatureBytes,
                maximumSignatureLexicalCharacters =
                    context.limits.signature.maxSignatureLexicalCharacters,
                checkpoint = context.work.checkpoint,
            )
        return AppendSigningPlan(
            signer = signer,
            method = method,
            keyPair = keyPair,
            options = options,
            preserved = preserved,
        )
    }

    private fun appendedKey(
        snapshot: XmlSnapshot,
        cohort: List<XmlNodeKey>,
        oldKey: XmlNodeKey,
    ): XmlNodeKey {
        val newKey = cohort.last()
        if (cohort.first() != oldKey || newKey == oldKey) {
            rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
        }
        for (ordinal in newKey.ordinal + 1 until snapshot.nodeCount) {
            context.work.selectionVisit()
            val record = snapshot.recordAtOrdinal(ordinal)
            if (record.parent == snapshot.rootKey && record.node is XmlElement) {
                rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
            }
        }
        return newKey
    }

    private companion object {
        const val SIGNATURE_COUNT: Int = 2
    }
}

private data class AppendGenerationInput(
    val source: XmlSnapshot,
    val targets: List<SameDocumentReferenceInput>,
    val preserved: XmlPreservedSignatureRequirement,
    val method: SignatureMethod,
    val width: Int,
    val original: AppendSignatureEvaluation,
)

internal data class AppendPreparedSignature(
    val snapshot: XmlSnapshot,
    val oldSignature: AppendSignatureEvaluation,
    val newReplay: AppendNewReplay,
    val newKey: XmlNodeKey,
    val width: Int,
    val outputBytes: Int,
)

internal fun requirePreservedSignature(
    original: AppendSignatureEvaluation,
    current: AppendSignatureEvaluation,
) {
    if (
        !original.signedInfo.contentEquals(current.signedInfo) ||
            !original.result.shape.signatureValue.contentEquals(current.result.shape.signatureValue)
    ) {
        rejectSignature(SignatureRejection.SIGNATURE_PROCESSING_FAILURE)
    }
}
