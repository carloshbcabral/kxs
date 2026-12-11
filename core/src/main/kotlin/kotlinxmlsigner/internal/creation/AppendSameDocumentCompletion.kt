package kotlinxmlsigner.internal.creation

import java.security.KeyPair
import kotlinxmlsigner.XmlAppendedSameDocumentSignature
import kotlinxmlsigner.XmlPreservedSignatureRequirement
import kotlinxmlsigner.XmlSameDocumentSignatureOptions
import kotlinxmlsigner.internal.detached.DetachedPrivateKeyPolicy
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.signatureapi.SignatureLocationLookup
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** Private-key access follows all known byte/output reservations; final failures return no XML. */
internal class AppendSameDocumentCompletion(private val context: AppendCreationContext) {
    fun complete(
        prepared: AppendPreparedSignature,
        signing: AppendSigningPlan,
    ): XmlAppendedSameDocumentSignature {
        val serialized = sign(prepared, signing)
        val snapshot = context.parse(serialized, isGenerated = true)
        val profile = AppendSignatureProfile(snapshot, context.work)
        val cohort = profile.cohort(signing.preserved.selection, expectedCount = SIGNATURE_COUNT)
        val oldKey =
            SignatureLocationLookup(snapshot, context.work).signature(signing.preserved.selection)
        val newKey = cohort.last()
        if (cohort.first() != oldKey || newKey == oldKey) {
            rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
        }
        verifyNew(snapshot = snapshot, cohort = cohort, prepared = prepared, signing = signing)
        val previous =
            context.evaluate(
                snapshot = snapshot,
                signature = oldKey,
                signatures = cohort,
                key = signing.preserved.key,
                requirement = signing.preserved.requiredPayload,
            )
        requirePreservedSignature(original = prepared.oldSignature, current = previous)
        context.ledger.finishOld()
        context.work.checkpoint()
        return XmlAppendedSameDocumentSignature(
            xml = serialized,
            options = signing.options,
            preservedSignatureLocation = profile.location(oldKey, context.limits.xml.maxDepth),
            newSignatureLocation = profile.location(newKey, context.limits.xml.maxDepth),
        )
    }

    private fun sign(prepared: AppendPreparedSignature, signing: AppendSigningPlan): String {
        DetachedPrivateKeyPolicy.require(
            signing.keyPair.private,
            signing.method,
            context.work.checkpoint,
        )
        val value =
            signing.signer.sign(
                privateKey = signing.keyPair.private,
                publicKey = signing.keyPair.public,
                canonical = prepared.newReplay.signedInfo,
            )
        if (value.size != prepared.width) rejectSignature(SignatureRejection.SIGNATURE_WIDTH)
        val document =
            AppendValueReplacement(prepared.snapshot, prepared.newKey, context.work).replace(value)
        val serialized = context.documents.serialize(document)
        if (serialized.toByteArray(Charsets.UTF_8).size != prepared.outputBytes) {
            rejectSignature(SignatureRejection.SIGNATURE_PROCESSING_FAILURE)
        }
        return serialized
    }

    private fun verifyNew(
        snapshot: XmlSnapshot,
        cohort: List<XmlNodeKey>,
        prepared: AppendPreparedSignature,
        signing: AppendSigningPlan,
    ) {
        val created =
            context.evaluate(
                snapshot = snapshot,
                signature = cohort.last(),
                signatures = cohort,
                key = signing.keyPair.public,
            )
        if (
            created.result.references.size != signing.options.targets.size ||
                !created.signedInfo.contentEquals(prepared.newReplay.signedInfo)
        ) {
            rejectSignature(SignatureRejection.SIGNATURE_PROCESSING_FAILURE)
        }
        context.ledger.finishNew()
    }

    private companion object {
        const val SIGNATURE_COUNT: Int = 2
    }
}

internal data class AppendSigningPlan(
    val signer: CreationJca,
    val method: SignatureMethod,
    val keyPair: KeyPair,
    val options: XmlSameDocumentSignatureOptions,
    val preserved: XmlPreservedSignatureRequirement,
)
