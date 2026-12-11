package kotlinxmlsigner.internal.creation

import kotlinxmlsigner.XmlSameDocumentSignatureOptions
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlReferenceSelection
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureReferenceValidator
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureShapeParser
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** Generation and the exact serialized-context replay share one cumulative byte allowance. */
internal class AppendReferencePreparation(private val context: AppendCreationContext) {
    private val method =
        checkNotNull(SignatureAlgorithms.canonicalization(SignatureAlgorithms.EXCLUSIVE))

    fun requireLimits(options: XmlSameDocumentSignatureOptions) {
        context.work.checkpoint()
        if (
            options.targets.isEmpty() ||
                options.targets.size > context.limits.signature.maxReferences
        ) {
            rejectSignature(SignatureRejection.REFERENCE_COUNT_LIMIT)
        }
        if (context.limits.signature.maxTransformsPerReference < 1) {
            rejectSignature(SignatureRejection.TRANSFORM_COUNT_LIMIT)
        }
        if (context.limits.signature.maxDigestLexicalCharacters < SHA256_LEXICAL_CHARACTERS) {
            rejectSignature(SignatureRejection.VALUE_LIMIT)
        }
    }

    fun digest(
        snapshot: XmlSnapshot,
        targets: List<SameDocumentReferenceInput>,
    ): List<SameDocumentReferenceDigest> {
        val canonical = canonical()
        return targets.map { target ->
            context.work.selectionVisit()
            val bytes =
                canonical.write(
                    selection =
                        XmlReferenceSelection.resolve(snapshot, target.parsed, context.work),
                    method = method,
                    isSignedInfo = false,
                )
            SameDocumentReferenceDigest(uri = target.uri, digest = context.ledger.digest(bytes))
        }
    }

    fun replay(
        snapshot: XmlSnapshot,
        signature: XmlNodeKey,
        signatures: List<XmlNodeKey>,
        expectedReferenceCount: Int,
    ): AppendNewReplay {
        val tree = SignatureTree(snapshot, context.work)
        val shape = SignatureShapeParser(tree, context.limits.signature).parse(signature)
        AppendSignatureProfile(snapshot, context.work).requireShape(shape, signatures)
        if (shape.references.size != expectedReferenceCount) {
            rejectSignature(SignatureRejection.SIGNATURE_PROCESSING_FAILURE)
        }
        val before = context.ledger.spent
        val canonical = canonical()
        val signedInfo =
            canonical.write(
                selection =
                    XmlNodeSelection.Builder(snapshot, context.work)
                        .includeSubtree(shape.signedInfo)
                        .build(shape.signedInfo),
                method = method,
                isSignedInfo = true,
            )
        context.ledger.charge(signedInfo)
        val validator = SignatureReferenceValidator(tree, canonical, context.ledger)
        shape.references.forEachIndexed { index, reference ->
            context.work.selectionVisit()
            requireAppendReference(validator.check(reference, index))
        }
        return AppendNewReplay(signedInfo, context.ledger.spent - before)
    }

    private fun canonical(): SignatureCanonicalWork =
        SignatureCanonicalWork(
            limits = context.limits.signature.copy(maxCanonicalBytes = context.ledger.allowance),
            xmlOutputLimit = context.limits.xml.maxOutputBytes,
            work = context.work,
        )

    private companion object {
        const val SHA256_LEXICAL_CHARACTERS: Int = 44
    }
}

internal data class AppendNewReplay(val signedInfo: ByteArray, val canonicalBytes: Long)
