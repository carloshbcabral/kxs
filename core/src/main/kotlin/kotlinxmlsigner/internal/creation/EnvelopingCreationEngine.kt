package kotlinxmlsigner.internal.creation

import java.security.KeyPair
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlReferenceSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.reference.rejectReference
import kotlinxmlsigner.internal.signature.JcaSignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureRsaPolicy
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.xml.XmlIdIndex
import kotlinxmlsigner.internal.xml.XmlIdValuePolicy
import kotlinxmlsigner.internal.xml.XmlName

/** Bounded XML-only enveloping creation with no resolver, provider or private-key export. */
internal class EnvelopingCreationEngine(
    private val xmlLimits: XmlLimits,
    private val operationLimits: SignatureOperationLimits,
    private val rsaPolicy: SignatureRsaPolicy,
    private val idPolicy: XmlIdPolicy,
    private val work: XmlSelectionWork,
    private val signatureMethod: SignatureMethod,
) {
    private val documents =
        CreationDocumentSupport(
            xmlLimits = xmlLimits,
            operationLimits = operationLimits,
            idPolicy = idPolicy,
            work = work,
        )

    fun create(xml: String, objectId: String, keyPair: KeyPair): String {
        val source = prepareSource(xml, objectId)
        val signer =
            CreationJca(
                policy = rsaPolicy,
                method = signatureMethod,
                maximumSignatureBytes = operationLimits.maxSignatureBytes,
                maximumSignatureLexicalCharacters = operationLimits.maxSignatureLexicalCharacters,
                checkpoint = work.checkpoint,
            )
        val placeholder = ByteArray(signer.signatureWidth(keyPair.public))
        val builder = EnvelopingSignatureTree(objectId, signatureMethod, work.checkpoint)
        val template =
            documents.snapshot(
                builder.build(
                    source = source,
                    digest = ByteArray(SignatureAlgorithms.SHA256_BYTES),
                    signature = placeholder,
                ),
            )
        // Index the generated Object under the same explicit caller policy. A collision anywhere
        // in the payload is rejected by snapshot construction before a private operation.
        val target =
            template.findId(objectId) ?: rejectReference(XmlReferenceRejection.UNRESOLVED_REFERENCE)
        if (template.record(target).parent != template.rootKey) {
            rejectReference(XmlReferenceRejection.UNRESOLVED_REFERENCE)
        }
        val method =
            checkNotNull(SignatureAlgorithms.canonicalization(SignatureAlgorithms.EXCLUSIVE))
        val canonical = SignatureCanonicalWork(operationLimits, xmlLimits.maxOutputBytes, work)
        val reference =
            XmlReferenceSelection.resolve(
                snapshot = template,
                present = true,
                value = "#$objectId",
                work = work,
            )
        val bytes = canonical.write(reference, method, isSignedInfo = false)
        val crypto =
            CreationCanonicalBudget(
                maximumBytes = operationLimits.maxCanonicalBytes,
                delegate = JcaSignatureCrypto(rsaPolicy, work.checkpoint),
                checkpoint = work.checkpoint,
            )
        val digest = crypto.digest(bytes)
        val unsigned = documents.snapshot(builder.build(source, digest, placeholder))
        return documents.complete(
            input =
                CreationSigningInput(
                    unsigned = unsigned,
                    canonical = canonical,
                    method = method,
                    referenceBytes = bytes.size.toLong(),
                    crypto = crypto,
                ),
            publicKey = keyPair.public,
            sign = { signer.sign(keyPair.private, keyPair.public, it) },
            finalDocument = { signature -> builder.build(source, digest, signature) },
        )
    }

    private fun prepareSource(xml: String, objectId: String): XmlSnapshot {
        work.checkpoint()
        if (operationLimits.maxReferences < 1) {
            rejectSignature(SignatureRejection.REFERENCE_COUNT_LIMIT)
        }
        if (operationLimits.maxTransformsPerReference < 1) {
            rejectSignature(SignatureRejection.TRANSFORM_COUNT_LIMIT)
        }
        XmlIdIndex.normalize(
            value = objectId,
            policy = XmlIdValuePolicy.EXACT_NCNAME,
            limits = work.limits,
            checkpoint = work.checkpoint,
        )
        if (
            idPolicy.valuePolicy(XmlName(namespaceUri = "", localName = "Id", prefix = "")) == null
        ) {
            rejectReference(XmlReferenceRejection.UNRESOLVED_REFERENCE)
        }
        val source =
            XmlSnapshot.prepare(xml = xml, idPolicy = idPolicy, limits = xmlLimits, work = work)
        documents.requireUnsigned(source)
        if (operationLimits.maxDigestLexicalCharacters < SHA256_DIGEST_LEXICAL_CHARACTERS) {
            rejectSignature(SignatureRejection.VALUE_LIMIT)
        }
        return source
    }

    private companion object {
        const val SHA256_DIGEST_LEXICAL_CHARACTERS: Int = 44
    }
}
