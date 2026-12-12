package kotlinxmlsigner.internal.xades

import java.security.PrivateKey
import kotlinxmlsigner.XmlXadesSignatureCreation
import kotlinxmlsigner.XmlXadesSignatureOptions
import kotlinxmlsigner.internal.creation.CreationCanonicalBudget
import kotlinxmlsigner.internal.creation.CreationDocumentSupport
import kotlinxmlsigner.internal.creation.CreationJca
import kotlinxmlsigner.internal.creation.SameDocumentTargetSelection
import kotlinxmlsigner.internal.detached.DetachedPrivateKeyPolicy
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
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SigningCertificateIdentity
import kotlinxmlsigner.internal.signature.SigningCertificateInput
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationInputs
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationOptions
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlNames

private const val SHA256_DIGEST_BYTES = 32
private const val SHA256_DIGEST_CHARACTERS = 44
private const val REFERENCE_COUNT = 2
private const val FINAL_CANONICAL_PASSES = 2L

/** Per-call data, including the operation-owned DER snapshot. */
internal data class XadesCreationInputs(
    val xml: String,
    val privateKey: PrivateKey,
    val certificateDer: ByteArray,
    val options: XmlXadesSignatureOptions,
    val profile: XadesCreationProfile,
)

/** Uses the ordinary XMLDSig canonicalization, JCA and final verification operations. */
internal class XadesCreationEngine(
    private val limits: SignatureVerificationOptions,
    private val idPolicy: XmlIdPolicy,
    private val work: XmlSelectionWork,
    private val verificationInputs: SignatureVerificationInputs,
) {
    private val documents =
        CreationDocumentSupport(
            xmlLimits = limits.xml,
            operationLimits = limits.signature,
            idPolicy = idPolicy,
            work = work,
        )

    fun create(input: XadesCreationInputs): XmlXadesSignatureCreation.Created {
        requireLimitsAndIds(input.options)
        val source =
            XmlSnapshot.prepare(
                xml = input.xml,
                idPolicy = idPolicy,
                limits = limits.xml,
                work = work,
            )
        documents.requireUnsigned(source)
        SameDocumentTargetSelection(source, work, verificationInputs)
            .resolve(listOf(input.options.payload))
        val certificate = SigningCertificateInput.identity(input.certificateDer)
        if (certificate.serialNumber.signum() <= 0) {
            rejectSignature(SignatureRejection.MALFORMED_VALUE)
        }
        work.checkpoint()
        val certificateValue = XadesCreationElements.base64(input.certificateDer)
        val properties =
            XadesCreationProperties(
                    options = input.options,
                    profile = input.profile,
                    certificate = certificate,
                    certificateDigest =
                        JcaSignatureCrypto(limits.rsa, work.checkpoint)
                            .digest(input.certificateDer),
                )
                .element()
        val signatureMethod = SignatureMethod.fromUri(input.options.signatureAlgorithm.uri)
        val tree =
            XadesSignatureTree(
                options = input.options,
                objectRoot = properties,
                certificateValue = certificateValue,
                method = signatureMethod,
            )
        val signing =
            XadesSigningInputs(
                input = input,
                certificate = certificate,
                certificateValue = certificateValue,
                method = signatureMethod,
            )
        return sign(source, tree, signing)
    }

    private fun sign(
        source: XmlSnapshot,
        tree: XadesSignatureTree,
        signing: XadesSigningInputs,
    ): XmlXadesSignatureCreation.Created {
        val signer = signer(signing.method)
        val publicKey = signing.certificate.publicKey
        val placeholder = ByteArray(signer.signatureWidth(publicKey))
        val crypto =
            CreationCanonicalBudget(
                maximumBytes = limits.signature.maxCanonicalBytes,
                delegate = JcaSignatureCrypto(limits.rsa, work.checkpoint),
                checkpoint = work.checkpoint,
            )
        val signed =
            prepareSignedInfo(
                source = source,
                tree = tree,
                options = signing.input.options,
                placeholder = placeholder,
                crypto = crypto,
            )
        DetachedPrivateKeyPolicy.require(signing.input.privateKey, signing.method, work.checkpoint)
        val value = signer.sign(signing.input.privateKey, publicKey, signed.signedInfo)
        val serialized =
            documents.serialize(
                tree.append(
                    source = source,
                    dataDigest = signed.dataHash,
                    objectDigest = signed.propertiesHash,
                    value = value,
                ),
            )
        var receipt: XmlXadesSignatureCreation.Created? = null
        documents.verifyFinal(
            serialized = serialized,
            publicKey = publicKey,
            crypto = crypto,
            expectedReferenceCount = REFERENCE_COUNT,
            validateFinal = { snapshot, result ->
                receipt =
                    XadesCreationReadback(documents, limits, work)
                        .read(
                            serialized = serialized,
                            result = result,
                            snapshot = snapshot,
                            signing = signing,
                            crypto = crypto,
                        )
            },
        )
        work.checkpoint()
        return checkNotNull(receipt)
    }

    private fun prepareSignedInfo(
        source: XmlSnapshot,
        tree: XadesSignatureTree,
        options: XmlXadesSignatureOptions,
        placeholder: ByteArray,
        crypto: CreationCanonicalBudget<*>,
    ): XadesCanonicalInput {
        val emptyDigest = ByteArray(SHA256_DIGEST_BYTES)
        val pending =
            documents.snapshot(
                tree.append(
                    source = source,
                    dataDigest = emptyDigest,
                    objectDigest = emptyDigest,
                    value = placeholder,
                ),
            )
        val canonical = SignatureCanonicalWork(limits.signature, limits.xml.maxOutputBytes, work)
        val payload = canonicalReference(pending, options.payload.referenceUri, canonical)
        val properties = canonicalReference(pending, "#${options.ids.signedProperties}", canonical)
        val dataDigest = crypto.digest(payload)
        val propertiesDigest = crypto.digest(properties)
        val unsigned =
            documents.snapshot(
                tree.append(
                    source = source,
                    dataDigest = dataDigest,
                    objectDigest = propertiesDigest,
                    value = placeholder,
                ),
            )
        documents.serialize(unsigned.document)
        val signedInfo = documents.canonicalSignedInfo(unsigned, canonical, XADES_CANONICALIZATION)
        crypto.charge(signedInfo)
        reserveFinalReplay(
            unsigned = unsigned,
            referenceBytes = payload.size.toLong() + properties.size,
            signedInfoBytes = signedInfo.size,
            crypto = crypto,
        )
        return XadesCanonicalInput(
            signedInfo = signedInfo,
            dataHash = dataDigest,
            propertiesHash = propertiesDigest,
        )
    }

    private fun reserveFinalReplay(
        unsigned: XmlSnapshot,
        referenceBytes: Long,
        signedInfoBytes: Int,
        crypto: CreationCanonicalBudget<*>,
    ) {
        // Both the final verifier and the byte receipt replay these exact canonical selections.
        val needed = (referenceBytes + signedInfoBytes) * FINAL_CANONICAL_PASSES
        if (needed > crypto.remainingBytes.toLong()) {
            rejectSignature(SignatureRejection.CANONICAL_BYTES_LIMIT)
        }
        if (unsigned.idClaimCount > work.limits.maxIdClaims - work.processedIdClaims) {
            rejectReference(XmlReferenceRejection.ID_LIMIT)
        }
    }

    private fun canonicalReference(
        source: XmlSnapshot,
        uri: String,
        canonical: SignatureCanonicalWork,
    ): ByteArray =
        canonical.write(
            XmlReferenceSelection.resolve(
                snapshot = source,
                present = true,
                value = uri,
                work = work,
            ),
            XADES_CANONICALIZATION,
            isSignedInfo = false,
        )

    private fun signer(method: SignatureMethod): CreationJca =
        CreationJca(
            policy = limits.rsa,
            method = method,
            maximumSignatureBytes = limits.signature.maxSignatureBytes,
            maximumSignatureLexicalCharacters = limits.signature.maxSignatureLexicalCharacters,
            checkpoint = work.checkpoint,
        )

    private fun requireLimitsAndIds(options: XmlXadesSignatureOptions) {
        work.checkpoint()
        if (limits.signature.maxReferences < REFERENCE_COUNT) {
            rejectSignature(SignatureRejection.REFERENCE_COUNT_LIMIT)
        }
        if (limits.signature.maxTransformsPerReference < 1) {
            rejectSignature(SignatureRejection.TRANSFORM_COUNT_LIMIT)
        }
        if (limits.signature.maxDigestLexicalCharacters < SHA256_DIGEST_CHARACTERS) {
            rejectSignature(SignatureRejection.VALUE_LIMIT)
        }
        if (
            idPolicy.valuePolicy(XmlName(namespaceUri = "", localName = "Id", prefix = "")) == null
        ) {
            rejectReference(XmlReferenceRejection.INVALID_ID_POLICY)
        }
        val ids = options.ids.ordered()
        if (ids.toSet().size != ids.size) {
            rejectSignature(SignatureRejection.MALFORMED_VALUE)
        }
        for (id in ids) {
            if (id.length > limits.xml.maxTextCharacters) {
                rejectSignature(SignatureRejection.VALUE_LIMIT)
            }
            XmlNames.requireNcName(id, work.checkpoint)
        }
    }
}

internal val XADES_CANONICALIZATION =
    checkNotNull(SignatureAlgorithms.canonicalization(SignatureAlgorithms.EXCLUSIVE))

internal data class XadesSigningInputs(
    val input: XadesCreationInputs,
    val certificate: SigningCertificateIdentity,
    val certificateValue: String,
    val method: SignatureMethod,
)

private data class XadesCanonicalInput(
    val signedInfo: ByteArray,
    val dataHash: ByteArray,
    val propertiesHash: ByteArray,
)
