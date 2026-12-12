package kotlinxmlsigner.internal.xades

import java.security.PrivateKey
import javax.security.auth.x500.X500Principal
import kotlinxmlsigner.XmlXadesSignatureCreation
import kotlinxmlsigner.XmlXadesSignatureOptions
import kotlinxmlsigner.internal.creation.CreationDocumentSupport
import kotlinxmlsigner.internal.creation.CreationJca
import kotlinxmlsigner.internal.creation.SameDocumentTargetSelection
import kotlinxmlsigner.internal.detached.DetachedPrivateKeyPolicy
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.reference.rejectReference
import kotlinxmlsigner.internal.signature.JcaSignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SigningCertificateIdentity
import kotlinxmlsigner.internal.signature.SigningCertificateInput
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationInputs
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationOptions
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlNames

private const val SHA256_DIGEST_CHARACTERS = 44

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
        val references = input.options.references()
        val properties = properties(input, references, certificate)
        val signatureMethod = SignatureMethod.fromUri(input.options.signatureAlgorithm.uri)
        val tree =
            XadesSignatureTree(
                references = references,
                objectRoot = properties,
                certificateValue = certificateValue,
                method = signatureMethod,
            )
        val signer = signer(signatureMethod)
        val publicKey = certificate.publicKey
        return XadesCreationPreparation(
                tree = tree,
                documents = documents,
                limits = limits,
                work = work,
            )
            .complete(
                source = source,
                publicKey = publicKey,
                signatureWidth = signer.signatureWidth(publicKey),
                operations = JcaSignatureCrypto(limits.rsa, work.checkpoint),
            ) { signedInfo ->
                DetachedPrivateKeyPolicy.require(input.privateKey, signatureMethod, work.checkpoint)
                signer.sign(input.privateKey, publicKey, signedInfo)
            }
    }

    private fun properties(
        input: XadesCreationInputs,
        references: XadesReferences,
        certificate: SigningCertificateIdentity,
    ): XmlElement {
        val digest = JcaSignatureCrypto(limits.rsa, work.checkpoint).digest(input.certificateDer)
        val properties =
            XadesCreationProperties(references, input.profile, digest) {
                XadesIssuerSerial(
                    name = certificate.issuerX500Principal.getName(X500Principal.RFC2253),
                    number = certificate.serialNumber.toString(),
                )
            }
        input.options.requireSupportedMimeType()
        return properties.element(
            time = input.options.checkedSigningTime(),
            mimeType = input.options.mimeType,
        )
    }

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
        if (limits.signature.maxReferences < XADES_REFERENCE_COUNT) {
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

private fun XmlXadesSignatureOptions.references(): XadesReferences =
    XadesReferences(
        payload = payload,
        signature = ids.signature,
        signedProperties = ids.signedProperties,
        dataReference = ids.dataReference,
        propertiesReference = ids.propertiesReference,
    )
