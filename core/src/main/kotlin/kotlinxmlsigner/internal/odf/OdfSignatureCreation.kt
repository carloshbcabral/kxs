package kotlinxmlsigner.internal.odf

import java.security.PrivateKey
import java.security.PublicKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.internal.creation.CreationDocumentSupport
import kotlinxmlsigner.internal.creation.CreationJca
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.signature.JcaSignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRsaPolicy
import kotlinxmlsigner.internal.xml.XmlIdPolicy

internal object OdfSignatureCreation {
    internal data class GeneratedSignature(val bytes: ByteArray, val key: PublicKey)

    fun create(
        snapshot: OdfPackageSnapshot,
        privateKey: PrivateKey,
        certificate: X509Certificate,
        packageLimits: OdfPackageLimits,
        checkpoint: () -> Unit,
    ): GeneratedSignature {
        checkpoint()
        val limits = SignatureOperationLimits()
        val xmlLimits = XmlLimits()
        val policy = SignatureRsaPolicy()
        val work = XmlSelectionWork(XmlReferenceLimits(), checkpoint)
        val ids = XmlIdPolicy(emptyList(), limits = work.limits, checkpoint = checkpoint)
        val documents =
            CreationDocumentSupport(
                xmlLimits = xmlLimits,
                operationLimits = limits,
                idPolicy = ids,
                work = work,
            )
        val canonical = SignatureCanonicalWork(limits, xmlLimits.maxOutputBytes, work)
        val method = checkNotNull(SignatureAlgorithms.canonicalization(SignatureAlgorithms.C14N10))
        val signer =
            CreationJca(
                policy = policy,
                method = SignatureMethod.RSA_SHA256,
                maximumSignatureBytes = limits.maxSignatureBytes,
                maximumSignatureLexicalCharacters = limits.maxSignatureLexicalCharacters,
                checkpoint = checkpoint,
            )
        val credential = readCredential(certificate, checkpoint)
        val parts =
            digestOdfParts(
                snapshot = snapshot,
                limits = limits,
                crypto = JcaSignatureCrypto(policy, checkpoint),
                checkpoint = checkpoint,
            )
        val signature = OdfSignatureDocument(parts.references, credential.keyInfo)
        val template = signature.withValue(ByteArray(signer.signatureWidth(credential.key)))
        parts.requireRoomForSignature(
            documents.serialize(template).encodeToByteArray().size,
            packageLimits,
        )
        val signedInfo =
            documents.canonicalSignedInfo(documents.snapshot(template), canonical, method)
        val value = signer.sign(privateKey, credential.key, signedInfo)
        val serialized = documents.serialize(signature.withValue(value)).encodeToByteArray()
        parts.requireRoomForSignature(serialized.size, packageLimits)
        return GeneratedSignature(serialized, credential.key)
    }
}

private data class OdfSigningCredential(val key: PublicKey, val keyInfo: OdfX509KeyInfo)

private fun readCredential(
    certificate: X509Certificate,
    checkpoint: () -> Unit,
): OdfSigningCredential {
    val der = certificate.encoded
    require(der.size in 1..MAX_CERTIFICATE_BYTES)
    val leaf =
        der.inputStream().use { input ->
            val parsed = CertificateFactory.getInstance("X.509").generateCertificate(input)
            require(parsed is X509Certificate && input.available() == 0)
            require(parsed.encoded.contentEquals(der))
            parsed
        }
    checkpoint()
    return OdfSigningCredential(
        key = leaf.publicKey,
        keyInfo =
            OdfX509KeyInfo(
                issuer = leaf.issuerX500Principal.name,
                serial = leaf.serialNumber.toString(),
                value = Base64.getEncoder().encodeToString(der),
            ),
    )
}

private class OdfPartDigests(val references: List<OdfPartDigest>, private val storedBytes: Long) {
    fun requireRoomForSignature(signatureBytes: Int, limits: OdfPackageLimits) {
        require(references.size < limits.entries)
        require(
            signatureBytes <= limits.partBytes && storedBytes + signatureBytes <= limits.totalBytes,
        )
    }
}

private fun digestOdfParts(
    snapshot: OdfPackageSnapshot,
    limits: SignatureOperationLimits,
    crypto: JcaSignatureCrypto,
    checkpoint: () -> Unit,
): OdfPartDigests {
    val names = snapshot.partNames().sorted()
    require(names.size in 1..limits.maxReferences)
    var remainingBytes = limits.maxCanonicalBytes
    val digests = names.map { name ->
        checkpoint()
        val raw = checkNotNull(snapshot.copyPart(name))
        require(raw.size <= limits.maxReferenceBytes && raw.size <= remainingBytes)
        remainingBytes -= raw.size
        OdfPartDigest(name, Base64.getEncoder().encodeToString(crypto.digest(raw)))
    }
    return OdfPartDigests(digests, (limits.maxCanonicalBytes - remainingBytes).toLong())
}

private const val MAX_CERTIFICATE_BYTES = 16_384
