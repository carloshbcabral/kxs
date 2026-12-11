package kotlinxmlsigner.internal.fiscal

import java.security.GeneralSecurityException
import java.security.KeyPair
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.RSAPublicKey
import java.util.Base64
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.internal.c14n.CanonicalDocumentWriter
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SigningCertificateInput
import kotlinxmlsigner.internal.xml.SecureXmlReader
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlSubtree

internal enum class NfeGenerationRejection {
    CERTIFICATE_FORMAT,
    KEY_MISMATCH,
    KEY_PARAMETERS,
    OUTPUT_LIMIT,
    PROVIDER_FAILURE,
}

internal class NfeGenerationException(val reason: NfeGenerationRejection) :
    IllegalArgumentException("NF-e generation rejected: ${reason.name}.")

internal class NfeSigningCredentials(private val certificate: ByteArray, val keys: KeyPair) {
    fun copyCertificate(): ByteArray {
        if (certificate.isEmpty() || certificate.size > SigningCertificateInput.MAXIMUM_BYTES) {
            throw NfeGenerationException(NfeGenerationRejection.CERTIFICATE_FORMAT)
        }
        return certificate.copyOf()
    }
}

internal val fiscalRsaKeySizes: IntRange = 2_048..8_192

internal fun fiscalRsaSignatureWidth(bits: Int): Int = (bits + Byte.SIZE_BITS - 1) / Byte.SIZE_BITS

internal fun canonicalFiscalSubtree(
    document: XmlDocument,
    path: List<Int>,
    limits: XmlLimits,
    checkpoint: () -> Unit,
): ByteArray =
    CanonicalDocumentWriter.write(
        document =
            XmlSubtree.select(
                document = document,
                path = path,
                isExclusive = false,
                checkpoint = checkpoint,
            ),
        includeComments = false,
        maxOutputBytes = limits.maxOutputBytes,
        checkpoint = checkpoint,
    )

/** Private compatibility operation for the ordinary fiscal document signature. */
internal object NfeDocumentSigning {
    private const val SHA1 = "http://www.w3.org/2000/09/xmldsig#sha1"
    private const val RSA_SHA1 = "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
    private const val DECLARATION = """<?xml version="1.0" encoding="UTF-8"?>"""
    private val encoder = Base64.getEncoder()

    fun create(
        xml: String,
        invoice: NfeInvoiceIdentity,
        credentials: NfeSigningCredentials,
        limits: XmlLimits,
        checkpoint: () -> Unit,
    ): String =
        create(
            credentials = credentials,
            limits = limits,
            checkpoint = checkpoint,
            read = {
                listOf(
                    NfeDocumentReader.read(
                        xml = xml,
                        form = NfeWireForm.UNSIGNED,
                        invoice = invoice,
                        limits = limits,
                        checkpoint = checkpoint,
                    ),
                )
            },
            verify = { signed, pin ->
                NfePinnedIntegrity.verify(
                    xml = signed,
                    invoice = invoice,
                    pinnedCertificate = pin,
                    limits = limits,
                    checkpoint = checkpoint,
                )
            },
        )

    fun create(
        xml: String,
        request: NfeFiscalRequest,
        credentials: NfeSigningCredentials,
        limits: XmlLimits,
        checkpoint: () -> Unit,
    ): String =
        create(
            credentials = credentials,
            limits = limits,
            checkpoint = checkpoint,
            read = {
                listOf(
                    request.read(
                        xml = xml,
                        form = NfeWireForm.UNSIGNED,
                        limits = limits,
                        checkpoint = checkpoint,
                    ),
                )
            },
            verify = { signed, pin ->
                NfePinnedIntegrity.verify(
                    xml = signed,
                    request = request,
                    pinnedCertificate = pin,
                    limits = limits,
                    checkpoint = checkpoint,
                )
            },
        )

    fun create(
        xml: String,
        batch: NfeCancellationBatch,
        credentials: NfeSigningCredentials,
        limits: XmlLimits,
        checkpoint: () -> Unit,
    ): String =
        create(
            credentials = credentials,
            limits = limits,
            checkpoint = checkpoint,
            read = {
                batch.read(
                    xml = xml,
                    form = NfeWireForm.UNSIGNED,
                    limits = limits,
                    checkpoint = checkpoint,
                )
            },
            verify = { signed, pin ->
                NfePinnedIntegrity.verify(
                    xml = signed,
                    batch = batch,
                    pinnedCertificate = pin,
                    limits = limits,
                    checkpoint = checkpoint,
                )
            },
        )

    fun create(
        credentials: NfeSigningCredentials,
        limits: XmlLimits,
        checkpoint: () -> Unit,
        read: () -> List<NfeDocumentAdmission>,
        verify: (String, ByteArray) -> Unit,
    ): String {
        checkpoint()
        val admissions = read()
        val document = admissions.first().document
        val targets = admissions.map { it.target }
        NfePinnedIntegrity.requireIndexedTargets(
            document = document,
            targets = targets,
            limits = limits,
            checkpoint = checkpoint,
        )
        val cert = credentials.copyCertificate()
        val signatureWidth =
            fiscalRsaSignatureWidth(readKey(cert, credentials.keys).modulus.bitLength())
        if (limits.maxOutputBytes <= DECLARATION.length) reject(NfeGenerationRejection.OUTPUT_LIMIT)
        val certText = encoder.encodeToString(cert)
        val signatures = targets.associate { target ->
            val path = target.location.elementPath
            val payload =
                canonicalFiscalSubtree(
                    document = document,
                    path = path,
                    limits = limits,
                    checkpoint = checkpoint,
                )
            val info = buildSignedInfo(target.referenceUri, payload)
            val infoXml =
                """<Signature xmlns="${SignatureAlgorithms.NAMESPACE}">$info</Signature>"""
            val infoDocument = SecureXmlReader.read(infoXml, limits, checkpoint)
            val bytes =
                canonicalFiscalSubtree(
                    document = infoDocument,
                    path = listOf(0),
                    limits = limits,
                    checkpoint = checkpoint,
                )
            val value = sign(bytes, credentials.keys, checkpoint)
            if (value.size != signatureWidth) reject(NfeGenerationRejection.KEY_PARAMETERS)
            path.dropLast(1) to
                signatureElement(
                    signedInfo = info,
                    value = value,
                    certificate = certText,
                    limits = limits,
                    checkpoint = checkpoint,
                )
        }
        check(signatures.size == targets.size)
        val signed =
            appendSignatures(
                document = document,
                signatures = signatures,
                limits = limits,
                checkpoint = checkpoint,
            )
        verify(signed, cert)
        return signed
    }

    private fun readKey(certificate: ByteArray, keys: KeyPair): RSAPublicKey {
        val publicKey =
            try {
                SigningCertificateInput.publicKey(certificate)
            } catch (_: SignatureOperationException) {
                reject(NfeGenerationRejection.CERTIFICATE_FORMAT)
            }
        val rsa = publicKey as? RSAPublicKey ?: reject(NfeGenerationRejection.KEY_PARAMETERS)
        if (rsa.modulus.bitLength() !in fiscalRsaKeySizes || keys.private.algorithm != "RSA") {
            reject(NfeGenerationRejection.KEY_PARAMETERS)
        }
        val actual = keys.public.encoded ?: reject(NfeGenerationRejection.KEY_MISMATCH)
        if (!MessageDigest.isEqual(rsa.encoded, actual)) reject(NfeGenerationRejection.KEY_MISMATCH)
        return rsa
    }

    private fun buildSignedInfo(reference: String, payload: ByteArray): String {
        val digest = platform { MessageDigest.getInstance("SHA-1").digest(payload) }
        val encoded = encoder.encodeToString(digest)
        val canonical = SignatureAlgorithms.C14N10
        val enveloped = SignatureAlgorithms.ENVELOPED
        return """<SignedInfo><CanonicalizationMethod Algorithm="$canonical"/>""" +
            """<SignatureMethod Algorithm="$RSA_SHA1"/><Reference URI="$reference">""" +
            """<Transforms><Transform Algorithm="$enveloped"/><Transform Algorithm="$canonical"/></Transforms>""" +
            """<DigestMethod Algorithm="$SHA1"/><DigestValue>$encoded</DigestValue></Reference></SignedInfo>"""
    }

    private fun sign(bytes: ByteArray, keys: KeyPair, checkpoint: () -> Unit): ByteArray {
        checkpoint()
        val value = platform {
            Signature.getInstance("SHA1withRSA").run {
                initSign(keys.private)
                update(bytes)
                sign()
            }
        }
        checkpoint()
        return value
    }

    private fun signatureElement(
        signedInfo: String,
        value: ByteArray,
        certificate: String,
        limits: XmlLimits,
        checkpoint: () -> Unit,
    ): XmlElement {
        val namespace = SignatureAlgorithms.NAMESPACE
        val sig = encoder.encodeToString(value)
        val fragment =
            """<Signature xmlns="$namespace">$signedInfo""" +
                "<SignatureValue>$sig</SignatureValue><KeyInfo><X509Data>" +
                "<X509Certificate>$certificate</X509Certificate></X509Data></KeyInfo></Signature>"
        return SecureXmlReader.read(fragment, limits, checkpoint)
            .children
            .filterIsInstance<XmlElement>()
            .single()
    }

    private fun appendSignatures(
        document: XmlDocument,
        signatures: Map<List<Int>, XmlElement>,
        limits: XmlLimits,
        checkpoint: () -> Unit,
    ): String {
        val parentPaths = signatures.keys.flatMap { path -> path.indices.map(path::take) }.toSet()

        fun append(element: XmlElement, path: List<Int>): XmlElement {
            val signature = signatures[path]
            return when {
                signature != null -> {
                    element.copy(children = element.children + signature)
                }
                path in parentPaths -> {
                    var ordinal = -1
                    element.copy(
                        children =
                            element.children.map { child ->
                                checkpoint()
                                if (child is XmlElement) append(child, path + ++ordinal) else child
                            },
                    )
                }
                else -> {
                    element
                }
            }
        }

        val completed =
            XmlDocument(
                document.children.map { node ->
                    checkpoint()
                    if (node is XmlElement) append(node, emptyList()) else node
                },
            )
        val bytes =
            CanonicalDocumentWriter.write(
                document = completed,
                includeComments = true,
                maxOutputBytes = limits.maxOutputBytes - DECLARATION.length,
                checkpoint = checkpoint,
            )
        return DECLARATION + bytes.decodeToString()
    }

    private inline fun <T> platform(action: () -> T): T =
        try {
            action()
        } catch (_: GeneralSecurityException) {
            reject(NfeGenerationRejection.PROVIDER_FAILURE)
        }

    private fun reject(reason: NfeGenerationRejection): Nothing =
        throw NfeGenerationException(reason)
}
