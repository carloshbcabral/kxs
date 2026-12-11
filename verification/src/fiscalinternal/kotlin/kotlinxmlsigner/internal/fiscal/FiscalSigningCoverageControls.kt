package kotlinxmlsigner.internal.fiscal

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.util.Base64
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.internal.xml.SecureXmlReader

internal fun fiscalSigningCoverageControls(certificate: ByteArray, keys: KeyPair): List<String> =
    FiscalSigningCoverageCases(certificate, keys).run()

private class FiscalSigningCoverageCases(
    private val certificate: ByteArray,
    private val keys: KeyPair,
) {
    private val sample = alphaInvoiceSamples().first()
    private val invoice = NfeInvoiceIdentity(sample.key, sample.model)
    private val limits = XmlLimits()
    private val signed =
        NfeDocumentSigning.create(
            xml = sample.xml,
            invoice = invoice,
            credentials = NfeSigningCredentials(certificate, keys),
            limits = limits,
        ) {}
    private val flags = mutableListOf<String>()
    private val invalidCertificate = byteArrayOf(0x30, 0)

    fun run(): List<String> {
        signingCases()
        certificateCases()
        signatureCases()
        indexCases()
        return flags
    }

    private fun signFailure(
        label: String,
        reason: NfeGenerationRejection,
        input: ByteArray,
        pair: KeyPair,
        budgets: XmlLimits = limits,
    ) {
        val actual = runCatching {
            NfeDocumentSigning.create(
                xml = sample.xml,
                invoice = invoice,
                credentials = NfeSigningCredentials(input, pair),
                limits = budgets,
            ) {}
        }
            .exceptionOrNull()
        check(actual is NfeGenerationException && actual.reason == reason)
        flags.add(label)
    }

    private fun verifyFailure(
        label: String,
        reason: NfeIntegrityRejection,
        input: String = signed,
        pin: ByteArray = certificate,
    ) {
        val actual = runCatching {
            NfePinnedIntegrity.verify(
                xml = input,
                invoice = invoice,
                pinnedCertificate = pin,
                limits = limits,
            ) {}
        }
            .exceptionOrNull()
        check(actual is NfeIntegrityException && actual.reason == reason)
        flags.add(label)
    }

    private fun signingCases() {
        val foreign =
            KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val differentAlgorithm =
            KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
        signFailure(
            label = "SIGN_EMPTY_CERT",
            reason = NfeGenerationRejection.CERTIFICATE_FORMAT,
            input = ByteArray(0),
            pair = keys,
        )
        signFailure(
            label = "SIGN_OVERSIZED_CERT",
            reason = NfeGenerationRejection.CERTIFICATE_FORMAT,
            input = ByteArray(OVERSIZED_CERTIFICATE_SIZE),
            pair = keys,
        )
        signFailure(
            label = "SIGN_BAD_CERT_DER",
            reason = NfeGenerationRejection.CERTIFICATE_FORMAT,
            input = invalidCertificate,
            pair = keys,
        )
        signFailure(
            label = "SIGN_MISMATCHED_PUBLIC_KEY",
            reason = NfeGenerationRejection.KEY_MISMATCH,
            input = certificate,
            pair = KeyPair(foreign.public, keys.private),
        )
        signFailure(
            label = "SIGN_WRONG_PRIVATE_ALGORITHM",
            reason = NfeGenerationRejection.KEY_PARAMETERS,
            input = certificate,
            pair = KeyPair(keys.public, differentAlgorithm.private),
        )
        signFailure(
            label = "SIGN_DECLARATION_BUDGET",
            reason = NfeGenerationRejection.OUTPUT_LIMIT,
            input = certificate,
            pair = keys,
            budgets = XmlLimits(maxOutputBytes = 20),
        )
        val unavailableKey =
            object : PrivateKey {
                override fun getAlgorithm(): String = "RSA"

                override fun getFormat(): String? = null

                override fun getEncoded(): ByteArray? = null
            }
        signFailure(
            label = "SIGN_UNSUPPORTED_PLATFORM_KEY",
            reason = NfeGenerationRejection.PROVIDER_FAILURE,
            input = certificate,
            pair = KeyPair(keys.public, unavailableKey),
        )
    }

    private fun certificateCases() {
        verifyFailure(
            "VERIFY_EMPTY_PIN",
            NfeIntegrityRejection.CERTIFICATE_FORMAT,
            pin = ByteArray(0),
        )
        verifyFailure(
            "VERIFY_OVERSIZED_PIN",
            NfeIntegrityRejection.CERTIFICATE_FORMAT,
            pin = ByteArray(OVERSIZED_CERTIFICATE_SIZE),
        )
        verifyFailure(
            "VERIFY_PIN_MISMATCH",
            NfeIntegrityRejection.CERTIFICATE_MISMATCH,
            pin = invalidCertificate,
        )
        val embedded = Base64.getEncoder().encodeToString(certificate)
        val invalidEncoded = Base64.getEncoder().encodeToString(invalidCertificate)
        check(embedded in signed)
        verifyFailure(
            label = "VERIFY_PINNED_BAD_DER",
            reason = NfeIntegrityRejection.CERTIFICATE_FORMAT,
            input = signed.replace(oldValue = embedded, newValue = invalidEncoded),
            pin = invalidCertificate,
        )
    }

    private fun signatureCases() {
        val signatureStart = signed.indexOf(SIGNATURE_VALUE_OPEN) + SIGNATURE_VALUE_OPEN.length
        val signatureEnd = signed.indexOf("</SignatureValue>")
        check(signatureStart > SIGNATURE_VALUE_OPEN.length && signatureEnd > signatureStart)
        val signValue =
            Base64.getDecoder()
                .decode(signed.substring(startIndex = signatureStart, endIndex = signatureEnd))
        val shortened = Base64.getEncoder().encodeToString(signValue.copyOf(signValue.size - 1))
        verifyFailure(
            "VERIFY_SIGNATURE_WRONG_WIDTH",
            NfeIntegrityRejection.KEY_PARAMETERS,
            signed.replaceRange(
                startIndex = signatureStart,
                endIndex = signatureEnd,
                replacement = shortened,
            ),
        )
        signValue[signValue.lastIndex] = (signValue.last().toInt() xor 1).toByte()
        val changed = Base64.getEncoder().encodeToString(signValue)
        verifyFailure(
            "VERIFY_SIGNATURE_VALUE_CHANGED",
            NfeIntegrityRejection.SIGNATURE_MISMATCH,
            signed.replaceRange(
                startIndex = signatureStart,
                endIndex = signatureEnd,
                replacement = changed,
            ),
        )
    }

    private fun indexCases() {
        val doc = SecureXmlReader.read(sample.xml, limits) {}
        val name = XmlExpandedName(namespaceUri = INVOICE_NAMESPACE, localName = "infNFe")
        val parent = XmlExpandedName(namespaceUri = INVOICE_NAMESPACE, localName = "NFe")
        val missing =
            XmlSameDocumentReferenceTarget(
                "#Missing",
                XmlElementLocation(
                    elementPath = listOf(0),
                    expectedName = name,
                    expectedParentName = parent,
                ),
            )
        val mismatched =
            XmlSameDocumentReferenceTarget(
                "#NFe${sample.key}",
                XmlElementLocation(emptyList(), parent, null),
            )
        for ((label, reference) in
            listOf("INDEX_MISSING_ID" to missing, "INDEX_MISMATCHED_POSITION" to mismatched)) {
            val actual = runCatching {
                NfePinnedIntegrity.requireIndexedTargets(doc, listOf(reference), limits) {}
            }
                .exceptionOrNull()
            check(
                actual is NfeIntegrityException &&
                    actual.reason == NfeIntegrityRejection.TARGET_BINDING,
            )
            flags.add(label)
        }
    }
}

private const val OVERSIZED_CERTIFICATE_SIZE = 16_385
private const val SIGNATURE_VALUE_OPEN = "<SignatureValue>"
private const val INVOICE_NAMESPACE = "http://www.portalfiscal.inf.br/nfe"
