package kotlinxmlsigner.internal.fiscal

import java.security.KeyPair
import java.security.PublicKey
import java.util.Base64
import kotlinxmlsigner.XmlLimits

internal fun fiscalKeyBranchControls(
    certificate: ByteArray,
    keys: KeyPair,
    ec: ByteArray,
): List<String> {
    val sample = alphaInvoiceSamples().first()
    val invoice = NfeInvoiceIdentity(sample.key, sample.model)
    val limits = XmlLimits()
    val credentials = NfeSigningCredentials(certificate, keys)
    val signed =
        NfeDocumentSigning.create(
            xml = sample.xml,
            invoice = invoice,
            credentials = credentials,
            limits = limits,
        ) {}
    val encoder = Base64.getEncoder()
    val shortRsa = Base64.getDecoder().decode(SHORT_RSA_CERTIFICATE)
    val flags = mutableListOf<String>()

    fun rejectSigning(
        input: ByteArray,
        supplied: KeyPair,
        reason: NfeGenerationRejection,
        label: String,
    ) {
        val result = runCatching {
            NfeDocumentSigning.create(
                xml = sample.xml,
                invoice = invoice,
                credentials = NfeSigningCredentials(input, supplied),
                limits = limits,
            ) {}
        }
            .exceptionOrNull()
        check(result is NfeGenerationException && result.reason == reason) {
            "$label: ${result?.message ?: "operation succeeded"}"
        }
        flags.add(label)
    }

    for ((name, unsupported) in listOf("EC" to ec, "SHORT_RSA" to shortRsa)) {
        rejectSigning(
            input = unsupported,
            supplied = keys,
            reason = NfeGenerationRejection.KEY_PARAMETERS,
            label = "SIGN_UNSUPPORTED_CERT_$name",
        )
        val body =
            signed.replace(
                oldValue = encoder.encodeToString(certificate),
                newValue = encoder.encodeToString(unsupported),
            )
        check(body != signed)
        val result = runCatching {
            NfePinnedIntegrity.verify(
                xml = body,
                invoice = invoice,
                pinnedCertificate = unsupported,
                limits = limits,
            ) {}
        }
            .exceptionOrNull()
        check(
            result is NfeIntegrityException &&
                result.reason == NfeIntegrityRejection.KEY_PARAMETERS,
        ) {
            "$name: ${result?.message ?: "operation succeeded"}"
        }
        flags.add("VERIFY_UNSUPPORTED_CERT_$name")
    }

    rejectSigning(
        input = certificate,
        supplied = KeyPair(publicKeyWithoutEncoding(), keys.private),
        reason = NfeGenerationRejection.KEY_MISMATCH,
        label = "SIGN_PUBLIC_KEY_WITHOUT_ENCODING",
    )

    verifyBatchTrivia(certificate, credentials, limits)
    flags.add("SIGN_PRESERVES_BATCH_TRIVIA")
    return flags
}

private fun publicKeyWithoutEncoding(): PublicKey =
    object : PublicKey {
        override fun getAlgorithm(): String = "RSA"

        override fun getFormat(): String? = null

        override fun getEncoded(): ByteArray? = null
    }

private fun verifyBatchTrivia(
    certificate: ByteArray,
    credentials: NfeSigningCredentials,
    limits: XmlLimits,
) {
    val fixture = cancellationBatchFixture(2)
    val xml =
        "<!-- qualification before root -->" +
            fixture
                .envelope()
                .replaceFirst(
                    oldValue = "<evento ",
                    newValue = "<!-- qualification before event --><evento ",
                ) +
            "<!-- qualification after root -->"
    val batch = NfeCancellationBatch(fixture.identities)
    val result =
        NfeDocumentSigning.create(
            xml = xml,
            batch = batch,
            credentials = credentials,
            limits = limits,
        ) {}
    check("<!-- qualification before event -->" in result)
    check(
        "<!-- qualification before root -->" in result &&
            "<!-- qualification after root -->" in result,
    )
    check(
        NfePinnedIntegrity.verify(
                xml = result,
                batch = batch,
                pinnedCertificate = certificate,
                limits = limits,
            ) {}
            .size == 2,
    )
}

private const val SHORT_RSA_CERTIFICATE =
    "MIIB2TCCAUKgAwIBAgIIdo34DZh1ju8wDQYJKoZIhvcNAQELBQAwLjEsMCoGA1UEAxMjSW5zZWN1cmUga2V5IHNpemUgcmVqZWN0aW9uIGZpeHR1cmUwIBcNMjAwMTAxMDAwMDAwWhgPMjA1MDAxMDEwMDAwMDBaMC4xLDAqBgNVBAMTI0luc2VjdXJlIGtleSBzaXplIHJlamVjdGlvbiBmaXh0dXJlMIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCdcXA0eAg7MTp76RFbomewv5ToDv5EyiLsfg88CBdOlXXP4GrVyH6PN89+evKHVrMHBaLZG+cCyT35TUIRBf/YH85KxLvQCgtLo6bNSVu/7c6kEFBhNfhV9mUQFE5pHrdHylot+hgGU+YsgVzhYVo6d3rGaxuJZlQMoai6Ba2euQIDAQABMA0GCSqGSIb3DQEBCwUAA4GBAAOsoUDIfBjGqkQpA/T05jgNKXgUaYv28w90CBZN/csbDsnolIsZFCq56O3+Fi3Y/vvsADFerzOkzmfQ50gSsnM/jlRI5XXezM+kbfBuE6XEz+piM1S5Zs8++CBjB068z9kd4ftLzvHDVoWkL4LKgeMqCbOZ3coXFy4XHBlBlQOP"
