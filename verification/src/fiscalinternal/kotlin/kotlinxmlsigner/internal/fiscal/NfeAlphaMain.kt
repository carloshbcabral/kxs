package kotlinxmlsigner.internal.fiscal

import java.nio.file.Files
import java.nio.file.Paths
import java.security.KeyPair
import java.security.KeyStore
import java.security.PrivateKey
import kotlinxmlsigner.XmlLimits

internal fun exerciseAlphaKeys(
    certificate: ByteArray,
    keys: KeyPair,
    capture: (String, String) -> Unit,
): List<String> {
    val limits = XmlLimits()
    val credentials = NfeSigningCredentials(certificate, keys)
    val cases = mutableListOf<String>()
    val invoices = alphaInvoiceSamples()
    val cancellations = invoices.map { NfeCancellationIdentity(it.key, it.model, 1) }

    fun signInvoice(
        sample: AlphaInvoiceSample,
        expected: String = sample.key,
        model: NfeDocumentModel = sample.model,
    ): String =
        NfeDocumentSigning.create(
            xml = sample.xml,
            invoice = NfeInvoiceIdentity(expected, model),
            credentials = credentials,
            limits = limits,
            checkpoint = {},
        )
    fun signBatch(xml: String, identities: List<NfeCancellationIdentity>): String =
        NfeDocumentSigning.create(
            xml = xml,
            batch = NfeCancellationBatch(identities),
            credentials = credentials,
            limits = limits,
            checkpoint = {},
        )
    fun verifyBatch(xml: String, identities: List<NfeCancellationIdentity>): List<String> =
        NfePinnedIntegrity.verify(
                xml = xml,
                batch = NfeCancellationBatch(identities),
                pinnedCertificate = certificate,
                limits = limits,
                checkpoint = {},
            )
            .map { it.referenceUri }

    for (sample in invoices) {
        val signed = signInvoice(sample)
        checkAlphaInvoice(xml = signed, sample = sample, certificate = certificate, limits = limits)
        capture("model-${sample.model.wireCode}", signed)
        cases.add("ALPHA_INVOICE_${sample.model.wireCode}_SIGNED")
    }
    val signedBatch = signBatch(ALPHA_CANCELLATION_XML, cancellations)
    check(
        verifyBatch(signedBatch, cancellations) ==
            cancellations.map { "#ID110111${it.accessKey}01" },
    )
    capture("batch-alpha", signedBatch)
    cases.add("ALPHA_CANCELLATION_BATCH_SIGNED")
    val changed =
        signedBatch.replaceFirst(
            oldValue = "Justificativa sintetica para cancelamento",
            newValue = "Justificativa sintetica alterada",
        )
    check(changed != signedBatch)
    val digest = runCatching { verifyBatch(changed, cancellations) }.exceptionOrNull()
    check(digest is NfeIntegrityException && digest.reason == NfeIntegrityRejection.DIGEST_MISMATCH)
    cases.add("ALPHA_CANCELLATION_TAMPER_REJECTED")

    val numeric = cancellationBatchFixture(1)
    val mixed =
        ALPHA_CANCELLATION_XML.replace(
            oldValue = "</envEvento>",
            newValue = "${numeric.events.single()}</envEvento>",
        )
    val mixedIdentities = cancellations + numeric.identities
    val mixedEvents = 3
    check(verifyBatch(signBatch(mixed, mixedIdentities), mixedIdentities).size == mixedEvents)
    cases.add("MIXED_ACCESS_KEY_BATCH_SIGNED")

    val sample = invoices.first()
    fun requireBadKey(key: String, model: NfeDocumentModel, label: String) {
        val wrongInvoice = runCatching { signInvoice(sample, key, model) }.exceptionOrNull()
        check(
            wrongInvoice is NfeTargetException &&
                wrongInvoice.reason == NfeTargetRejection.INVALID_EXPECTED_ACCESS_KEY,
        )
        val wrongBatch = runCatching {
            signBatch(
                ALPHA_CANCELLATION_XML,
                listOf(NfeCancellationIdentity(key, model, 1), cancellations.last()),
            )
        }
            .exceptionOrNull()
        check(
            wrongBatch is NfeCancellationException &&
                wrongBatch.reason == NfeCancellationRejection.CALLER_IDENTITY,
        )
        cases.add(label)
    }
    for ((label, key) in alphaInvalidKeys) requireBadKey(key, sample.model, label)
    val decimalRadix = 10
    val otherDigit = (sample.key.last() - '0' + 1) % decimalRadix
    requireBadKey(
        sample.key.dropLast(1) + otherDigit,
        sample.model,
        "WRONG_ALPHANUMERIC_DV_REJECTED",
    )
    requireBadKey(
        sample.key.dropLast(1) + "A",
        sample.model,
        "ALPHA_IN_ACCESS_CHECK_DIGIT_REJECTED",
    )
    requireBadKey(sample.key, NfeDocumentModel.NFCE, "ALPHA_WRONG_MODEL_REJECTED")
    return cases
}

private fun checkAlphaInvoice(
    xml: String,
    sample: AlphaInvoiceSample,
    certificate: ByteArray,
    limits: XmlLimits,
) {
    val verified =
        NfePinnedIntegrity.verify(
            xml = xml,
            invoice = NfeInvoiceIdentity(sample.key, sample.model),
            pinnedCertificate = certificate,
            limits = limits,
            checkpoint = {},
        )
    check(verified.referenceUri == "#NFe${sample.key}")
}

internal fun main(args: Array<String>) {
    val expandedArgumentCount = 6
    val firstReplayOutput = 3
    require(args.size == expandedArgumentCount)
    replayPreviousFiscal(
        args.copyOfRange(fromIndex = 0, toIndex = 2) +
            args.copyOfRange(fromIndex = firstReplayOutput, toIndex = args.size),
    )
    val password =
        Files.readAllBytes(Paths.get(args[1])).decodeToString().trimEnd('\r', '\n').toCharArray()
    try {
        val store = KeyStore.getInstance("PKCS12")
        Files.newInputStream(Paths.get(args[0])).use { store.load(it, password) }
        val alias = store.aliases().toList().single { store.isKeyEntry(it) }
        val cert = store.getCertificate(alias)
        val keys = KeyPair(cert.publicKey, store.getKey(alias, password) as PrivateKey)
        val output = Paths.get(args[2])
        val records =
            exerciseAlphaKeys(cert.encoded, keys) { name, signed ->
                Files.write(output.resolve("$name.xml"), signed.encodeToByteArray())
            }
        records.forEach(System.out::println)
    } finally {
        password.fill('\u0000')
    }
}
