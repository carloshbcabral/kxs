package kotlinxmlsigner.internal.fiscal

import java.security.KeyPair
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.internal.xml.SecureXmlReader
import kotlinxmlsigner.internal.xml.XmlDocument

internal fun fiscalRequestBranchControls(certificate: ByteArray, keys: KeyPair): List<String> =
    inutilizationBranchControls(certificate, keys) + cancellationBranchControls()

private fun inutilizationBranchControls(certificate: ByteArray, keys: KeyPair): List<String> {
    val sample = requestSamples().single { it.name == "inut-55" }
    val expected =
        NfeInutilizationIdentity(
            stateCode = "35",
            year = "26",
            cnpj = "00000000000000",
            model = NfeDocumentModel.NFE,
            series = 1,
            firstNumber = 23,
            lastNumber = 25,
            environment = "2",
        )
    val limits = XmlLimits()
    val cases = mutableListOf<String>()
    fun reject(
        label: String,
        document: XmlDocument,
        reason: NfeInutilizationTargetRejection,
        identity: NfeInutilizationIdentity = expected,
    ) {
        val failure = runCatching {
            NfeInutilizationTarget.select(document, identity) {}
        }
            .exceptionOrNull()
        check(failure is NfeInutilizationTargetException && failure.reason == reason) {
            "$label: ${failure?.message ?: "operation succeeded"}"
        }
        cases.add("FISCAL_BRANCH_INUT_$label")
    }
    val valid = SecureXmlReader.read(sample.xml, limits) {}
    reject(
        label = "EMPTY_DOCUMENT",
        document = XmlDocument(emptyList()),
        reason = NfeInutilizationTargetRejection.WRONG_DOCUMENT,
    )
    reject(
        label = "START_OVERFLOW",
        document = valid,
        reason = NfeInutilizationTargetRejection.INVALID_EXPECTED_IDENTITY,
        identity = expected.copy(firstNumber = 1_000_000_000),
    )
    reject(
        label = "NEGATIVE_SERIES",
        document = valid,
        reason = NfeInutilizationTargetRejection.INVALID_EXPECTED_IDENTITY,
        identity = expected.copy(series = -1),
    )
    val invalidVersion = NfeInutilizationTargetRejection.INVALID_VERSION
    for ((label, xml) in inutilizationVersionCases(sample.xml)) {
        check(xml != sample.xml)
        reject(
            label = label,
            document = SecureXmlReader.read(xml, limits) {},
            reason = invalidVersion,
        )
    }
    verifyRequestInstructions(
        sample = sample,
        certificate = certificate,
        keys = keys,
        limits = limits,
    )
    cases.add("FISCAL_BRANCH_INUT_PROCESSING_INSTRUCTIONS")
    return cases
}

private fun verifyRequestInstructions(
    sample: RequestSample,
    certificate: ByteArray,
    keys: KeyPair,
    limits: XmlLimits,
) {
    val trivia =
        "<?fixture before-root?>" +
            sample.xml.replace(
                oldValue = "</infInut>",
                newValue = "</infInut><?fixture after-information?>",
            )
    val signed =
        NfeDocumentSigning.create(
            xml = trivia,
            request = sample.request,
            credentials = NfeSigningCredentials(certificate, keys),
            limits = limits,
        ) {}
    check(
        NfePinnedIntegrity.verify(
                xml = signed,
                request = sample.request,
                pinnedCertificate = certificate,
                limits = limits,
            ) {}
            .referenceUri == sample.uri,
    )
}

private fun cancellationBranchControls(): List<String> {
    val fixture = cancellationBatchFixture(1)
    val identity = fixture.identities.single()
    val unsigned = fixture.envelope()
    val limits = XmlLimits()
    val valid = SecureXmlReader.read(unsigned, limits) {}
    val cases = mutableListOf<String>()
    fun reject(
        label: String,
        document: XmlDocument,
        reason: NfeCancellationRejection,
        expected: List<NfeCancellationIdentity> = listOf(identity),
    ) {
        val failure = runCatching {
            NfeCancellationTarget.selectBatch(document, expected) {}
        }
            .exceptionOrNull()
        check(failure is NfeCancellationException && failure.reason == reason) {
            "$label: ${failure?.message ?: "operation succeeded"}"
        }
        cases.add("FISCAL_BRANCH_CANCEL_$label")
    }

    val invalidIdentity = NfeCancellationRejection.CALLER_IDENTITY
    reject(
        label = "EMPTY_EXPECTED",
        document = valid,
        reason = invalidIdentity,
        expected = emptyList(),
    )
    reject(
        label = "TOO_MANY_EXPECTED",
        document = valid,
        reason = invalidIdentity,
        expected = List(NfeCancellationTarget.MAX_EVENTS + 1) { identity },
    )
    reject(
        label = "REPEATED_EXPECTED",
        document = valid,
        reason = invalidIdentity,
        expected = listOf(identity, identity),
    )
    val layout = NfeCancellationRejection.LAYOUT
    reject(label = "EMPTY_DOCUMENT", document = XmlDocument(emptyList()), reason = layout)
    for ((label, xml) in cancellationLayoutCases(unsigned)) {
        check(xml != unsigned)
        reject(label = label, document = SecureXmlReader.read(xml, limits) {}, reason = layout)
    }
    val eventIdentity = NfeCancellationRejection.EVENT_IDENTITY
    for ((label, xml) in
        cancellationIdentityCases(unsigned = unsigned, accessKey = identity.accessKey)) {
        check(xml != unsigned)
        reject(
            label = label,
            document = SecureXmlReader.read(xml, limits) {},
            reason = eventIdentity,
        )
    }
    return cases
}

private fun inutilizationVersionCases(xml: String): Map<String, String> =
    mapOf(
        "MISSING_VERSION" to xml.replaceFirst(oldValue = " versao=\"4.00\"", newValue = ""),
        "RENAMED_VERSION" to
            xml.replaceFirst(
                oldValue = "versao=\"4.00\"",
                newValue = "version=\"4.00\"",
            ),
        "QUALIFIED_VERSION" to
            xml.replaceFirst(
                oldValue = "versao=\"4.00\"",
                newValue = """xmlns:x="urn:fixture" x:versao="4.00"""",
            ),
    )

private fun cancellationLayoutCases(unsigned: String): Map<String, String> =
    mapOf(
        "MISSING_DETAIL" to
            unsigned.replace(
                regex = Regex("<detEvento[\\s\\S]*?</detEvento>"),
                replacement = "",
            ),
        "MISSING_VERSION" to unsigned.replaceFirst(oldValue = " versao=\"1.00\"", newValue = ""),
        "QUALIFIED_VERSION" to
            unsigned.replaceFirst(
                oldValue = "versao=\"1.00\"",
                newValue = """xmlns:x="urn:fixture" x:versao="1.00"""",
            ),
        "FRAGMENTED_DESCRIPTION" to
            unsigned.replace(
                oldValue = "Cancelamento</descEvento>",
                newValue = "Cancel<!-- fixture -->amento</descEvento>",
            ),
    )

private fun cancellationIdentityCases(unsigned: String, accessKey: String): Map<String, String> =
    mapOf(
        "MISSING_ACCESS_KEY" to
            unsigned.replace(oldValue = "<chNFe>$accessKey</chNFe>", newValue = ""),
        "MISSING_EVENT_CODE" to
            unsigned.replace(oldValue = "<tpEvento>110111</tpEvento>", newValue = ""),
        "MISSING_SEQUENCE" to
            unsigned.replace(oldValue = "<nSeqEvento>1</nSeqEvento>", newValue = ""),
        "NESTED_SEQUENCE" to
            unsigned.replace(
                oldValue = "<nSeqEvento>1</nSeqEvento>",
                newValue = "<nSeqEvento><value>1</value></nSeqEvento>",
            ),
    )
