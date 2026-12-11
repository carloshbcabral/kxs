package kotlinxmlsigner.internal.fiscal

import java.security.KeyPair
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.internal.xml.SecureXmlReader

private const val INUT_YEAR = "<ano>26</ano>"
private const val INUT_INFORMATION_END = "</infInut>"
private const val INUT_DOCUMENT_END = "</inutNFe>"
private const val CANCEL_DESCRIPTION = "<descEvento>Cancelamento</descEvento>"
private const val FIRST_CANCEL_SEQUENCE = "<nSeqEvento>1</nSeqEvento>"

internal fun fiscalRequestCoverageControls(certificate: ByteArray, keys: KeyPair): List<String> =
    inutilizationCoverageControls(certificate, keys) + cancellationCoverageControls()

private fun inutilizationCoverageControls(certificate: ByteArray, keys: KeyPair): List<String> {
    val original = requestSamples().single { it.name == "inut-55" }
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
        xml: String,
        reason: NfeInutilizationTargetRejection,
        identity: NfeInutilizationIdentity = expected,
    ) {
        val document = SecureXmlReader.read(xml, limits) {}
        val failure = runCatching {
            NfeInutilizationTarget.select(document, identity) {}
        }
            .exceptionOrNull()
        check(failure is NfeInutilizationTargetException && failure.reason == reason) {
            "$label: ${failure?.message ?: "operation succeeded"}"
        }
        cases.add("FISCAL_INUT_$label")
    }

    val invalidIdentity = NfeInutilizationTargetRejection.INVALID_EXPECTED_IDENTITY
    val invalidIdentities =
        mapOf(
            "YEAR_WIDTH" to expected.copy(year = "2026"),
            "YEAR_CHARACTER" to expected.copy(year = "2A"),
            "STATE_CODE" to expected.copy(stateCode = "00"),
            "CNPJ_FORMAT" to expected.copy(cnpj = "a0000000000000"),
            "EMPTY_RANGE" to expected.copy(firstNumber = 0),
            "REVERSED_RANGE" to expected.copy(lastNumber = 22),
            "RANGE_OVERFLOW" to expected.copy(lastNumber = 1_000_000_000),
            "SERIES_OVERFLOW" to expected.copy(series = 1000),
            "UNKNOWN_ENVIRONMENT" to expected.copy(environment = "3"),
        )
    invalidIdentities.forEach { (label, identity) ->
        reject(
            label = "CALLER_$label",
            xml = original.xml,
            reason = invalidIdentity,
            identity = identity,
        )
    }

    for ((reason, documents) in inutilizationDocumentCases(original.xml)) {
        for ((label, xml) in documents) {
            reject(label = label, xml = xml, reason = reason)
        }
    }
    verifyInutilizationTrivia(
        original = original,
        certificate = certificate,
        keys = keys,
        limits = limits,
    )
    cases.add("FISCAL_INUT_FRAGMENTED_LEXICAL_TEXT")
    verifyMaximumInutilization(original, expected, limits)
    cases.add("FISCAL_INUT_MAXIMUM_SERIES_AND_RANGE")
    return cases
}

private fun inutilizationDocumentCases(
    xml: String,
): List<Pair<NfeInutilizationTargetRejection, List<Pair<String, String>>>> {
    val wrongOrder =
        xml.replace(
            oldValue = "<cUF>35</cUF><ano>26</ano>",
            newValue = "<ano>26</ano><cUF>35</cUF>",
        )
    check(wrongOrder != xml)
    return listOf(
        NfeInutilizationTargetRejection.WRONG_DOCUMENT to
            listOf(
                "WRONG_DOCUMENT" to xml.replace(oldValue = "inutNFe", newValue = "retInutNFe"),
            ),
        NfeInutilizationTargetRejection.INVALID_VERSION to
            listOf(
                "WRONG_VERSION" to
                    xml.replace(oldValue = """versao="4.00"""", newValue = """versao="3.10""""),
            ),
        NfeInutilizationTargetRejection.MISPLACED_INFORMATION to
            listOf(
                "UNEXPECTED_SIBLING" to
                    xml.replace(oldValue = INUT_DOCUMENT_END, newValue = "<extra/></inutNFe>"),
                "MISSING_INFORMATION" to (xml.substringBefore("<infInut") + INUT_DOCUMENT_END),
                "WRONG_INFORMATION" to xml.replace(oldValue = "infInut", newValue = "payload"),
                "UNEXPECTED_TEXT" to
                    xml.replace(oldValue = INUT_INFORMATION_END, newValue = "</infInut>unexpected"),
            ),
        NfeInutilizationTargetRejection.INVALID_INFORMATION_FIELDS to
            listOf(
                "MISSING_FIELD" to xml.replace(oldValue = INUT_YEAR, newValue = ""),
                "EXTRA_FIELD" to
                    xml.replace(oldValue = INUT_INFORMATION_END, newValue = "<extra/></infInut>"),
                "WRONG_JUSTIFICATION_FIELD" to xml.replace(oldValue = "xJust", newValue = "xTexto"),
                "UNEXPECTED_FIELD_ATTRIBUTE" to
                    xml.replace(oldValue = "<ano>", newValue = """<ano unit="year">"""),
                "WRONG_FIELD_ORDER" to wrongOrder,
            ),
        NfeInutilizationTargetRejection.REQUEST_IDENTITY_MISMATCH to
            listOf(
                "DIFFERENT_FIELD_TEXT" to
                    xml.replace(oldValue = INUT_YEAR, newValue = "<ano>25</ano>"),
                "SHORT_FIELD_TEXT" to xml.replace(oldValue = INUT_YEAR, newValue = "<ano>2</ano>"),
                "NON_SCALAR_FIELD" to
                    xml.replace(oldValue = INUT_YEAR, newValue = "<ano><valor>26</valor></ano>"),
            ),
    )
}

private fun verifyInutilizationTrivia(
    original: RequestSample,
    certificate: ByteArray,
    keys: KeyPair,
    limits: XmlLimits,
) {
    val fragment =
        original.xml
            .replace(
                oldValue = INUT_YEAR,
                newValue = "<ano>2<!-- fixture --><?fixture detail?>6</ano>",
            )
            .replace(oldValue = INUT_INFORMATION_END, newValue = "</infInut><!-- fixture -->")
    val signed =
        NfeDocumentSigning.create(
            xml = fragment,
            request = original.request,
            credentials = NfeSigningCredentials(certificate, keys),
            limits = limits,
        ) {}
    val target =
        NfePinnedIntegrity.verify(
            xml = signed,
            request = original.request,
            pinnedCertificate = certificate,
            limits = limits,
        ) {}
    check(target.referenceUri == original.uri)
}

private fun verifyMaximumInutilization(
    original: RequestSample,
    expected: NfeInutilizationIdentity,
    limits: XmlLimits,
) {
    val boundary =
        expected.copy(
            series = 999,
            firstNumber = 999_999_999,
            lastNumber = 999_999_999,
            environment = "1",
        )
    val boundaryId = original.uri.drop(1).dropLast(21) + "999999999999999999999"
    val boundaryXml =
        original.xml
            .replace(oldValue = original.uri.drop(1), newValue = boundaryId)
            .replace(oldValue = "<tpAmb>2</tpAmb>", newValue = "<tpAmb>1</tpAmb>")
            .replace(oldValue = "<serie>1</serie>", newValue = "<serie>999</serie>")
            .replace(oldValue = "<nNFIni>23</nNFIni>", newValue = "<nNFIni>999999999</nNFIni>")
            .replace(oldValue = "<nNFFin>25</nNFFin>", newValue = "<nNFFin>999999999</nNFFin>")
    val boundaryTarget =
        NfeInutilizationTarget.select(SecureXmlReader.read(boundaryXml, limits) {}, boundary) {}
    check(boundaryTarget.referenceUri == "#$boundaryId")
}

private fun cancellationCoverageControls(): List<String> {
    val fixture = cancellationBatchFixture(1)
    val expected = fixture.identities.single()
    val key = expected.accessKey
    val original = fixture.envelope()
    val limits = XmlLimits()
    val cases = mutableListOf<String>()
    fun reject(
        label: String,
        xml: String,
        reason: NfeCancellationRejection,
        identity: NfeCancellationIdentity = expected,
    ) {
        val document = SecureXmlReader.read(xml, limits) {}
        val failure = runCatching {
            NfeCancellationTarget.select(document, identity) {}
        }
            .exceptionOrNull()
        check(failure is NfeCancellationException && failure.reason == reason) {
            "$label: ${failure?.message ?: "operation succeeded"}"
        }
        cases.add("FISCAL_CANCEL_$label")
    }

    reject(
        label = "ZERO_SEQUENCE",
        xml = original,
        reason = NfeCancellationRejection.CALLER_IDENTITY,
        identity = expected.copy(sequence = 0),
    )
    reject(
        label = "SEQUENCE_OVERFLOW",
        xml = original,
        reason = NfeCancellationRejection.CALLER_IDENTITY,
        identity = expected.copy(sequence = 21),
    )

    cancellationLayouts(original).forEach { (label, xml) ->
        check(xml != original)
        reject(label = label, xml = xml, reason = NfeCancellationRejection.LAYOUT)
    }

    val mismatches =
        mapOf(
            "DIFFERENT_KEY_FIELD" to
                original.replace(oldValue = "<chNFe>$key</chNFe>", newValue = "<chNFe>0</chNFe>"),
            "DIFFERENT_EVENT_CODE" to
                original.replace(
                    oldValue = "<tpEvento>110111</tpEvento>",
                    newValue = "<tpEvento>110112</tpEvento>",
                ),
            "DIFFERENT_SEQUENCE_FIELD" to
                original.replace(
                    oldValue = FIRST_CANCEL_SEQUENCE,
                    newValue = "<nSeqEvento>2</nSeqEvento>",
                ),
        )
    mismatches.forEach { (label, xml) ->
        check(xml != original)
        reject(label = label, xml = xml, reason = NfeCancellationRejection.EVENT_IDENTITY)
    }

    verifyMaximumCancellation(original, expected, limits)
    cases.add("FISCAL_CANCEL_MAXIMUM_SEQUENCE")
    return cases
}

private fun cancellationLayouts(original: String): Map<String, String> =
    mapOf(
        "WRONG_ENVELOPE" to original.replace(oldValue = "envEvento", newValue = "retEnvEvento"),
        "WRONG_ENVELOPE_VERSION" to
            original.replaceFirst(oldValue = "versao=\"1.00\"", newValue = "versao=\"1.01\""),
        "MISSING_LOT" to original.replace(oldValue = "<idLote>1</idLote>", newValue = ""),
        "WRONG_LOT_FIELD" to original.replace(oldValue = "idLote", newValue = "lote"),
        "WRONG_EVENT_FIELD" to
            original
                .replace(
                    oldValue = "<evento versao=\"1.00\">",
                    newValue = "<registro versao=\"1.00\">",
                )
                .replace(oldValue = "</evento>", newValue = "</registro>"),
        "WRONG_EVENT_VERSION" to
            original.replace(
                oldValue = "<evento versao=\"1.00\">",
                newValue = "<evento versao=\"1.01\">",
            ),
        "MISSING_EVENT_INFORMATION" to
            original.substringBefore("<infEvento") + "</evento></envEvento>",
        "WRONG_EVENT_INFORMATION" to
            original.replace(oldValue = "infEvento", newValue = "informacao"),
        "EXTRA_EVENT_FIELD" to
            original.replace(oldValue = "</evento>", newValue = "<extra/></evento>"),
        "MISSING_DESCRIPTION" to original.replace(oldValue = CANCEL_DESCRIPTION, newValue = ""),
        "WRONG_DETAIL_VERSION" to
            original.replace(
                oldValue = "<detEvento versao=\"1.00\">",
                newValue = "<detEvento versao=\"1.01\">",
            ),
        "WRONG_DESCRIPTION" to
            original.replace(
                oldValue = CANCEL_DESCRIPTION,
                newValue = "<descEvento>Outro</descEvento>",
            ),
    )

private fun verifyMaximumCancellation(
    original: String,
    expected: NfeCancellationIdentity,
    limits: XmlLimits,
) {
    val key = expected.accessKey
    val maxId = "ID110111" + key + "20"
    val maximumSequence =
        original
            .replace(oldValue = "ID110111" + key + "01", newValue = maxId)
            .replace(oldValue = FIRST_CANCEL_SEQUENCE, newValue = "<nSeqEvento>20</nSeqEvento>")
    val target =
        NfeCancellationTarget.select(
            SecureXmlReader.read(maximumSequence, limits) {},
            expected.copy(sequence = 20),
        ) {}
    check(target.referenceUri == "#$maxId")
}
