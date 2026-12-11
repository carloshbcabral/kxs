package kotlinxmlsigner.internal.fiscal

import java.nio.file.Files
import java.nio.file.Paths
import java.security.KeyPair
import java.security.KeyStore
import java.security.PrivateKey
import kotlinxmlsigner.XmlLimits

internal data class RequestSample(
    val name: String,
    val request: NfeFiscalRequest,
    val xml: String,
    val signedText: String,
    val changedText: String,
    val uri: String,
)

private const val REQUEST_REPLAY_ARGUMENTS = 4
private const val NAMESPACE = "http://www.portalfiscal.inf.br/nfe"
private val models = NfeDocumentModel.entries
private val accessKeys =
    listOf(
        "35261100000000000000550010000000011123456781",
        "35261100000000000000650010000000021123456781",
    )

internal fun requestSamples(): List<RequestSample> = models.flatMapIndexed { index, model ->
    val accessKey = accessKeys[index]
    val sequence = 1
    val cancelId = "ID110111${accessKey}01"
    val cancel =
        """<envEvento xmlns="$NAMESPACE" versao="1.00"><idLote>1</idLote><evento versao="1.00">
        <infEvento Id="$cancelId"><cOrgao>35</cOrgao><tpAmb>2</tpAmb><CNPJ>00000000000000</CNPJ>
        <chNFe>$accessKey</chNFe><dhEvento>2026-11-20T12:00:00-03:00</dhEvento><tpEvento>110111</tpEvento>
        <nSeqEvento>$sequence</nSeqEvento><verEvento>1.00</verEvento><detEvento versao="1.00">
        <descEvento>Cancelamento</descEvento><nProt>135260000000001</nProt>
        <xJust>Justificativa sintetica para cancelamento</xJust></detEvento></infEvento>
        </evento></envEvento>"""
            .trimIndent()
    val cnpj = if (model == NfeDocumentModel.NFE) "00000000000000" else "A1B2C3D4E5F601"
    val inutId = "ID3526$cnpj${model.wireCode}001000000023000000025"
    val inut =
        """<inutNFe xmlns="$NAMESPACE" versao="4.00"><infInut Id="$inutId"><tpAmb>2</tpAmb>
        <xServ>INUTILIZAR</xServ><cUF>35</cUF><ano>26</ano><CNPJ>$cnpj</CNPJ><mod>${model.wireCode}</mod>
        <serie>1</serie><nNFIni>23</nNFIni><nNFFin>25</nNFFin>
        <xJust>Justificativa sintetica para inutilizacao</xJust></infInut></inutNFe>"""
            .trimIndent()
    val inutIdentity =
        NfeInutilizationIdentity(
            stateCode = "35",
            year = "26",
            cnpj = cnpj,
            model = model,
            series = 1,
            firstNumber = 23,
            lastNumber = 25,
            environment = "2",
        )
    listOf(
        RequestSample(
            name = "cancel-${model.wireCode}",
            request =
                NfeFiscalRequest.Cancellation(NfeCancellationIdentity(accessKey, model, sequence)),
            xml = cancel,
            signedText = "<nProt>135260000000001</nProt>",
            changedText = "<nProt>135260000000002</nProt>",
            uri = "#$cancelId",
        ),
        RequestSample(
            name = "inut-${model.wireCode}",
            request = NfeFiscalRequest.Inutilization(inutIdentity),
            xml = inut,
            signedText = "Justificativa sintetica para inutilizacao",
            changedText = "Justificativa sintetica modificada",
            uri = "#$inutId",
        ),
    )
}

internal fun exerciseRequests(
    certificate: ByteArray,
    keys: KeyPair,
    capture: (RequestSample, String) -> Unit,
): List<String> = buildList {
    val limits = XmlLimits()
    val credentials = NfeSigningCredentials(certificate, keys)
    for (sample in requestSamples()) {
        val signed = sample.sign(sample.xml, credentials, limits)
        check(sample.verify(signed, certificate, limits).referenceUri == sample.uri)
        capture(sample, signed)
        add("${sample.name}:SIGNED")

        sample.checkChangedSignature(signed, certificate, limits)
        add("${sample.name}:DIGEST_REJECTED")
        val wrongId = sample.withOtherId(sample.xml)
        check(wrongId != sample.xml)
        sample.checkRejectedShape(wrongId, credentials, limits)
        add("${sample.name}:ID_REJECTED")
        sample.checkRejectedShape(sample.duplicateInformation(), credentials, limits)
        add("${sample.name}:DUPLICATE_INFORMATION_REJECTED")

        val alreadySigned = runCatching {
            sample.sign(signed, credentials, limits)
        }
            .exceptionOrNull()
        check(
            alreadySigned is NfeWireException &&
                alreadySigned.reason == NfeWireRejection.SIGNATURE_POSITION,
        )
        add("${sample.name}:EXISTING_SIGNATURE_REJECTED")
    }
}

private fun RequestSample.sign(
    xml: String,
    credentials: NfeSigningCredentials,
    limits: XmlLimits,
): String =
    NfeDocumentSigning.create(
        xml = xml,
        request = request,
        credentials = credentials,
        limits = limits,
    ) {}

private fun RequestSample.verify(xml: String, certificate: ByteArray, limits: XmlLimits) =
    NfePinnedIntegrity.verify(
        xml = xml,
        request = request,
        pinnedCertificate = certificate,
        limits = limits,
    ) {}

private fun RequestSample.checkChangedSignature(
    signed: String,
    certificate: ByteArray,
    limits: XmlLimits,
) {
    val changed = signed.replace(oldValue = signedText, newValue = changedText)
    check(changed != signed)
    val failure = runCatching { verify(changed, certificate, limits) }.exceptionOrNull()
    check(
        failure is NfeIntegrityException && failure.reason == NfeIntegrityRejection.DIGEST_MISMATCH,
    )
}

private fun RequestSample.checkRejectedShape(
    xml: String,
    credentials: NfeSigningCredentials,
    limits: XmlLimits,
) {
    val failure = runCatching { sign(xml, credentials, limits) }.exceptionOrNull()
    check(failure is NfeCancellationException || failure is NfeInutilizationTargetException)
}

private fun RequestSample.withOtherId(fragment: String): String =
    fragment.replace(oldValue = "Id=\"${uri.drop(1)}\"", newValue = "Id=\"Other\"")

private fun RequestSample.duplicateInformation(): String {
    val infoName = if (request is NfeFiscalRequest.Cancellation) "infEvento" else "infInut"
    val closingTag = "</$infoName>"
    val begin = xml.indexOf("<$infoName ")
    val end = xml.indexOf(closingTag) + closingTag.length
    check(begin >= 0 && end > begin)
    val duplicate = withOtherId(xml.substring(startIndex = begin, endIndex = end))
    return xml.substring(startIndex = 0, endIndex = end) + duplicate + xml.substring(end)
}

internal fun replayPreviousRequests(args: Array<String>) {
    require(args.size == REQUEST_REPLAY_ARGUMENTS)
    val password =
        Files.readAllBytes(Paths.get(args[1])).decodeToString().trimEnd('\r', '\n').toCharArray()
    try {
        val store = KeyStore.getInstance("PKCS12")
        Files.newInputStream(Paths.get(args[0])).use { store.load(it, password) }
        val alias = store.aliases().toList().single { store.isKeyEntry(it) }
        val cert = store.getCertificate(alias)
        val keys = KeyPair(cert.publicKey, store.getKey(alias, password) as PrivateKey)
        val output = Paths.get(args[2])
        val rows =
            exerciseRequests(cert.encoded, keys) { sample, signed ->
                Files.write(output.resolve("${sample.name}.xml"), signed.encodeToByteArray())
            }
        val baseline = Paths.get(args[3])
        for ((index, model) in models.withIndex()) {
            val name = "model-${model.wireCode}.xml"
            val input = Files.readAllBytes(baseline.resolve("input").resolve(name)).decodeToString()
            val expected =
                Files.readAllBytes(baseline.resolve("output").resolve(name)).decodeToString()
            val signed =
                NfeDocumentSigning.create(
                    xml = input,
                    invoice = NfeInvoiceIdentity(accessKeys[index], model),
                    credentials = NfeSigningCredentials(cert.encoded, keys),
                    limits = XmlLimits(),
                ) {}
            check(signed == expected)
            System.out.println("ordinary-${model.wireCode}:IDENTICAL")
        }
        rows.forEach(System.out::println)
    } finally {
        password.fill('\u0000')
    }
}
