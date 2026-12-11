package kotlinxmlsigner.qualification.soap.combined

import java.io.File
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout

private const val MATRIX_TIMEOUT_MILLIS = 90_000L
private const val IDENTIFIER_DIGITS = 3

internal object SoapArtCoverageProbe {
    @JvmStatic
    fun main(arguments: Array<String>) = runBlocking {
        check(arguments.size == assetNames.size)
        val supplied = arguments.map(::File)
        check(supplied.map(File::getName) == assetNames)
        val assets = assetNames.zip(supplied).toMap()
        var position = 0
        withTimeout(MATRIX_TIMEOUT_MILLIS) {
            runCombinedMatrix(
                assets = MatrixAssets { name -> assets.getValue(name).readBytes() },
            ) { observation ->
                check(observations.getOrNull(position) == observation)
                position++
                System.out.println(
                    "SOAP" +
                        position.toString().padStart(length = IDENTIFIER_DIGITS, padChar = '0'),
                )
            }
        }
        check(position == observations.size)
    }
}

private val assetNames =
    listOf(
        "current.pk8",
        "signer.spki",
        "soap11-body-timestamp.xml",
        "soap11-body.xml",
        "soap11-gateway.xml",
        "soap11-headers.xml",
        "soap12-body-timestamp.xml",
        "soap12-body.xml",
        "soap12-gateway.xml",
        "soap12-headers.xml",
        "unrelated.spki",
        "soap11-bound.xml",
        "soap11-other-header.xml",
        "soap12-bound.xml",
        "soap12-token-uncovered.xml",
        "soap12-all-parts.xml",
        "current.der",
        "previous.der",
    )

private val observations =
    listOf(
        "PASS soap11 default body exact ordered required headers",
        "PASS soap11 default body partial policy yields no payload",
        "PASS soap11 default with-timestamp exact ordered required headers",
        "PASS soap11 default with-timestamp partial policy yields no payload",
        "PASS soap11 explicit body exact ordered required headers",
        "PASS soap11 explicit body partial policy yields no payload",
        "PASS soap11 explicit with-timestamp exact ordered required headers",
        "PASS soap11 explicit with-timestamp partial policy yields no payload",
        "PASS soap12 default body exact ordered required headers",
        "PASS soap12 default body partial policy yields no payload",
        "PASS soap12 default with-timestamp exact ordered required headers",
        "PASS soap12 default with-timestamp partial policy yields no payload",
        "PASS soap12 explicit body exact ordered required headers",
        "PASS soap12 explicit body partial policy yields no payload",
        "PASS soap12 explicit with-timestamp exact ordered required headers",
        "PASS soap12 explicit with-timestamp partial policy yields no payload",
        "PASS required header absence refuses creation",
        "PASS duplicate required names refuse creation",
        "PASS a header for the other recipient refuses creation",
        "PASS overall reference budget includes the optional Timestamp",
        "PASS options retain the exact required name list",
        "PASS existing constructor reference retains its source signature",
        "PASS soap11 signed headers at final receiver",
        "PASS soap11 headers selected for explicit recipient",
        "PASS soap11 wrong receiver finds no protected parts",
        "PASS soap11 unrelated key finds no protected parts",
        "PASS soap11 additional signature reference is rejected",
        "PASS soap12 signed headers at final receiver",
        "PASS soap12 headers selected for explicit recipient",
        "PASS soap12 wrong receiver finds no protected parts",
        "PASS soap12 unrelated key finds no protected parts",
        "PASS soap12 additional signature reference is rejected",
        "PASS required application headers are absent",
        "PASS repeated caller requirement is rejected",
        "PASS same local name in different namespace is rejected",
        "PASS reference limit rejects complete operation",
        "PASS projection limit emits no partial group",
        "PASS soap11 binds exact authenticated Body",
        "PASS soap11 rejects at expiration with skew",
        "PASS soap11 checks future boundary",
        "PASS soap11 maximum age stays within configured bound",
        "PASS soap11 unavailable with unrelated key",
        "PASS soap11 unavailable without a signed timestamp",
        "PASS soap12 binds exact authenticated Body",
        "PASS soap12 rejects at expiration with skew",
        "PASS soap12 checks future boundary",
        "PASS soap12 maximum age stays within configured bound",
        "PASS soap12 unavailable with unrelated key",
        "PASS soap12 unavailable without a signed timestamp",
        "PASS soap11 fresh Body and authenticated application headers",
        "PASS soap11 signed expiration governs the checked message",
        "PASS soap11 unauthorized message fails both requirements",
        "PASS soap12 fresh Body and authenticated application headers",
        "PASS soap12 signed expiration governs the checked message",
        "PASS soap12 unauthorized message fails both requirements",
        "PASS soap11 exact signed token and Body",
        "PASS soap11 caller pin is mandatory",
        "PASS soap12 exact signed token and Body",
        "PASS soap12 caller pin is mandatory",
        "PASS unsigned token and different Security header refused",
        "PASS projection includes all four exact protected parts",
        "PASS existing timestamp policy consumes the same SOAP Body",
        "PASS every covered application header must be explicitly selected",
        "PASS projection failure withholds all protected parts",
        "PASS PublicKey path retains its exact reference profile",
    )

internal fun interface MatrixAssets {
    fun bytes(name: String): ByteArray

    fun text(name: String): String = bytes(name).decodeToString(throwOnInvalidSequence = true)
}

internal suspend fun runCombinedMatrix(assets: MatrixAssets, observe: (String) -> Unit) {
    SoapCreationHeadersConsumer.run(assets, observe)
    SoapHeadersConsumer.run(assets, observe)
    FreshnessConsumer.run(assets, observe)
    SoapHeadersFreshnessConsumer.run(assets, observe)
    PinnedCertificateConsumer.run(assets, observe)
}
