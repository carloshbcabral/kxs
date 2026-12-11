package kotlinxmlsigner.verification.dps

import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.fiscal.NfseDps101FiscalSignatures
import kotlinxmlsigner.fiscal.NfseDpsFiscalException
import kotlinxmlsigner.fiscal.NfseDpsFiscalRejection

private const val CPF_ID = "DPS999999910000000000000100007000000000000023"
private const val CNPJ_ID = "DPS999999920000000000000100007000000000000023"
private const val SERIES_WIDTH = 5
private const val NUMBER_WIDTH = 15
private const val CERTIFICATE_LIMIT = 16_384
private const val UPPER_SERIES = "49999"
private const val UPPER_NUMBER = "999999999999999"
private const val PASSWORD_ENV = "KXS_DPS_CONFORMANCE_PASSWORD"
private const val HOST_ARGUMENT_COUNT = 4

internal object DpsBoundaryConsumer {
    @JvmStatic
    fun main(arguments: Array<String>) {
        require(arguments.size == HOST_ARGUMENT_COUNT)
        DpsStandaloneConsumer.main(arguments)
        val fixtures =
            listOf(
                BoundaryFixture(
                    name = "cpf",
                    id = CPF_ID,
                    xml = Files.readString(Path.of(arguments[0])),
                    registrationTag = "CPF",
                    registration = "00000000001",
                ),
                BoundaryFixture(
                    name = "cnpj",
                    id = CNPJ_ID,
                    xml = Files.readString(Path.of(arguments[1])),
                    registrationTag = "CNPJ",
                    registration = "00000000000001",
                ),
            )
        val proof = DpsBoundaryProof(readBoundaryIdentity(Path.of(arguments[2])))
        runBlocking {
            for (fixture in fixtures) {
                proof.observe(fixture, Path.of(arguments.last()))
            }
        }
    }
}

private data class BoundaryFixture(
    val name: String,
    val id: String,
    val xml: String,
    val registrationTag: String,
    val registration: String,
)

private data class BoundaryIdentity(val privateKey: PrivateKey, val certificate: X509Certificate)

private class DpsBoundaryProof(private val signer: BoundaryIdentity) {
    private val service = NfseDps101FiscalSignatures()

    suspend fun observe(fixture: BoundaryFixture, output: Path) {
        observeIdAndRegistration(fixture)
        observeNumbers(fixture)
        observeUpperBounds(fixture)
        observeCertificateBounds(fixture, output)
    }

    private suspend fun observeIdAndRegistration(fixture: BoundaryFixture) {
        val id = fixture.id
        val identity = NfseDpsFiscalRejection.INVALID_IDENTITY
        for ((label, invalid) in
            listOf(
                "short expected Id" to id.dropLast(1),
                "wrong expected Id prefix" to "XYZ" + id.removePrefix("DPS"),
                "non-ASCII expected Id digit" to id.dropLast(1) + '\uFF13',
            )) {
            reject(fixture, label, identity) { sign(fixture, expectedId = invalid) }
        }
        for ((label, invalid) in
            listOf(
                "short municipality" to
                    replaceValue(
                        xml = fixture.xml,
                        tag = "cLocEmi",
                        original = "9999999",
                        replacement = "999999",
                    ),
                "non-ASCII municipality digit" to
                    replaceValue(
                        xml = fixture.xml,
                        tag = "cLocEmi",
                        original = "9999999",
                        replacement = "999999\uFF19",
                    ),
                "short registration" to
                    replaceValue(
                        xml = fixture.xml,
                        tag = fixture.registrationTag,
                        original = fixture.registration,
                        replacement = fixture.registration.drop(1),
                    ),
                "non-ASCII registration digit" to
                    replaceValue(
                        xml = fixture.xml,
                        tag = fixture.registrationTag,
                        original = fixture.registration,
                        replacement = fixture.registration.dropLast(1) + '\uFF11',
                    ),
            )) {
            reject(fixture, label, identity) { sign(fixture, xml = invalid) }
        }
    }

    private suspend fun observeNumbers(fixture: BoundaryFixture) {
        val registrations = fixture.id.dropLast(SERIES_WIDTH + NUMBER_WIDTH)
        val paddedNumber = "23".padStart(NUMBER_WIDTH, '0')
        val identity = NfseDpsFiscalRejection.INVALID_IDENTITY
        val choices =
            listOf(
                "zero series" to "0",
                "series above 49999" to "50000",
                "non-ASCII series digit" to "\uFF17",
            )
        for ((label, series) in choices) {
            val changed =
                replaceValue(xml = fixture.xml, tag = "serie", original = "7", replacement = series)
            val comparable = if (series == "\uFF17") "7" else series
            val expected = registrations + comparable.padStart(SERIES_WIDTH, '0') + paddedNumber
            reject(fixture, label, identity) { sign(fixture, xml = changed, expectedId = expected) }
        }
        for ((label, number) in
            listOf(
                "DPS number over fifteen digits" to UPPER_NUMBER + "9",
                "DPS number with leading zero" to "023",
                "non-ASCII DPS number digit" to "2\uFF13",
            )) {
            val changed =
                replaceValue(xml = fixture.xml, tag = "nDPS", original = "23", replacement = number)
            reject(fixture, label, identity) { sign(fixture, xml = changed) }
        }
    }

    private suspend fun observeUpperBounds(fixture: BoundaryFixture) {
        val series =
            replaceValue(
                xml = fixture.xml,
                tag = "serie",
                original = "7",
                replacement = UPPER_SERIES,
            )
        val numbered =
            replaceValue(xml = series, tag = "nDPS", original = "23", replacement = UPPER_NUMBER)
        val id = fixture.id.dropLast(SERIES_WIDTH + NUMBER_WIDTH) + UPPER_SERIES + UPPER_NUMBER
        val xml = numbered.replaceFirst(oldValue = fixture.id, newValue = id)
        check(xml != numbered)
        val signed = sign(fixture, xml = xml, expectedId = id)
        val verified =
            service.verifyIntegrity(
                xml = signed,
                expectedDpsId = id,
                certificate = signer.certificate.encoded,
            )
        check(verified.xml == signed && verified.target.referenceUri == "#$id")
        verifyDpsIndependent(
            unsigned = xml,
            signed = signed,
            dpsId = id,
            certificate = signer.certificate,
        )
        System.out.println(
            "PASS DPSC boundary " +
                fixture.name +
                " maximum series and number independently verified",
        )
    }

    private suspend fun observeCertificateBounds(fixture: BoundaryFixture, output: Path) {
        reject(fixture, "empty signing certificate", NfseDpsFiscalRejection.CERTIFICATE) {
            sign(fixture, certificate = byteArrayOf())
        }
        reject(fixture, "verification certificate over limit", NfseDpsFiscalRejection.CERTIFICATE) {
            val signed = Files.readString(output.resolve(fixture.name + "-signed.xml"))
            service.verifyIntegrity(
                xml = signed,
                expectedDpsId = fixture.id,
                certificate = ByteArray(CERTIFICATE_LIMIT + 1),
            )
        }
    }

    private suspend fun sign(
        fixture: BoundaryFixture,
        xml: String = fixture.xml,
        expectedId: String = fixture.id,
        certificate: ByteArray = signer.certificate.encoded,
    ): String =
        service.sign(
            xml = xml,
            expectedDpsId = expectedId,
            privateKey = signer.privateKey,
            publicKey = signer.certificate.publicKey,
            certificate = certificate,
        )
}

private suspend fun reject(
    fixture: BoundaryFixture,
    label: String,
    expected: NfseDpsFiscalRejection,
    action: suspend () -> Any,
) {
    try {
        action()
        error("Expected typed DPS rejection: $label")
    } catch (failure: NfseDpsFiscalException) {
        check(failure.reason == expected && failure.xmlReason == null) {
            "Unexpected rejection: $label"
        }
        System.out.println(
            "PASS DPSC boundary " + fixture.name + " " + label + " rejected as " + expected.name,
        )
    }
}

private fun replaceValue(xml: String, tag: String, original: String, replacement: String): String {
    val result =
        xml.replaceFirst(
            oldValue = "<$tag>$original</$tag>",
            newValue = "<$tag>$replacement</$tag>",
        )
    check(result != xml)
    return result
}

private fun readBoundaryIdentity(path: Path): BoundaryIdentity {
    val password = checkNotNull(System.getenv(PASSWORD_ENV)).toCharArray()
    try {
        val store = KeyStore.getInstance("PKCS12")
        Files.newInputStream(path).use { store.load(it, password) }
        val key = store.getKey("signer", password)
        val certificate = store.getCertificate("signer")
        check(key is PrivateKey && certificate is X509Certificate)
        return BoundaryIdentity(key, certificate)
    } finally {
        password.fill('\u0000')
    }
}
