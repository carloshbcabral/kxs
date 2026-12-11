package kotlinxmlsigner.verification.cte

import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.fiscal.Cte400FiscalSignatures
import kotlinxmlsigner.fiscal.CteFiscalException
import kotlinxmlsigner.fiscal.CteFiscalRejection
import kotlinxmlsigner.fiscal.CteVerifiedXml

private const val NUMERIC_KEY = "35261199999999888893570070000000411123456780"
private const val ALPHANUMERIC_KEY = "352611ALPHATEST00010570070000000421876543212"
private const val PASSWORD_ENV = "KXS_CTE_CONFORMANCE_PASSWORD"

internal object CteStandaloneConsumer {
    @JvmStatic
    fun main(args: Array<String>): Unit = runBlocking {
        val paths = args.map(Path::of).iterator()
        val numeric =
            CteCase(
                name = "numeric",
                accessKey = NUMERIC_KEY,
                unsignedXml = Files.readString(paths.next()),
            )
        val alphanumeric =
            CteCase(
                name = "alphanumeric",
                accessKey = ALPHANUMERIC_KEY,
                unsignedXml = Files.readString(paths.next()),
            )
        val keys = readFixtureKeys(paths.next())
        val output = paths.next()
        require(!paths.hasNext())

        val signedNumeric = checkOrdinary(numeric, keys.signer, output)
        checkOrdinary(alphanumeric, keys.signer, output)
        checkIdentityControls(numeric, signedNumeric, keys)
        checkUnsupportedForms(numeric, keys.signer)
        checkByteBudgets(numeric, signedNumeric, keys.signer)
        checkCancelledCall(numeric, signedNumeric, keys.signer)

        val certificateOutput = output.resolve("signer.der")
        check(Files.write(certificateOutput, keys.signer.certificate.encoded) == certificateOutput)
    }
}

private data class CteCase(val name: String, val accessKey: String, val unsignedXml: String)

private class SigningFixture(private val privateKey: PrivateKey, val certificate: X509Certificate) {
    suspend fun sign(service: Cte400FiscalSignatures, sample: CteCase): String =
        service.sign(
            xml = sample.unsignedXml,
            expectedAccessKey = sample.accessKey,
            privateKey = privateKey,
            publicKey = certificate.publicKey,
            certificate = certificate.encoded,
        )
}

private data class FixtureKeys(val signer: SigningFixture, val other: X509Certificate)

private fun readFixtureKeys(path: Path): FixtureKeys {
    val password = checkNotNull(System.getenv(PASSWORD_ENV)).toCharArray()
    try {
        val store = KeyStore.getInstance("PKCS12")
        Files.newInputStream(path).use { store.load(it, password) }
        val key = store.getKey("signer", password)
        val signer = store.getCertificate("signer")
        val other = store.getCertificate("other")
        check(key is PrivateKey && signer is X509Certificate && other is X509Certificate)
        return FixtureKeys(SigningFixture(key, signer), other)
    } finally {
        password.fill('\u0000')
    }
}

private suspend fun checkOrdinary(
    sample: CteCase,
    credential: SigningFixture,
    output: Path,
): String {
    val service = Cte400FiscalSignatures()
    val signed = credential.sign(service, sample)
    val verified =
        service.verifyIntegrity(
            xml = signed,
            expectedAccessKey = sample.accessKey,
            certificate = credential.certificate.encoded,
        )
    checkVerified(verified, signed, sample)
    System.out.println(
        "PASS ${sample.name} pinned signature identifies the exact information element",
    )
    verifyCteIndependent(
        unsigned = sample.unsignedXml,
        signed = signed,
        accessKey = sample.accessKey,
        certificate = credential.certificate,
    )
    System.out.println(
        "PASS ${sample.name} DOM verifier accepts the signature and unchanged supplement",
    )
    Files.writeString(output.resolve("${sample.name}-signed.xml"), signed)
    return signed
}

private fun checkVerified(verified: CteVerifiedXml, signed: String, sample: CteCase) {
    check(verified.xml == signed)
    val target = verified.target
    check(target.referenceUri == "#CTe${sample.accessKey}")
    check(target.location.elementPath == listOf(0))
    check(target.location.expectedName == cteInformationName)
    check(target.location.expectedParentName == cteRootName)
}

private suspend fun checkIdentityControls(sample: CteCase, signed: String, keys: FixtureKeys) {
    val service = Cte400FiscalSignatures()
    val certificate = keys.signer.certificate.encoded
    expectRejection(CteFiscalRejection.INVALID_IDENTITY) {
        service.verifyIntegrity(
            xml = signed,
            expectedAccessKey = ALPHANUMERIC_KEY,
            certificate = certificate,
        )
    }
    System.out.println("PASS different valid access key rejected")

    val older =
        sample.unsignedXml.replaceFirst(
            oldValue = """versao="4.00"""",
            newValue = """versao="3.00"""",
        )
    check(older != sample.unsignedXml)
    expectRejection(CteFiscalRejection.INVALID_IDENTITY) {
        keys.signer.sign(service, sample.copy(unsignedXml = older))
    }
    System.out.println("PASS another CT-e version rejected")

    val incomplete = sample.unsignedXml.removeSuffix("</CTe>")
    check(incomplete != sample.unsignedXml)
    expectRejection(CteFiscalRejection.XML, XmlRejection.MALFORMED_XML) {
        keys.signer.sign(service, sample.copy(unsignedXml = incomplete))
    }
    System.out.println("PASS incomplete XML rejected")

    expectRejection(CteFiscalRejection.CERTIFICATE_MISMATCH) {
        service.verifyIntegrity(
            xml = signed,
            expectedAccessKey = sample.accessKey,
            certificate = keys.other.encoded,
        )
    }
    System.out.println("PASS different certificate pin rejected")
}

private suspend fun checkUnsupportedForms(sample: CteCase, key: SigningFixture) {
    val service = Cte400FiscalSignatures()
    for (form in listOf("infPAA", "infSolicNFF", "infCteComp")) {
        val xml =
            sample.unsignedXml.replaceFirst(oldValue = "</infCte>", newValue = "<$form/></infCte>")
        check(xml != sample.unsignedXml)
        expectRejection(CteFiscalRejection.INVALID_IDENTITY) {
            key.sign(service, sample.copy(unsignedXml = xml))
        }
        System.out.println("PASS out-of-profile $form rejected")
    }
}

private suspend fun checkByteBudgets(sample: CteCase, signed: String, key: SigningFixture) {
    val bytes = signed.encodeToByteArray().size
    val bounded = Cte400FiscalSignatures(XmlLimits(maxInputBytes = bytes))
    checkVerified(
        bounded.verifyIntegrity(
            xml = signed,
            expectedAccessKey = sample.accessKey,
            certificate = key.certificate.encoded,
        ),
        signed,
        sample,
    )
    System.out.println("PASS exact signed input budget accepted")

    val insufficient = Cte400FiscalSignatures(XmlLimits(maxInputBytes = bytes - 1))
    expectRejection(CteFiscalRejection.XML, XmlRejection.INPUT_LIMIT) {
        insufficient.verifyIntegrity(
            xml = signed,
            expectedAccessKey = sample.accessKey,
            certificate = key.certificate.encoded,
        )
    }
    System.out.println("PASS one fewer input byte rejected")

    val noOutput = Cte400FiscalSignatures(XmlLimits(maxOutputBytes = 0))
    expectRejection(CteFiscalRejection.OUTPUT_LIMIT) { key.sign(noOutput, sample) }
    System.out.println("PASS zero sign output budget rejected")
}

private suspend fun expectRejection(
    reason: CteFiscalRejection,
    xmlReason: XmlRejection? = null,
    operation: suspend () -> Any,
) {
    try {
        operation()
        error("Expected a typed CT-e rejection: ${reason.name}")
    } catch (failure: CteFiscalException) {
        check(failure.reason == reason && failure.xmlReason == xmlReason) {
            "Expected ${reason.name}/${xmlReason?.name ?: "none"}, " +
                "observed ${failure.reason.name}/${failure.xmlReason?.name ?: "none"}"
        }
    }
}

private suspend fun checkCancelledCall(sample: CteCase, signed: String, key: SigningFixture) {
    val outcome = CompletableDeferred<Boolean>()
    coroutineScope {
        val attempt =
            launch(start = CoroutineStart.UNDISPATCHED) {
                currentCoroutineContext().cancel()
                Cte400FiscalSignatures()
                    .verifyIntegrity(
                        xml = signed,
                        expectedAccessKey = sample.accessKey,
                        certificate = key.certificate.encoded,
                    )
                outcome.complete(false)
            }
        attempt.invokeOnCompletion { cause -> outcome.complete(cause is CancellationException) }
        attempt.join()
    }
    check(outcome.await())
    System.out.println("PASS cancelled caller receives cancellation")
}
