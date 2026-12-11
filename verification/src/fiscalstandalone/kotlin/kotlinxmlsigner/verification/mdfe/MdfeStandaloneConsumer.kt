package kotlinxmlsigner.verification.mdfe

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
import kotlinxmlsigner.fiscal.Mdfe300FiscalSignatures
import kotlinxmlsigner.fiscal.MdfeFiscalException
import kotlinxmlsigner.fiscal.MdfeFiscalRejection
import kotlinxmlsigner.fiscal.MdfeVerifiedXml

private const val NUMERIC_KEY = "35261199999999888893580070000000411123456784"
private const val DIFFERENT_NUMERIC_KEY = "35261199999999888893580070000000411123456792"
private const val ALPHANUMERIC_KEY = "352611ALPHATEST00010580070000000411123456785"
private const val PASSWORD_ENV = "KXS_MDFE_CONFORMANCE_PASSWORD"

internal object MdfeStandaloneConsumer {
    @JvmStatic
    fun main(args: Array<String>): Unit = runBlocking {
        val paths = args.map(Path::of).iterator()
        val numeric =
            MdfeCase(
                name = "numeric",
                accessKey = NUMERIC_KEY,
                unsignedXml = Files.readString(paths.next()),
            )
        val keys = readFixtureKeys(paths.next())
        val output = paths.next()
        require(!paths.hasNext())

        val signedNumeric = checkOrdinary(numeric, keys.signer, output)
        checkIdentityControls(numeric, signedNumeric, keys)
        checkUnsupportedForms(numeric, keys.signer)
        checkByteBudgets(numeric, signedNumeric, keys.signer)
        checkCancelledCall(numeric, signedNumeric, keys.signer)

        val certificateOutput = output.resolve("signer.der")
        check(Files.write(certificateOutput, keys.signer.certificate.encoded) == certificateOutput)
    }
}

private data class MdfeCase(val name: String, val accessKey: String, val unsignedXml: String)

private class SigningFixture(private val privateKey: PrivateKey, val certificate: X509Certificate) {
    suspend fun sign(service: Mdfe300FiscalSignatures, sample: MdfeCase): String =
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
    sample: MdfeCase,
    credential: SigningFixture,
    output: Path,
): String {
    val service = Mdfe300FiscalSignatures()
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
    verifyMdfeIndependent(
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

private fun checkVerified(verified: MdfeVerifiedXml, signed: String, sample: MdfeCase) {
    check(verified.xml == signed)
    val target = verified.target
    check(target.referenceUri == "#MDFe${sample.accessKey}")
    check(target.location.elementPath == listOf(0))
    check(target.location.expectedName == mdfeInformationName)
    check(target.location.expectedParentName == mdfeRootName)
}

private suspend fun checkIdentityControls(sample: MdfeCase, signed: String, keys: FixtureKeys) {
    val service = Mdfe300FiscalSignatures()
    val certificate = keys.signer.certificate.encoded
    expectRejection(MdfeFiscalRejection.INVALID_IDENTITY) {
        service.verifyIntegrity(
            xml = signed,
            expectedAccessKey = DIFFERENT_NUMERIC_KEY,
            certificate = certificate,
        )
    }
    System.out.println("PASS different valid access key rejected")

    expectRejection(MdfeFiscalRejection.INVALID_IDENTITY) {
        service.verifyIntegrity(
            xml = signed,
            expectedAccessKey = ALPHANUMERIC_KEY,
            certificate = certificate,
        )
    }
    System.out.println("PASS alphanumeric access key outside the numeric scope rejected")

    val older =
        sample.unsignedXml.replaceFirst(
            oldValue = """versao="3.00"""",
            newValue = """versao="2.00"""",
        )
    check(older != sample.unsignedXml)
    expectRejection(MdfeFiscalRejection.INVALID_IDENTITY) {
        keys.signer.sign(service, sample.copy(unsignedXml = older))
    }
    System.out.println("PASS another MDF-e version rejected")

    val incomplete = sample.unsignedXml.removeSuffix("</MDFe>")
    check(incomplete != sample.unsignedXml)
    expectRejection(MdfeFiscalRejection.XML, XmlRejection.MALFORMED_XML) {
        keys.signer.sign(service, sample.copy(unsignedXml = incomplete))
    }
    System.out.println("PASS incomplete XML rejected")

    expectRejection(MdfeFiscalRejection.CERTIFICATE_MISMATCH) {
        service.verifyIntegrity(
            xml = signed,
            expectedAccessKey = sample.accessKey,
            certificate = keys.other.encoded,
        )
    }
    System.out.println("PASS different certificate pin rejected")
}

private suspend fun checkUnsupportedForms(sample: MdfeCase, key: SigningFixture) {
    val service = Mdfe300FiscalSignatures()
    for (form in listOf("infPAA", "infSolicNFF")) {
        val xml =
            sample.unsignedXml.replaceFirst(
                oldValue = "</infMDFe>",
                newValue = "<$form/></infMDFe>",
            )
        check(xml != sample.unsignedXml)
        expectRejection(MdfeFiscalRejection.INVALID_IDENTITY) {
            key.sign(service, sample.copy(unsignedXml = xml))
        }
        System.out.println("PASS out-of-profile $form rejected")
    }
}

private suspend fun checkByteBudgets(sample: MdfeCase, signed: String, key: SigningFixture) {
    val bytes = signed.encodeToByteArray().size
    val bounded = Mdfe300FiscalSignatures(XmlLimits(maxInputBytes = bytes))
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

    val insufficient = Mdfe300FiscalSignatures(XmlLimits(maxInputBytes = bytes - 1))
    expectRejection(MdfeFiscalRejection.XML, XmlRejection.INPUT_LIMIT) {
        insufficient.verifyIntegrity(
            xml = signed,
            expectedAccessKey = sample.accessKey,
            certificate = key.certificate.encoded,
        )
    }
    System.out.println("PASS one fewer input byte rejected")

    val noOutput = Mdfe300FiscalSignatures(XmlLimits(maxOutputBytes = 0))
    expectRejection(MdfeFiscalRejection.OUTPUT_LIMIT) { key.sign(noOutput, sample) }
    System.out.println("PASS zero sign output budget rejected")
}

private suspend fun expectRejection(
    reason: MdfeFiscalRejection,
    xmlReason: XmlRejection? = null,
    operation: suspend () -> Any,
) {
    try {
        operation()
        error("Expected a typed MDF-e rejection: ${reason.name}")
    } catch (failure: MdfeFiscalException) {
        check(failure.reason == reason && failure.xmlReason == xmlReason) {
            "Expected ${reason.name}/${xmlReason?.name ?: "none"}, " +
                "observed ${failure.reason.name}/${failure.xmlReason?.name ?: "none"}"
        }
    }
}

private suspend fun checkCancelledCall(sample: MdfeCase, signed: String, key: SigningFixture) {
    val outcome = CompletableDeferred<Boolean>()
    coroutineScope {
        val attempt =
            launch(start = CoroutineStart.UNDISPATCHED) {
                currentCoroutineContext().cancel()
                Mdfe300FiscalSignatures()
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
