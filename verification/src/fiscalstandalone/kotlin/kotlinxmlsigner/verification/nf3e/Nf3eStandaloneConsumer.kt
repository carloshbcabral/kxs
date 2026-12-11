package kotlinxmlsigner.verification.nf3e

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
import kotlinxmlsigner.fiscal.Nf3e100FiscalSignatures
import kotlinxmlsigner.fiscal.Nf3eFiscalException
import kotlinxmlsigner.fiscal.Nf3eFiscalRejection
import kotlinxmlsigner.fiscal.Nf3eVerifiedXml

private const val NUMERIC_KEY = "35261099999999888893660070000000421012345673"
private const val ALPHANUMERIC_KEY = "352610ALPHATEST00010660070000000421012345674"
private const val PASSWORD_ENV = "KXS_NF3E_CONFORMANCE_PASSWORD"

internal object Nf3eStandaloneConsumer {
    @JvmStatic
    fun main(args: Array<String>): Unit = runBlocking {
        val paths = args.map(Path::of).iterator()
        val numeric =
            Nf3eCase(
                name = "numeric",
                accessKey = NUMERIC_KEY,
                unsignedXml = Files.readString(paths.next()),
            )
        val alphanumeric =
            Nf3eCase(
                name = "alphanumeric",
                accessKey = ALPHANUMERIC_KEY,
                unsignedXml = Files.readString(paths.next()),
            )
        val keys = readFixtureKeys(paths.next())
        val output = paths.next()
        require(!paths.hasNext())

        val cases = listOf(numeric to alphanumeric.accessKey, alphanumeric to numeric.accessKey)
        for ((sample, otherAccessKey) in cases) {
            val signed = checkOrdinary(sample, keys.signer, output)
            checkIdentityControls(
                sample = sample,
                signed = signed,
                keys = keys,
                otherAccessKey = otherAccessKey,
            )
            checkUnsupportedForms(sample, signed, keys.signer)
            checkByteBudgets(sample, signed, keys.signer)
            checkOutputBudgets(sample, signed, keys.signer)
            checkCancelledCall(sample, signed, keys.signer)
        }

        val certificateOutput = output.resolve("signer.der")
        check(Files.write(certificateOutput, keys.signer.certificate.encoded) == certificateOutput)
    }
}

private data class Nf3eCase(val name: String, val accessKey: String, val unsignedXml: String)

private class SigningFixture(private val privateKey: PrivateKey, val certificate: X509Certificate) {
    suspend fun sign(service: Nf3e100FiscalSignatures, sample: Nf3eCase): String =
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
    sample: Nf3eCase,
    credential: SigningFixture,
    output: Path,
): String {
    val service = Nf3e100FiscalSignatures()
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
    verifyNf3eIndependent(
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

private fun checkVerified(verified: Nf3eVerifiedXml, signed: String, sample: Nf3eCase) {
    check(verified.xml == signed)
    val target = verified.target
    check(target.referenceUri == "#NF3e${sample.accessKey}")
    check(target.location.elementPath == listOf(0))
    check(target.location.expectedName == nf3eInformationName)
    check(target.location.expectedParentName == nf3eRootName)
}

private suspend fun checkIdentityControls(
    sample: Nf3eCase,
    signed: String,
    keys: FixtureKeys,
    otherAccessKey: String,
) {
    val service = Nf3e100FiscalSignatures()
    val certificate = keys.signer.certificate.encoded
    expectRejection(Nf3eFiscalRejection.INVALID_IDENTITY) {
        service.verifyIntegrity(
            xml = signed,
            expectedAccessKey = otherAccessKey,
            certificate = certificate,
        )
    }
    System.out.println("PASS ${sample.name} different valid access key rejected")

    val older =
        sample.unsignedXml.replaceFirst(
            oldValue = """versao="1.00"""",
            newValue = """versao="2.00"""",
        )
    check(older != sample.unsignedXml)
    expectRejection(Nf3eFiscalRejection.INVALID_IDENTITY) {
        keys.signer.sign(service, sample.copy(unsignedXml = older))
    }
    System.out.println("PASS ${sample.name} another NF3e version rejected")

    val incomplete = sample.unsignedXml.removeSuffix("</NF3e>")
    check(incomplete != sample.unsignedXml)
    expectRejection(Nf3eFiscalRejection.XML, XmlRejection.MALFORMED_XML) {
        keys.signer.sign(service, sample.copy(unsignedXml = incomplete))
    }
    System.out.println("PASS ${sample.name} incomplete XML rejected")

    expectRejection(Nf3eFiscalRejection.CERTIFICATE_MISMATCH) {
        service.verifyIntegrity(
            xml = signed,
            expectedAccessKey = sample.accessKey,
            certificate = keys.other.encoded,
        )
    }
    System.out.println("PASS ${sample.name} different certificate pin rejected")
}

private suspend fun checkUnsupportedForms(sample: Nf3eCase, signed: String, key: SigningFixture) {
    val service = Nf3e100FiscalSignatures()
    val outsideScope =
        listOf(
            "contingency" to ("<tpEmis>1</tpEmis>" to "<tpEmis>2</tpEmis>"),
            "other authorizer site" to
                ("<nSiteAutoriz>0</nSiteAutoriz>" to "<nSiteAutoriz>1</nSiteAutoriz>"),
            "substitution" to ("<finNF3e>1</finNF3e>" to "<finNF3e>2</finNF3e>"),
        )
    for ((label, replacement) in outsideScope) {
        val xml =
            sample.unsignedXml.replaceFirst(
                oldValue = replacement.first,
                newValue = replacement.second,
            )
        check(xml != sample.unsignedXml)
        expectRejection(Nf3eFiscalRejection.INVALID_IDENTITY) {
            key.sign(service, sample.copy(unsignedXml = xml))
        }
        System.out.println("PASS ${sample.name} $label rejected")
    }
    expectRejection(Nf3eFiscalRejection.SIGNATURE_LAYOUT) {
        key.sign(service, sample.copy(unsignedXml = signed))
    }
    System.out.println("PASS ${sample.name} already signed input rejected")
}

private suspend fun checkByteBudgets(sample: Nf3eCase, signed: String, key: SigningFixture) {
    val bytes = signed.encodeToByteArray().size
    val bounded = Nf3e100FiscalSignatures(XmlLimits(maxInputBytes = bytes))
    checkVerified(
        bounded.verifyIntegrity(
            xml = signed,
            expectedAccessKey = sample.accessKey,
            certificate = key.certificate.encoded,
        ),
        signed,
        sample,
    )
    System.out.println("PASS ${sample.name} exact signed input budget accepted")

    val insufficient = Nf3e100FiscalSignatures(XmlLimits(maxInputBytes = bytes - 1))
    expectRejection(Nf3eFiscalRejection.XML, XmlRejection.INPUT_LIMIT) {
        insufficient.verifyIntegrity(
            xml = signed,
            expectedAccessKey = sample.accessKey,
            certificate = key.certificate.encoded,
        )
    }
    System.out.println("PASS ${sample.name} one fewer input byte rejected")

    val noOutput = Nf3e100FiscalSignatures(XmlLimits(maxOutputBytes = 0))
    expectRejection(Nf3eFiscalRejection.OUTPUT_LIMIT) { key.sign(noOutput, sample) }
    System.out.println("PASS ${sample.name} zero sign output budget rejected")
}

private suspend fun checkOutputBudgets(sample: Nf3eCase, signed: String, key: SigningFixture) {
    val signatureBytes = signed.encodeToByteArray().size
    val exact = Nf3e100FiscalSignatures(XmlLimits(maxOutputBytes = signatureBytes))
    check(key.sign(exact, sample) == signed)
    System.out.println("PASS ${sample.name} exact sign output budget accepted")

    val insufficient = Nf3e100FiscalSignatures(XmlLimits(maxOutputBytes = signatureBytes - 1))
    expectRejection(Nf3eFiscalRejection.OUTPUT_LIMIT) { key.sign(insufficient, sample) }
    System.out.println("PASS ${sample.name} one fewer output byte rejected")
}

private suspend fun expectRejection(
    reason: Nf3eFiscalRejection,
    xmlReason: XmlRejection? = null,
    operation: suspend () -> Any,
) {
    try {
        operation()
        error("Expected a typed NF3e rejection: ${reason.name}")
    } catch (failure: Nf3eFiscalException) {
        check(failure.reason == reason && failure.xmlReason == xmlReason) {
            "Expected ${reason.name}/${xmlReason?.name ?: "none"}, " +
                "observed ${failure.reason.name}/${failure.xmlReason?.name ?: "none"}"
        }
    }
}

private suspend fun checkCancelledCall(sample: Nf3eCase, signed: String, key: SigningFixture) {
    val outcome = CompletableDeferred<Boolean>()
    coroutineScope {
        val attempt =
            launch(start = CoroutineStart.UNDISPATCHED) {
                currentCoroutineContext().cancel()
                Nf3e100FiscalSignatures()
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
    System.out.println("PASS ${sample.name} cancelled caller receives cancellation")
}
