package kotlinxmlsigner.verification.bpe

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
import kotlinxmlsigner.fiscal.Bpe100FiscalSignatures
import kotlinxmlsigner.fiscal.BpeFiscalException
import kotlinxmlsigner.fiscal.BpeFiscalRejection
import kotlinxmlsigner.fiscal.BpeVerifiedXml

private const val NUMERIC_KEY = "35261199999999888893630070000000411123456789"
private const val ALPHANUMERIC_KEY = "352611ALPHATEST00010630070000000411123456780"
private const val PASSWORD_ENV = "KXS_BPE_CONFORMANCE_PASSWORD"

internal object BpeStandaloneConsumer {
    @JvmStatic
    fun main(args: Array<String>): Unit = runBlocking {
        val paths = args.map(Path::of).iterator()
        val numeric =
            BpeCase(
                name = "numeric",
                accessKey = NUMERIC_KEY,
                unsignedXml = Files.readString(paths.next()),
            )
        val alphanumeric =
            BpeCase(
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

private data class BpeCase(val name: String, val accessKey: String, val unsignedXml: String)

private class SigningFixture(private val privateKey: PrivateKey, val certificate: X509Certificate) {
    suspend fun sign(service: Bpe100FiscalSignatures, sample: BpeCase): String =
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
    sample: BpeCase,
    credential: SigningFixture,
    output: Path,
): String {
    val service = Bpe100FiscalSignatures()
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
    verifyBpeIndependent(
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

private fun checkVerified(verified: BpeVerifiedXml, signed: String, sample: BpeCase) {
    check(verified.xml == signed)
    val target = verified.target
    check(target.referenceUri == "#BPe${sample.accessKey}")
    check(target.location.elementPath == listOf(0))
    check(target.location.expectedName == bpeInformationName)
    check(target.location.expectedParentName == bpeRootName)
}

private suspend fun checkIdentityControls(
    sample: BpeCase,
    signed: String,
    keys: FixtureKeys,
    otherAccessKey: String,
) {
    val service = Bpe100FiscalSignatures()
    val certificate = keys.signer.certificate.encoded
    expectRejection(BpeFiscalRejection.INVALID_IDENTITY) {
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
    expectRejection(BpeFiscalRejection.INVALID_IDENTITY) {
        keys.signer.sign(service, sample.copy(unsignedXml = older))
    }
    System.out.println("PASS ${sample.name} another BP-e version rejected")

    val incomplete = sample.unsignedXml.removeSuffix("</BPe>")
    check(incomplete != sample.unsignedXml)
    expectRejection(BpeFiscalRejection.XML, XmlRejection.MALFORMED_XML) {
        keys.signer.sign(service, sample.copy(unsignedXml = incomplete))
    }
    System.out.println("PASS ${sample.name} incomplete XML rejected")

    expectRejection(BpeFiscalRejection.CERTIFICATE_MISMATCH) {
        service.verifyIntegrity(
            xml = signed,
            expectedAccessKey = sample.accessKey,
            certificate = keys.other.encoded,
        )
    }
    System.out.println("PASS ${sample.name} different certificate pin rejected")
}

private suspend fun checkUnsupportedForms(sample: BpeCase, signed: String, key: SigningFixture) {
    val service = Bpe100FiscalSignatures()
    val outsideScope =
        listOf(
            "contingency" to ("<tpEmis>1</tpEmis>" to "<tpEmis>2</tpEmis>"),
            "nonroad" to ("<modal>1</modal>" to "<modal>2</modal>"),
            "substitution" to ("</infBPe>" to "<infBPeSub/></infBPe>"),
        )
    for ((label, replacement) in outsideScope) {
        val xml =
            sample.unsignedXml.replaceFirst(
                oldValue = replacement.first,
                newValue = replacement.second,
            )
        check(xml != sample.unsignedXml)
        expectRejection(BpeFiscalRejection.INVALID_IDENTITY) {
            key.sign(service, sample.copy(unsignedXml = xml))
        }
        System.out.println("PASS ${sample.name} $label rejected")
    }
    expectRejection(BpeFiscalRejection.SIGNATURE_LAYOUT) {
        key.sign(service, sample.copy(unsignedXml = signed))
    }
    System.out.println("PASS ${sample.name} already signed input rejected")
}

private suspend fun checkByteBudgets(sample: BpeCase, signed: String, key: SigningFixture) {
    val bytes = signed.encodeToByteArray().size
    val bounded = Bpe100FiscalSignatures(XmlLimits(maxInputBytes = bytes))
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

    val insufficient = Bpe100FiscalSignatures(XmlLimits(maxInputBytes = bytes - 1))
    expectRejection(BpeFiscalRejection.XML, XmlRejection.INPUT_LIMIT) {
        insufficient.verifyIntegrity(
            xml = signed,
            expectedAccessKey = sample.accessKey,
            certificate = key.certificate.encoded,
        )
    }
    System.out.println("PASS ${sample.name} one fewer input byte rejected")

    val noOutput = Bpe100FiscalSignatures(XmlLimits(maxOutputBytes = 0))
    expectRejection(BpeFiscalRejection.OUTPUT_LIMIT) { key.sign(noOutput, sample) }
    System.out.println("PASS ${sample.name} zero sign output budget rejected")
}

private suspend fun checkOutputBudgets(sample: BpeCase, signed: String, key: SigningFixture) {
    val signatureBytes = signed.encodeToByteArray().size
    val exact = Bpe100FiscalSignatures(XmlLimits(maxOutputBytes = signatureBytes))
    check(key.sign(exact, sample) == signed)
    System.out.println("PASS ${sample.name} exact sign output budget accepted")

    val insufficient = Bpe100FiscalSignatures(XmlLimits(maxOutputBytes = signatureBytes - 1))
    expectRejection(BpeFiscalRejection.OUTPUT_LIMIT) { key.sign(insufficient, sample) }
    System.out.println("PASS ${sample.name} one fewer output byte rejected")
}

private suspend fun expectRejection(
    reason: BpeFiscalRejection,
    xmlReason: XmlRejection? = null,
    operation: suspend () -> Any,
) {
    try {
        operation()
        error("Expected a typed BP-e rejection: ${reason.name}")
    } catch (failure: BpeFiscalException) {
        check(failure.reason == reason && failure.xmlReason == xmlReason) {
            "Expected ${reason.name}/${xmlReason?.name ?: "none"}, " +
                "observed ${failure.reason.name}/${failure.xmlReason?.name ?: "none"}"
        }
    }
}

private suspend fun checkCancelledCall(sample: BpeCase, signed: String, key: SigningFixture) {
    val outcome = CompletableDeferred<Boolean>()
    coroutineScope {
        val attempt =
            launch(start = CoroutineStart.UNDISPATCHED) {
                currentCoroutineContext().cancel()
                Bpe100FiscalSignatures()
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
