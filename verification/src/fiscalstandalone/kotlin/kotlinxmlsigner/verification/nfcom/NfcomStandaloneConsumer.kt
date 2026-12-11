package kotlinxmlsigner.verification.nfcom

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
import kotlinxmlsigner.fiscal.Nfcom100FiscalSignatures
import kotlinxmlsigner.fiscal.NfcomFiscalException
import kotlinxmlsigner.fiscal.NfcomFiscalRejection
import kotlinxmlsigner.fiscal.NfcomVerifiedXml

private const val NUMERIC_KEY = "35261099999999888893620070000000421012345679"
private const val ALPHANUMERIC_KEY = "352610ALPHATEST00010620070000000421012345670"
private const val PASSWORD_ENV = "KXS_NFCOM_CONFORMANCE_PASSWORD"

internal object NfcomStandaloneConsumer {
    @JvmStatic
    fun main(args: Array<String>): Unit = runBlocking {
        val paths = args.map(Path::of).iterator()
        val numeric =
            NfcomCase(
                name = "numeric",
                accessKey = NUMERIC_KEY,
                unsignedXml = Files.readString(paths.next()),
            )
        val alphanumeric =
            NfcomCase(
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

private data class NfcomCase(val name: String, val accessKey: String, val unsignedXml: String)

private class SigningFixture(private val privateKey: PrivateKey, val certificate: X509Certificate) {
    suspend fun sign(service: Nfcom100FiscalSignatures, sample: NfcomCase): String =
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
    sample: NfcomCase,
    credential: SigningFixture,
    output: Path,
): String {
    val service = Nfcom100FiscalSignatures()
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
    verifyNfcomIndependent(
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

private fun checkVerified(verified: NfcomVerifiedXml, signed: String, sample: NfcomCase) {
    check(verified.xml == signed)
    val target = verified.target
    check(target.referenceUri == "#NFCom${sample.accessKey}")
    check(target.location.elementPath == listOf(0))
    check(target.location.expectedName == nfcomInformationName)
    check(target.location.expectedParentName == nfcomRootName)
}

private suspend fun checkIdentityControls(
    sample: NfcomCase,
    signed: String,
    keys: FixtureKeys,
    otherAccessKey: String,
) {
    val service = Nfcom100FiscalSignatures()
    val certificate = keys.signer.certificate.encoded
    expectRejection(NfcomFiscalRejection.INVALID_IDENTITY) {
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
    expectRejection(NfcomFiscalRejection.INVALID_IDENTITY) {
        keys.signer.sign(service, sample.copy(unsignedXml = older))
    }
    System.out.println("PASS ${sample.name} another NFCom version rejected")

    val incomplete = sample.unsignedXml.removeSuffix("</NFCom>")
    check(incomplete != sample.unsignedXml)
    expectRejection(NfcomFiscalRejection.XML, XmlRejection.MALFORMED_XML) {
        keys.signer.sign(service, sample.copy(unsignedXml = incomplete))
    }
    System.out.println("PASS ${sample.name} incomplete XML rejected")

    expectRejection(NfcomFiscalRejection.CERTIFICATE_MISMATCH) {
        service.verifyIntegrity(
            xml = signed,
            expectedAccessKey = sample.accessKey,
            certificate = keys.other.encoded,
        )
    }
    System.out.println("PASS ${sample.name} different certificate pin rejected")
}

private suspend fun checkUnsupportedForms(sample: NfcomCase, signed: String, key: SigningFixture) {
    val service = Nfcom100FiscalSignatures()
    val outsideScope =
        listOf(
            "contingency" to ("<tpEmis>1</tpEmis>" to "<tpEmis>2</tpEmis>"),
            "other authorizer site" to
                ("<nSiteAutoriz>0</nSiteAutoriz>" to "<nSiteAutoriz>1</nSiteAutoriz>"),
            "other purpose" to ("<finNFCom>0</finNFCom>" to "<finNFCom>1</finNFCom>"),
            "other billing type" to ("<tpFat>0</tpFat>" to "<tpFat>1</tpFat>"),
        )
    for ((label, replacement) in outsideScope) {
        val xml =
            sample.unsignedXml.replaceFirst(
                oldValue = replacement.first,
                newValue = replacement.second,
            )
        check(xml != sample.unsignedXml)
        expectRejection(NfcomFiscalRejection.INVALID_IDENTITY) {
            key.sign(service, sample.copy(unsignedXml = xml))
        }
        System.out.println("PASS ${sample.name} $label rejected")
    }
    expectRejection(NfcomFiscalRejection.SIGNATURE_LAYOUT) {
        key.sign(service, sample.copy(unsignedXml = signed))
    }
    System.out.println("PASS ${sample.name} already signed input rejected")
}

private suspend fun checkByteBudgets(sample: NfcomCase, signed: String, key: SigningFixture) {
    val bytes = signed.encodeToByteArray().size
    val bounded = Nfcom100FiscalSignatures(XmlLimits(maxInputBytes = bytes))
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

    val insufficient = Nfcom100FiscalSignatures(XmlLimits(maxInputBytes = bytes - 1))
    expectRejection(NfcomFiscalRejection.XML, XmlRejection.INPUT_LIMIT) {
        insufficient.verifyIntegrity(
            xml = signed,
            expectedAccessKey = sample.accessKey,
            certificate = key.certificate.encoded,
        )
    }
    System.out.println("PASS ${sample.name} one fewer input byte rejected")

    val noOutput = Nfcom100FiscalSignatures(XmlLimits(maxOutputBytes = 0))
    expectRejection(NfcomFiscalRejection.OUTPUT_LIMIT) { key.sign(noOutput, sample) }
    System.out.println("PASS ${sample.name} zero sign output budget rejected")
}

private suspend fun checkOutputBudgets(sample: NfcomCase, signed: String, key: SigningFixture) {
    val signatureBytes = signed.encodeToByteArray().size
    val exact = Nfcom100FiscalSignatures(XmlLimits(maxOutputBytes = signatureBytes))
    check(key.sign(exact, sample) == signed)
    System.out.println("PASS ${sample.name} exact sign output budget accepted")

    val insufficient = Nfcom100FiscalSignatures(XmlLimits(maxOutputBytes = signatureBytes - 1))
    expectRejection(NfcomFiscalRejection.OUTPUT_LIMIT) { key.sign(insufficient, sample) }
    System.out.println("PASS ${sample.name} one fewer output byte rejected")
}

private suspend fun expectRejection(
    reason: NfcomFiscalRejection,
    xmlReason: XmlRejection? = null,
    operation: suspend () -> Any,
) {
    try {
        operation()
        error("Expected a typed NFCom rejection: ${reason.name}")
    } catch (failure: NfcomFiscalException) {
        check(failure.reason == reason && failure.xmlReason == xmlReason) {
            "Expected ${reason.name}/${xmlReason?.name ?: "none"}, " +
                "observed ${failure.reason.name}/${failure.xmlReason?.name ?: "none"}"
        }
    }
}

private suspend fun checkCancelledCall(sample: NfcomCase, signed: String, key: SigningFixture) {
    val outcome = CompletableDeferred<Boolean>()
    coroutineScope {
        val attempt =
            launch(start = CoroutineStart.UNDISPATCHED) {
                currentCoroutineContext().cancel()
                Nfcom100FiscalSignatures()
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
