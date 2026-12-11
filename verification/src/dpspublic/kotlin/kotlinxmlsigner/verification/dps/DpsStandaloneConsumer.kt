package kotlinxmlsigner.verification.dps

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
import kotlinxmlsigner.fiscal.NfseDps101FiscalSignatures
import kotlinxmlsigner.fiscal.NfseDpsFiscalException
import kotlinxmlsigner.fiscal.NfseDpsFiscalRejection
import kotlinxmlsigner.fiscal.NfseDpsVerifiedXml

private const val CPF_ID = "DPS999999910000000000000100007000000000000023"
private const val CNPJ_ID = "DPS999999920000000000000100007000000000000023"
private const val PASSWORD_ENV = "KXS_DPS_CONFORMANCE_PASSWORD"

internal object DpsStandaloneConsumer {
    @JvmStatic
    fun main(args: Array<String>): Unit = runBlocking {
        val paths = args.map(Path::of).iterator()
        val cpf =
            DpsCase(
                name = "cpf",
                dpsId = CPF_ID,
                unsignedXml = Files.readString(paths.next()),
            )
        val cnpj =
            DpsCase(
                name = "cnpj",
                dpsId = CNPJ_ID,
                unsignedXml = Files.readString(paths.next()),
            )
        val keys = readFixtureKeys(paths.next())
        val output = paths.next()
        require(!paths.hasNext())

        val cases = listOf(cpf to cnpj.dpsId, cnpj to cpf.dpsId)
        for ((sample, otherDpsId) in cases) {
            val signed = checkOrdinary(sample, keys.signer, output)
            checkIdentityControls(
                sample = sample,
                signed = signed,
                keys = keys,
                otherDpsId = otherDpsId,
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

private data class DpsCase(val name: String, val dpsId: String, val unsignedXml: String)

private class SigningFixture(private val privateKey: PrivateKey, val certificate: X509Certificate) {
    suspend fun sign(service: NfseDps101FiscalSignatures, sample: DpsCase): String =
        service.sign(
            xml = sample.unsignedXml,
            expectedDpsId = sample.dpsId,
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
    sample: DpsCase,
    credential: SigningFixture,
    output: Path,
): String {
    val service = NfseDps101FiscalSignatures()
    val signed = credential.sign(service, sample)
    val verified =
        service.verifyIntegrity(
            xml = signed,
            expectedDpsId = sample.dpsId,
            certificate = credential.certificate.encoded,
        )
    checkVerified(verified, signed, sample)
    System.out.println(
        "PASS ${sample.name} pinned signature identifies the exact information element",
    )
    verifyDpsIndependent(
        unsigned = sample.unsignedXml,
        signed = signed,
        dpsId = sample.dpsId,
        certificate = credential.certificate,
    )
    System.out.println(
        "PASS ${sample.name} DOM verifier accepts the signature and unchanged information",
    )
    Files.writeString(output.resolve("${sample.name}-signed.xml"), signed)
    return signed
}

private fun checkVerified(verified: NfseDpsVerifiedXml, signed: String, sample: DpsCase) {
    check(verified.xml == signed)
    val target = verified.target
    check(target.referenceUri == "#${sample.dpsId}")
    check(target.location.elementPath == listOf(0))
    check(target.location.expectedName == dpsInformationName)
    check(target.location.expectedParentName == dpsRootName)
}

private suspend fun checkIdentityControls(
    sample: DpsCase,
    signed: String,
    keys: FixtureKeys,
    otherDpsId: String,
) {
    val service = NfseDps101FiscalSignatures()
    val certificate = keys.signer.certificate.encoded
    expectRejection(NfseDpsFiscalRejection.INVALID_IDENTITY) {
        service.verifyIntegrity(
            xml = signed,
            expectedDpsId = otherDpsId,
            certificate = certificate,
        )
    }
    System.out.println("PASS ${sample.name} different valid DPS Id rejected")

    val older =
        sample.unsignedXml.replaceFirst(
            oldValue = """versao="1.01"""",
            newValue = """versao="2.00"""",
        )
    check(older != sample.unsignedXml)
    expectRejection(NfseDpsFiscalRejection.INVALID_IDENTITY) {
        keys.signer.sign(service, sample.copy(unsignedXml = older))
    }
    System.out.println("PASS ${sample.name} another DPS version rejected")

    val incomplete = sample.unsignedXml.trimEnd().removeSuffix("</DPS>")
    check(incomplete != sample.unsignedXml)
    expectRejection(NfseDpsFiscalRejection.XML, XmlRejection.MALFORMED_XML) {
        keys.signer.sign(service, sample.copy(unsignedXml = incomplete))
    }
    System.out.println("PASS ${sample.name} incomplete XML rejected")

    expectRejection(NfseDpsFiscalRejection.CERTIFICATE_MISMATCH) {
        service.verifyIntegrity(
            xml = signed,
            expectedDpsId = sample.dpsId,
            certificate = keys.other.encoded,
        )
    }
    System.out.println("PASS ${sample.name} different certificate pin rejected")
}

private suspend fun checkUnsupportedForms(sample: DpsCase, signed: String, key: SigningFixture) {
    val service = NfseDps101FiscalSignatures()
    val outsideScope =
        listOf(
            "third-party issuer" to ("<tpEmit>1</tpEmit>" to "<tpEmit>2</tpEmit>"),
            "different municipality" to
                ("<cLocEmi>9999999</cLocEmi>" to "<cLocEmi>9999998</cLocEmi>"),
            "substitution" to ("</infDPS>" to "<subst/></infDPS>"),
        )
    for ((label, replacement) in outsideScope) {
        val xml =
            sample.unsignedXml.replaceFirst(
                oldValue = replacement.first,
                newValue = replacement.second,
            )
        check(xml != sample.unsignedXml)
        expectRejection(NfseDpsFiscalRejection.INVALID_IDENTITY) {
            key.sign(service, sample.copy(unsignedXml = xml))
        }
        System.out.println("PASS ${sample.name} $label rejected")
    }
    expectRejection(NfseDpsFiscalRejection.SIGNATURE_LAYOUT) {
        key.sign(service, sample.copy(unsignedXml = signed))
    }
    System.out.println("PASS ${sample.name} already signed input rejected")
}

private suspend fun checkByteBudgets(sample: DpsCase, signed: String, key: SigningFixture) {
    val bytes = signed.encodeToByteArray().size
    val bounded = NfseDps101FiscalSignatures(XmlLimits(maxInputBytes = bytes))
    checkVerified(
        bounded.verifyIntegrity(
            xml = signed,
            expectedDpsId = sample.dpsId,
            certificate = key.certificate.encoded,
        ),
        signed,
        sample,
    )
    System.out.println("PASS ${sample.name} exact signed input budget accepted")

    val insufficient = NfseDps101FiscalSignatures(XmlLimits(maxInputBytes = bytes - 1))
    expectRejection(NfseDpsFiscalRejection.XML, XmlRejection.INPUT_LIMIT) {
        insufficient.verifyIntegrity(
            xml = signed,
            expectedDpsId = sample.dpsId,
            certificate = key.certificate.encoded,
        )
    }
    System.out.println("PASS ${sample.name} one fewer input byte rejected")

    val noOutput = NfseDps101FiscalSignatures(XmlLimits(maxOutputBytes = 0))
    expectRejection(NfseDpsFiscalRejection.OUTPUT_LIMIT) { key.sign(noOutput, sample) }
    System.out.println("PASS ${sample.name} zero sign output budget rejected")
}

private suspend fun checkOutputBudgets(sample: DpsCase, signed: String, key: SigningFixture) {
    val signatureBytes = signed.encodeToByteArray().size
    val exact = NfseDps101FiscalSignatures(XmlLimits(maxOutputBytes = signatureBytes))
    check(key.sign(exact, sample) == signed)
    System.out.println("PASS ${sample.name} exact sign output budget accepted")

    val insufficient = NfseDps101FiscalSignatures(XmlLimits(maxOutputBytes = signatureBytes - 1))
    expectRejection(NfseDpsFiscalRejection.OUTPUT_LIMIT) { key.sign(insufficient, sample) }
    System.out.println("PASS ${sample.name} one fewer output byte rejected")
}

private suspend fun expectRejection(
    reason: NfseDpsFiscalRejection,
    xmlReason: XmlRejection? = null,
    operation: suspend () -> Any,
) {
    try {
        operation()
        error("Expected a typed DPS rejection: ${reason.name}")
    } catch (failure: NfseDpsFiscalException) {
        check(failure.reason == reason && failure.xmlReason == xmlReason) {
            "Expected ${reason.name}/${xmlReason?.name ?: "none"}, " +
                "observed ${failure.reason.name}/${failure.xmlReason?.name ?: "none"}"
        }
    }
}

private suspend fun checkCancelledCall(sample: DpsCase, signed: String, key: SigningFixture) {
    val outcome = CompletableDeferred<Boolean>()
    coroutineScope {
        val attempt =
            launch(start = CoroutineStart.UNDISPATCHED) {
                currentCoroutineContext().cancel()
                NfseDps101FiscalSignatures()
                    .verifyIntegrity(
                        xml = signed,
                        expectedDpsId = sample.dpsId,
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
