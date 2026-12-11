package kotlinxmlsigner.qualification.esocial

import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.XmlCreatedSignature
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlPayloadElement
import kotlinxmlsigner.XmlSignatureCreator
import kotlinxmlsigner.fiscal.EsocialS1000Exception
import kotlinxmlsigner.fiscal.EsocialS1000Rejection
import kotlinxmlsigner.fiscal.EsocialS1000Signatures

private const val NUMERIC_ID = "ID1999999990000002026112812000000001"
private const val ALPHA_ID = "ID1TESTONLY0000002026112812000000001"
private const val INCLUSION = "inclusao"
private const val SIGNER = "signer"
private const val ARGUMENT_COUNT = 4

private data class Credentials(val privateKey: PrivateKey, val certificate: X509Certificate) {
    val der: ByteArray = certificate.encoded
}

private data class Sample(val name: String, val id: String, val xml: String)

/** Exercises the published event API with the paired synthetic XML inputs. */
public fun main(args: Array<String>): Unit = runBlocking {
    check(args.size == ARGUMENT_COUNT)
    val store = loadStore(Path.of(args[2]))
    val signer = readCredentials(store, SIGNER)
    val unrelated = store.getCertificate("other").encoded
    val samples =
        listOf(
            Sample(name = "numeric", id = NUMERIC_ID, xml = Files.readString(Path.of(args[0]))),
            Sample(name = "alphanumeric", id = ALPHA_ID, xml = Files.readString(Path.of(args[1]))),
        )
    val output = Path.of(args[3])
    Files.write(output.resolve("signer.der"), signer.der)
    for (sample in samples) {
        val contract = Conformance(sample, signer, unrelated)
        val signed = contract.signAndCheck()
        contract.checkOrdinaryRejections(signed)
        contract.checkLimits(signed)
        Files.writeString(output.resolve("${sample.name}-signed.xml"), signed)
    }
    val generic =
        XmlSignatureCreator()
            .createEnveloped(
                xml = samples.first().xml,
                privateKey = signer.privateKey,
                publicKey = signer.certificate.publicKey,
            )
    check(
        generic is XmlCreatedSignature &&
            "kxsds:Signature" in generic.xml &&
            "KeyInfo" !in generic.xml,
    )
    System.out.println("PASS generic enveloped wire")
}

private fun loadStore(path: Path): KeyStore {
    val password = checkNotNull(System.getenv("KXS_ESOCIAL_SYNTHETIC_PASSWORD")).toCharArray()
    return try {
        Files.newInputStream(path).use { stream ->
            KeyStore.getInstance("PKCS12").apply { load(stream, password) }
        }
    } finally {
        password.fill(' ')
    }
}

private fun readCredentials(store: KeyStore, alias: String): Credentials {
    val password = checkNotNull(System.getenv("KXS_ESOCIAL_SYNTHETIC_PASSWORD")).toCharArray()
    return try {
        Credentials(
            privateKey = store.getKey(alias, password) as PrivateKey,
            certificate = store.getCertificate(alias) as X509Certificate,
        )
    } finally {
        password.fill(' ')
    }
}

private class Conformance(
    private val sample: Sample,
    private val signer: Credentials,
    private val other: ByteArray,
) {
    private val api = EsocialS1000Signatures()

    suspend fun signAndCheck(): String {
        val signed = sign(sample.xml)
        val verified =
            api.verifyIntegrity(signed, expectedEventId = sample.id, certificate = signer.der)
        check(verified.xml == signed && verified.eventId == sample.id)
        val root = verified.payload.root
        check(root.name.localName == "eSocial")
        check(root.observedLocation.elementPath.isEmpty())
        check(
            root.content().filterIsInstance<XmlPayloadElement>().map {
                it.name.localName
            } == listOf("evtInfoEmpregador"),
        )
        pass("whole-event")
        verifyWithIndependentDom(
            unsigned = sample.xml,
            signed = signed,
            expectedId = sample.id,
            certificate = signer.certificate,
        )
        pass("independent-dom")
        return signed
    }

    suspend fun checkOrdinaryRejections(signed: String) {
        checkReject("unrelated-pin", EsocialS1000Rejection.CERTIFICATE_MISMATCH) {
            api.verifyIntegrity(signed, expectedEventId = sample.id, certificate = other)
        }
        checkReject("different-id", EsocialS1000Rejection.INVALID_EVENT) {
            val alternate = if (sample.id == ALPHA_ID) NUMERIC_ID else ALPHA_ID
            api.verifyIntegrity(signed, expectedEventId = alternate, certificate = signer.der)
        }
        checkReject("government-origin", EsocialS1000Rejection.INVALID_EVENT) {
            sign(
                sample.xml.replaceFirst(
                    oldValue = "<procEmi>1</procEmi>",
                    newValue = "<procEmi>3</procEmi>",
                ),
            )
        }
        checkReject("other-operation", EsocialS1000Rejection.INVALID_EVENT) {
            sign(sample.xml.replace(oldValue = INCLUSION, newValue = "alteracao"))
        }
        checkReject("fragment-reference", EsocialS1000Rejection.SIGNATURE_LAYOUT) {
            val changed =
                signed.replaceFirst(
                    oldValue = """<Reference URI="">""",
                    newValue = """<Reference URI="#${sample.id}">""",
                )
            check(changed != signed)
            api.verifyIntegrity(changed, expectedEventId = sample.id, certificate = signer.der)
        }
        checkReject("changed-event-data", EsocialS1000Rejection.INTEGRITY) {
            val changed = signed.replaceFirst(oldValue = "2026-11", newValue = "2026-10")
            check(changed != signed)
            api.verifyIntegrity(changed, expectedEventId = sample.id, certificate = signer.der)
        }
        checkReject("already-signed", EsocialS1000Rejection.SIGNATURE_LAYOUT) { sign(signed) }
    }

    suspend fun checkLimits(signed: String) {
        val bytes = signed.encodeToByteArray().size
        val exact = EsocialS1000Signatures(XmlLimits(maxInputBytes = bytes))
        check(
            exact
                .verifyIntegrity(signed, expectedEventId = sample.id, certificate = signer.der)
                .xml == signed,
        )
        pass("exact-input-limit")
        val short = EsocialS1000Signatures(XmlLimits(maxInputBytes = bytes - 1))
        checkReject("short-input-limit", EsocialS1000Rejection.XML) {
            short.verifyIntegrity(signed, expectedEventId = sample.id, certificate = signer.der)
        }
        val exactOutput = EsocialS1000Signatures(XmlLimits(maxOutputBytes = bytes))
        check(sign(sample.xml, exactOutput) == signed)
        pass("exact-output-limit")
        val shortOutput = EsocialS1000Signatures(XmlLimits(maxOutputBytes = bytes - 1))
        checkReject("short-output-limit", EsocialS1000Rejection.OUTPUT_LIMIT) {
            sign(sample.xml, shortOutput)
        }
    }

    private suspend fun sign(xml: String, service: EsocialS1000Signatures = api): String =
        service.sign(
            xml = xml,
            expectedEventId = sample.id,
            privateKey = signer.privateKey,
            publicKey = signer.certificate.publicKey,
            certificate = signer.der,
        )

    private suspend fun checkReject(
        label: String,
        expected: EsocialS1000Rejection,
        action: suspend () -> Any,
    ) {
        try {
            action()
            error("Expected ${expected.name} for $label")
        } catch (failure: EsocialS1000Exception) {
            check(failure.reason == expected) {
                "$label: expected $expected, observed ${failure.reason}"
            }
            pass(label)
        }
    }

    private fun pass(label: String) {
        System.out.println("PASS ${sample.name} $label")
    }
}
