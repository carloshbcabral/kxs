package kotlinxmlsigner.qualification.reinf

import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.fiscal.EfdReinfR1000Exception
import kotlinxmlsigner.fiscal.EfdReinfR1000Rejection
import kotlinxmlsigner.fiscal.EfdReinfR1000Signatures

private const val PASSWORD_VARIABLE = "KXS_REINF_SYNTHETIC_PASSWORD"
private const val ORIGINAL_BASE = "REINFDEV"
private const val ORIGINAL_ID = "ID1000000REINFDEV2026112909000000001"
private const val ID_SUFFIX = "2026112909000000001"
private const val REGISTRATION_WIDTH = 14
private const val ARGUMENT_COUNT = 3

internal fun main(arguments: Array<String>): Unit = runBlocking {
    require(arguments.size == ARGUMENT_COUNT)
    val original = Files.readString(Path.of(arguments[0]))
    val store = loadKeys(Path.of(arguments[1]))
    val output = Path.of(arguments[2])
    val signer = loadIdentity(store, "signer")
    val unrelated = loadIdentity(store, "other")
    val fixtures = profileFixtures(original)
    val profile = EfdReinfR1000Signatures()
    for (fixture in fixtures) {
        val signed = observeInclusion(profile, fixture, signer)
        Files.writeString(output.resolve(fixture.label + "-signed.xml"), signed)
    }
    Files.write(output.resolve("signer.der"), signer.certificate.encoded)
    observeRejections(fixtures.first(), signer, unrelated)
    observeBounds(fixtures.first(), signer)
}

private fun profileFixtures(original: String): List<Fixture> {
    check(original.contains("id=\"$ORIGINAL_ID\""))
    val cnpj = "REINFDEV000100"
    val cpf = "00000000000"
    return listOf(
        Fixture(label = "left", xml = original, id = ORIGINAL_ID),
        withRegistration(
            source = original,
            label = "right",
            type = "1",
            registration = ORIGINAL_BASE,
            id = "ID1REINFDEV000000$ID_SUFFIX",
        ),
        withRegistration(
            source = original,
            label = "cnpj",
            type = "1",
            registration = cnpj,
            id = "ID1$cnpj$ID_SUFFIX",
        ),
        withRegistration(
            source = original,
            label = "cpf",
            type = "2",
            registration = cpf,
            id = "ID2" + cpf.padStart(REGISTRATION_WIDTH, '0') + ID_SUFFIX,
        ),
    )
}

private fun withRegistration(
    source: String,
    label: String,
    type: String,
    registration: String,
    id: String,
): Fixture =
    Fixture(
        label,
        source
            .replace(oldValue = "id=\"$ORIGINAL_ID\"", newValue = "id=\"$id\"")
            .replace(
                oldValue = "<tpInsc>1</tpInsc><nrInsc>$ORIGINAL_BASE</nrInsc>",
                newValue = "<tpInsc>$type</tpInsc><nrInsc>$registration</nrInsc>",
            ),
        id,
    )

private suspend fun observeInclusion(
    profile: EfdReinfR1000Signatures,
    fixture: Fixture,
    signer: Identity,
): String {
    val signed = profile.signWith(fixture, signer)
    val verified =
        profile.verifyIntegrity(
            xml = signed,
            expectedEventId = fixture.id,
            certificate = signer.certificate.encoded,
        )
    check(verified.xml == signed && verified.eventId == fixture.id)
    check(signed.startsWith("""<?xml version="1.0" encoding="UTF-8"?>"""))
    System.out.println("PASS " + fixture.label + " whole-event")
    verifyWithIndependentDom(
        unsigned = fixture.xml,
        signed = signed,
        expectedId = fixture.id,
        certificate = signer.certificate,
    )
    System.out.println("PASS " + fixture.label + " independent-dom")
    return signed
}

private suspend fun observeRejections(fixture: Fixture, signer: Identity, unrelated: Identity) {
    val profile = EfdReinfR1000Signatures()
    val signed = profile.signWith(fixture, signer)
    expectRejected("unrelated-pin", EfdReinfR1000Rejection.CERTIFICATE_MISMATCH) {
        profile.verifyIntegrity(
            xml = signed,
            expectedEventId = fixture.id,
            certificate = unrelated.certificate.encoded,
        )
    }
    expectRejected("different-event-id", EfdReinfR1000Rejection.INVALID_EVENT) {
        profile.verifyIntegrity(
            xml = signed,
            expectedEventId = fixture.id.dropLast(1) + "2",
            certificate = signer.certificate.encoded,
        )
    }
    observeInvalidEvents(profile, fixture, signer)
    expectRejected("already-signed", EfdReinfR1000Rejection.SIGNATURE_LAYOUT) {
        profile.signWith(fixture.copy(xml = signed), signer)
    }
    expectRejected("fragment-reference", EfdReinfR1000Rejection.SIGNATURE_LAYOUT) {
        val fragment =
            signed.replace(oldValue = "URI=\"\"", newValue = "URI=\"#" + fixture.id + "\"")
        check(fragment != signed)
        profile.verifyIntegrity(
            xml = fragment,
            expectedEventId = fixture.id,
            certificate = signer.certificate.encoded,
        )
    }
    expectRejected("mismatched-signing-key", EfdReinfR1000Rejection.KEY) {
        profile.sign(
            xml = fixture.xml,
            expectedEventId = fixture.id,
            privateKey = unrelated.key,
            publicKey = unrelated.certificate.publicKey,
            certificate = signer.certificate.encoded,
        )
    }
}

private suspend fun observeInvalidEvents(
    profile: EfdReinfR1000Signatures,
    fixture: Fixture,
    signer: Identity,
) {
    expectRejected("wrong-id-case", EfdReinfR1000Rejection.INVALID_EVENT) {
        profile.signWith(
            fixture.copy(xml = fixture.xml.replace(oldValue = " id=", newValue = " Id=")),
            signer,
        )
    }
    expectRejected("different-registration", EfdReinfR1000Rejection.INVALID_EVENT) {
        profile.signWith(
            fixture.copy(
                xml = fixture.xml.replace(oldValue = ">REINFDEV<", newValue = ">OTHERDEV<"),
            ),
            signer,
        )
    }
    expectRejected("wrong-layout-version", EfdReinfR1000Rejection.INVALID_EVENT) {
        profile.signWith(
            fixture.copy(xml = fixture.xml.replace(oldValue = "v2_01_02", newValue = "v2_01_01")),
            signer,
        )
    }
    expectRejected("other-operation", EfdReinfR1000Rejection.INVALID_EVENT) {
        profile.signWith(
            fixture.copy(xml = fixture.xml.replace(oldValue = "inclusao", newValue = "alteracao")),
            signer,
        )
    }
}

private suspend fun observeBounds(fixture: Fixture, signer: Identity) {
    val input = fixture.xml.encodeToByteArray().size
    val baseline = EfdReinfR1000Signatures().signWith(fixture, signer)
    val output = baseline.encodeToByteArray().size
    val exact = EfdReinfR1000Signatures(XmlLimits(maxInputBytes = input, maxOutputBytes = output))
    check(exact.signWith(fixture, signer) == baseline)
    System.out.println("PASS exact-input-output-limit")
    val shortInput = EfdReinfR1000Signatures(XmlLimits(maxInputBytes = input - 1))
    expectRejected("short-input-limit", EfdReinfR1000Rejection.XML) {
        shortInput.signWith(fixture, signer)
    }
    val shortOutput = EfdReinfR1000Signatures(XmlLimits(maxOutputBytes = output - 1))
    expectRejected("short-output-limit", EfdReinfR1000Rejection.OUTPUT_LIMIT) {
        shortOutput.signWith(fixture, signer)
    }
}

private suspend fun EfdReinfR1000Signatures.signWith(fixture: Fixture, identity: Identity): String =
    sign(
        xml = fixture.xml,
        expectedEventId = fixture.id,
        privateKey = identity.key,
        publicKey = identity.certificate.publicKey,
        certificate = identity.certificate.encoded,
    )

private inline fun expectRejected(
    label: String,
    expected: EfdReinfR1000Rejection,
    operation: () -> Unit,
) {
    try {
        operation()
        error("Expected $expected: $label")
    } catch (failure: EfdReinfR1000Exception) {
        check(failure.reason == expected) {
            "$label: expected $expected, received " + failure.reason
        }
        System.out.println("PASS $label")
    }
}

private data class Fixture(val label: String, val xml: String, val id: String)

private data class Identity(val key: PrivateKey, val certificate: X509Certificate)

private fun loadKeys(path: Path): KeyStore =
    KeyStore.getInstance("PKCS12").apply {
        val password = checkNotNull(System.getenv(PASSWORD_VARIABLE)).toCharArray()
        try {
            Files.newInputStream(path).use { load(it, password) }
        } finally {
            password.fill('\u0000')
        }
    }

private fun loadIdentity(store: KeyStore, alias: String): Identity {
    val password = checkNotNull(System.getenv(PASSWORD_VARIABLE)).toCharArray()
    return try {
        Identity(
            store.getKey(alias, password) as PrivateKey,
            store.getCertificate(alias) as X509Certificate,
        )
    } finally {
        password.fill('\u0000')
    }
}
