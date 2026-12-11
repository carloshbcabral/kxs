package kotlinxmlsigner.privatefixtures.enveloping

import java.security.PublicKey
import kotlinxmlsigner.XmlSignatureCheckState

/** Twenty actual originals and forty actual public-verifier tamper observations. */
internal class EnvelopingPositiveCases(private val fixture: EnvelopingFixture) {
    suspend fun run(): Unit {
        var ordinal = 0
        for (recipe in envelopingRecipes()) {
            val key = fixture.keys(recipe.key)
            for (name in listOf("a", "b")) {
                val created = fixture.create(key, fixture.xml(name), recipe.algorithm)
                val id = "EE" + (++ordinal).toString().padStart(ENVELOPING_CASE_ID_WIDTH, '0')
                fixture.valid(fixture.verify(created.xml, key.public, name))
                fixture.capture(id, created.xml, key.public)
                fixture.record(id, "ORIGINAL_VALID")
                payloadTamper(
                    xml = created.xml,
                    key = key.public,
                    name = name,
                    ordinal = ordinal + ORIGINALS,
                )
                signedInfoTamper(
                    xml = created.xml,
                    key = key.public,
                    name = name,
                    ordinal = ordinal + ORIGINALS * SIGNED_INFO_GROUP,
                )
            }
        }
        check(ordinal == ORIGINALS)
    }

    private suspend fun payloadTamper(
        xml: String,
        key: PublicKey,
        name: String,
        ordinal: Int,
    ): Unit {
        val modified = xml.replace(oldValue = "payload-value", newValue = "tampered-value")
        check(modified != xml)
        val result = fixture.verify(modified, key, name)
        check(result.signature == XmlSignatureCheckState.VALID)
        check(result.integrity == XmlSignatureCheckState.INVALID && result.payload == null)
        check(result.references.single().state == XmlSignatureCheckState.INVALID)
        fixture.record(
            "EE" + ordinal.toString().padStart(ENVELOPING_CASE_ID_WIDTH, '0'),
            "PAYLOAD_DIGEST_INVALID",
        )
    }

    private suspend fun signedInfoTamper(
        xml: String,
        key: PublicKey,
        name: String,
        ordinal: Int,
    ): Unit {
        val modified =
            xml.replace(
                oldValue = "<kxsds:SignedInfo>",
                newValue = """<kxsds:SignedInfo Id="modified-signedinfo">""",
            )
        check(modified != xml)
        val result = fixture.verify(modified, key, name)
        check(result.signature == XmlSignatureCheckState.INVALID)
        check(result.integrity == XmlSignatureCheckState.INVALID && result.payload == null)
        check(result.references.single().state == XmlSignatureCheckState.NOT_EVALUATED)
        fixture.record(
            "EE" + ordinal.toString().padStart(ENVELOPING_CASE_ID_WIDTH, '0'),
            "SIGNED_INFO_SIGNATURE_INVALID",
        )
    }

    private companion object {
        const val ORIGINALS: Int = 20
        const val SIGNED_INFO_GROUP: Int = 2
    }
}
