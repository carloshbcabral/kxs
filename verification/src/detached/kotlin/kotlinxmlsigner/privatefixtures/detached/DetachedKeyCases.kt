package kotlinxmlsigner.privatefixtures.detached

import kotlinxmlsigner.XmlDetachedSignatureOptions
import kotlinxmlsigner.XmlSignatureAlgorithm

internal class DetachedKeyCases(private val fixture: DetachedFixture) {
    suspend fun wrongCreationKeys(): Unit {
        val content = fixture.content(DetachedBody.ALL256)
        val rsa = fixture.keys(DETACHED_RSA_ROLE)
        val rsaOther = fixture.keys("RSA_2048_02")
        val wrongRsa =
            fixture.creator.createDetached(
                content = content,
                privateKey = rsaOther.private,
                publicKey = rsa.public,
                options = XmlDetachedSignatureOptions(referenceUri = DETACHED_URI),
            )
        val rsaCode = detachedCreationFailure(wrongRsa)
        check(rsaCode == PROCESSING)
        fixture.done(number = 178, observation = rsaCode)
        val ec = fixture.keys("EC_256_01")
        val ecOther = fixture.keys("EC_256_02")
        val wrongEc =
            fixture.creator.createDetached(
                content = content,
                privateKey = ecOther.private,
                publicKey = ec.public,
                options =
                    XmlDetachedSignatureOptions(
                        referenceUri = DETACHED_URI,
                        signatureAlgorithm = XmlSignatureAlgorithm.ECDSA_SHA256,
                    ),
            )
        val ecCode = detachedCreationFailure(wrongEc)
        check(ecCode == PROCESSING)
        fixture.done(number = 179, observation = ecCode)
        val family = WrongFamilyDetachedKey()
        val wrongFamily =
            fixture.creator.createDetached(
                content = content,
                privateKey = family,
                publicKey = rsa.public,
                options = XmlDetachedSignatureOptions(referenceUri = DETACHED_URI),
            )
        val familyCode = detachedCreationFailure(wrongFamily)
        check(
            familyCode == "SIGNATURE.KEY_TYPE" &&
                family.algorithmReads.get() > 0 &&
                family.exportReads.get() == 0,
        )
        fixture.done(number = 180, observation = familyCode)
    }

    suspend fun wrongVerificationKey(): Unit {
        val original = fixture.originals[DetachedBody.ALL256.ordinal]
        val probe =
            fixture.verify(
                xml = original.xml,
                key = fixture.keys("RSA_2048_02").public,
                content = original.content,
            )
        detachedInvalid(probe = probe, signatureIsValid = false)
        fixture.done(
            number = 189,
            observation = "WRONG_PUBLIC_KEY_NO_RESOURCE_ACQUISITION",
            probes = listOf(probe),
        )
    }

    private companion object {
        const val PROCESSING: String = "SIGNATURE.SIGNATURE_PROCESSING_FAILURE"
    }
}
