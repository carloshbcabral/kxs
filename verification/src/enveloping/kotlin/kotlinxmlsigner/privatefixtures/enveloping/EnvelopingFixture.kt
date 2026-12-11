package kotlinxmlsigner.privatefixtures.enveloping

import java.security.KeyPair
import java.security.PublicKey
import kotlinxmlsigner.XmlCreatedEnvelopingSignature
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlEnvelopingSignatureOptions
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlSignatureAlgorithm
import kotlinxmlsigner.XmlSignatureAssessmentState
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureCreation
import kotlinxmlsigner.XmlSignatureCreationRejected
import kotlinxmlsigner.XmlSignatureCreator
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureIdPolicy
import kotlinxmlsigner.XmlSignatureVerifier

internal const val ENVELOPING_DS: String = "http://www.w3.org/2000/09/xmldsig#"
internal const val OBJECT_ID: String = "enveloping-object"
internal const val ENVELOPING_CASE_ID_WIDTH: Int = 3
internal const val ENVELOPING_RSA_KEY_ROLE: String = "RSA_2048_01"
internal const val ENVELOPING_EMPTY_XML: String = "<r/>"
private const val P256_BITS: Int = 256
private const val P384_BITS: Int = 384
private const val P521_BITS: Int = 521

/** Keys and assets are supplied by the same fixture adapter on host and Android. */
internal class EnvelopingFixture(
    val keys: (String) -> KeyPair,
    val asset: (String) -> String,
    val record: (String, String) -> Unit,
    val capture: (String, String, PublicKey) -> Unit,
) {
    val policy: XmlSignatureIdPolicy =
        XmlSignatureIdPolicy(
            registrations = listOf(XmlExpandedName(namespaceUri = "", localName = "Id")),
        )
    val creator: XmlSignatureCreator = XmlSignatureCreator()
    val verifier: XmlSignatureVerifier = XmlSignatureVerifier()

    fun xml(fixture: String): String = asset("enveloping/$fixture.xml")

    suspend fun create(
        key: KeyPair,
        source: String,
        algorithm: XmlSignatureAlgorithm = XmlSignatureAlgorithm.RSA_SHA256,
    ): XmlCreatedEnvelopingSignature {
        val options = XmlEnvelopingSignatureOptions(OBJECT_ID, algorithm)
        val result =
            creator.createEnveloping(
                xml = source,
                privateKey = key.private,
                publicKey = key.public,
                options = options,
                idPolicy = policy,
            )
        check(result is XmlCreatedEnvelopingSignature)
        check(result.objectId == OBJECT_ID && result.options === options)
        check("<kxsds:SignatureMethod Algorithm=\"${algorithm.uri}\">" in result.xml)
        check("<kxsds:Reference URI=\"#$OBJECT_ID\">" in result.xml)
        return result
    }

    suspend fun verify(xml: String, key: PublicKey, fixture: String): XmlSignatureChecked {
        val result =
            verifier.verify(
                xml = xml,
                key = key,
                requiredPayload = requirement(fixture),
                idPolicy = policy,
            )
        check(result is XmlSignatureChecked)
        return result
    }

    fun valid(result: XmlSignatureChecked): Unit {
        check(result.signature == XmlSignatureCheckState.VALID)
        check(result.integrity == XmlSignatureCheckState.VALID)
        check(result.references.size == 1)
        check(result.references.single().state == XmlSignatureCheckState.VALID)
        checkNotNull(result.payload)
        check(result.assessments.signerTrust == XmlSignatureAssessmentState.NOT_ASSESSED)
        check(result.assessments.certificatePath == XmlSignatureAssessmentState.NOT_ASSESSED)
        check(result.assessments.revocation == XmlSignatureAssessmentState.NOT_ASSESSED)
        check(result.assessments.time == XmlSignatureAssessmentState.NOT_ASSESSED)
        check(result.assessments.profile == XmlSignatureAssessmentState.NOT_ASSESSED)
    }
}

internal fun requirement(fixture: String): XmlPayloadRequirement =
    XmlPayloadRequirement(
        location =
            XmlElementLocation(
                elementPath = listOf(2, 0),
                expectedName =
                    XmlExpandedName(
                        namespaceUri = "urn:enveloping:$fixture",
                        localName = "payload",
                    ),
                expectedParentName =
                    XmlExpandedName(namespaceUri = ENVELOPING_DS, localName = "Object"),
            ),
    )

internal fun rejection(result: XmlSignatureCreation): String {
    check(result is XmlSignatureCreationRejected)
    val failure = result.failure
    val reason =
        when (failure) {
            is XmlSignatureFailure.Xml -> failure.reason.name
            is XmlSignatureFailure.Reference -> failure.reason.name
            is XmlSignatureFailure.Signature -> failure.reason.name
            is XmlSignatureFailure.Receipt -> failure.reason.name
            is XmlSignatureFailure.Coverage -> failure.reason.name
        }
    return "${failure.domain.name}.$reason"
}

internal data class EnvelopingRecipe(
    val key: String,
    val algorithm: XmlSignatureAlgorithm,
)

internal fun envelopingRecipes(): List<EnvelopingRecipe> = buildList {
    add(EnvelopingRecipe(ENVELOPING_RSA_KEY_ROLE, XmlSignatureAlgorithm.RSA_SHA256))
    for (bits in listOf(P256_BITS, P384_BITS, P521_BITS)) {
        for (algorithm in
            listOf(
                XmlSignatureAlgorithm.ECDSA_SHA256,
                XmlSignatureAlgorithm.ECDSA_SHA384,
                XmlSignatureAlgorithm.ECDSA_SHA512,
            )) {
            add(EnvelopingRecipe("EC_${bits}_01", algorithm))
        }
    }
}
