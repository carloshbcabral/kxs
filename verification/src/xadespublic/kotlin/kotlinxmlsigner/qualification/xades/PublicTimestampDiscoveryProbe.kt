package kotlinxmlsigner.qualification.xades

import java.nio.file.Files
import java.nio.file.Paths
import java.security.KeyFactory
import java.security.PublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureIdPolicy
import kotlinxmlsigner.XmlSignatureRejected
import kotlinxmlsigner.XmlSignatureRejection
import kotlinxmlsigner.XmlSignatureTimestampInput
import kotlinxmlsigner.XmlSignatureTimestampVerification
import kotlinxmlsigner.XmlSignatureVerifier

internal fun main(arguments: Array<String>): Unit = runBlocking {
    require(arguments.size == DISCOVERY_FIXTURE_COUNT)
    fun bytes(index: Int): ByteArray = Files.readAllBytes(Paths.get(arguments[index]))
    fun key(index: Int): PublicKey =
        KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(bytes(index)))

    val verifier = XmlSignatureVerifier()
    val policy = XmlSignatureIdPolicy(listOf(XmlExpandedName(namespaceUri = "", localName = "Id")))
    val payload =
        XmlPayloadRequirement(
            XmlElementLocation(
                elementPath = listOf(0),
                expectedName = XmlExpandedName(namespaceUri = NAMESPACE, localName = "Payload"),
                expectedParentName =
                    XmlExpandedName(namespaceUri = NAMESPACE, localName = "Envelope"),
            ),
        )
    suspend fun verify(xml: String, key: PublicKey): XmlSignatureTimestampVerification =
        verifier.verifyWithTimestampInputs(
            xml = xml,
            key = key,
            requiredPayload = payload,
            idPolicy = policy,
        )

    val signed = bytes(0).decodeToString()
    val signer = key(1)
    val alternate = key(5)
    val input = requireAdmitted(verify(signed, signer)).single()
    val canonical = bytes(2)
    val token = bytes(3)
    check(input.copyCanonicalInput().contentEquals(canonical))
    System.out.println("STAMP_CANONICAL_BYTES_MATCH_INDEPENDENT_ORACLE")
    check(input.copyTokens().single().contentEquals(token))
    System.out.println("STAMP_TOKEN_MATCHES_UNSIGNED_PROPERTY")

    input.copyCanonicalInput().fill(0)
    input.copyTokens().single().fill(0)
    check(input.copyCanonicalInput().contentEquals(canonical))
    check(input.copyTokens().single().contentEquals(token))
    System.out.println("STAMP_BYTE_GETTERS_ARE_DETACHED")

    check(
        requireAdmitted(verify(bytes(UNSIGNED_TIMESTAMP_FIXTURE).decodeToString(), alternate))
            .isEmpty(),
    )
    System.out.println("STAMP_ABSENCE_HAS_ADMITTED_PAYLOAD")

    val wrong = verify(signed, alternate)
    val checked = wrong.verification as XmlSignatureChecked
    check(checked.signature == XmlSignatureCheckState.INVALID)
    check(checked.payload == null && wrong.timestampInputs.isEmpty())
    System.out.println("WRONG_KEY_DENIES_STAMP_EXTRACTION")

    val value = Base64.getEncoder().encodeToString(token)
    check(signed.contains(value))
    val malformed = verify(signed.replace(oldValue = value, newValue = "!"), signer)
    val rejected =
        (malformed.verification as XmlSignatureRejected).failure as XmlSignatureFailure.Signature
    check(rejected.reason == XmlSignatureRejection.MALFORMED_VALUE)
    check(malformed.timestampInputs.isEmpty())
    System.out.println("MALFORMED_STAMP_TOKEN_IS_REJECTED")
}

private fun requireAdmitted(
    result: XmlSignatureTimestampVerification,
): List<XmlSignatureTimestampInput> {
    val verification = result.verification as XmlSignatureChecked
    check(verification.integrity == XmlSignatureCheckState.VALID && verification.payload != null)
    return result.timestampInputs
}

private const val NAMESPACE = "urn:kotlinxmlsigner:synthetic:xades"

private const val DISCOVERY_FIXTURE_COUNT = 6
private const val UNSIGNED_TIMESTAMP_FIXTURE = 4
