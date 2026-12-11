package kotlinxmlsigner.qualification.xades.representation

import java.io.File
import java.security.KeyFactory
import java.security.PublicKey
import java.security.spec.X509EncodedKeySpec
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.XmlSignatureAssessmentState
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureIdPolicy
import kotlinxmlsigner.XmlSignatureRejected
import kotlinxmlsigner.XmlSignatureTimestampVerification
import kotlinxmlsigner.XmlSignatureVerifier

private const val DOCUMENT_ARGUMENT = 0
private const val KEY_ARGUMENT = 1
private const val EXCLUSIVE_ARGUMENT = 2
private const val TOKEN_ARGUMENT = 3
private const val ARGUMENTS = 4
private const val INPUT_PREFIX = "<SignatureValue "

private val idPolicy =
    XmlSignatureIdPolicy(listOf(XmlExpandedName(namespaceUri = "", localName = "Id")))
private val payload =
    XmlPayloadRequirement(
        XmlElementLocation(
            elementPath = listOf(0),
            expectedName = XmlExpandedName(namespaceUri = ENVELOPE_NS, localName = "Payload"),
            expectedParentName =
                XmlExpandedName(namespaceUri = ENVELOPE_NS, localName = "Envelope"),
        ),
    )

internal fun main(arguments: Array<String>): Unit = runBlocking {
    require(arguments.size == ARGUMENTS)
    val base = File(arguments[DOCUMENT_ARGUMENT]).readText()
    val signer =
        KeyFactory.getInstance("RSA")
            .generatePublic(X509EncodedKeySpec(File(arguments[KEY_ARGUMENT]).readBytes()))
    val exclusive = File(arguments[EXCLUSIVE_ARGUMENT]).readText()
    check(exclusive.startsWith(INPUT_PREFIX) && !exclusive.contains("xmlns:e"))
    val namespaceEnd = exclusive.indexOf('>')
    val inclusive =
        exclusive.substring(startIndex = 0, endIndex = namespaceEnd) +
            """ xmlns:e="$ENVELOPE_NS"""" +
            exclusive.substring(namespaceEnd)
    val independentBytes =
        mapOf(
            CanonicalInput.EXCLUSIVE to exclusive.encodeToByteArray(),
            CanonicalInput.INCLUSIVE to inclusive.encodeToByteArray(),
        )
    for (scenario in scenarios(File(arguments[TOKEN_ARGUMENT]).readBytes())) {
        val xml = representStamps(original = base, scenario = scenario)
        val actual = checkScenario(xml = xml, signer = signer, limit = scenario.wireLimit)
        checkResult(scenario = scenario, actual = actual, independentBytes = independentBytes)
        System.out.println(scenario.id)
    }
}

private suspend fun checkScenario(
    xml: String,
    signer: PublicKey,
    limit: WireLimit,
): XmlSignatureTimestampVerification {
    val verifier =
        when (limit) {
            WireLimit.DEFAULT -> XmlSignatureVerifier()
            WireLimit.EXACT ->
                XmlSignatureVerifier(
                    xmlLimits = XmlLimits(maxInputBytes = xml.encodeToByteArray().size),
                )
            WireLimit.BELOW ->
                XmlSignatureVerifier(
                    xmlLimits = XmlLimits(maxInputBytes = xml.encodeToByteArray().size - 1),
                )
        }
    return verifier.verifyWithTimestampInputs(
        xml = xml,
        key = signer,
        requiredPayload = payload,
        idPolicy = idPolicy,
    )
}

private fun checkResult(
    scenario: Scenario,
    actual: XmlSignatureTimestampVerification,
    independentBytes: Map<CanonicalInput, ByteArray>,
) {
    val verification = actual.verification
    if (scenario.wireLimit == WireLimit.BELOW) {
        val failure = (verification as? XmlSignatureRejected)?.failure as? XmlSignatureFailure.Xml
        check(failure?.reason == XmlRejection.INPUT_LIMIT && actual.timestampInputs.isEmpty()) {
            scenario.id + " expected XML input-size rejection"
        }
    } else if (scenario.rejection != null) {
        val failure =
            (verification as? XmlSignatureRejected)?.failure as? XmlSignatureFailure.Signature
        check(failure?.reason == scenario.rejection && actual.timestampInputs.isEmpty()) {
            scenario.id +
                " expected " +
                scenario.rejection +
                ", observed " +
                failure?.run { reason.name }.orEmpty()
        }
    } else {
        check(verification is XmlSignatureChecked) {
            scenario.id + " expected admitted verification"
        }
        check(
            verification.integrity == XmlSignatureCheckState.VALID && verification.payload != null,
        )
        check(verification.assessments.time == XmlSignatureAssessmentState.NOT_ASSESSED)
        check(actual.timestampInputs.size == scenario.stamps.size)
        for ((input, stamp) in actual.timestampInputs.zip(scenario.stamps)) {
            check(input.validationData == null)
            check(
                input
                    .copyCanonicalInput()
                    .contentEquals(independentBytes.getValue(stamp.canonical)),
            )
            val observed = input.copyTokens()
            check(observed.size == stamp.tokens.size)
            check(
                observed.zip(stamp.tokens).all { (bytes, expected) ->
                    expected.encodes(bytes)
                },
            )
        }
    }
}
