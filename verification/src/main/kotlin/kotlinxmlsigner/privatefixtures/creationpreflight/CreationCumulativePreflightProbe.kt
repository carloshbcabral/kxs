package kotlinxmlsigner.privatefixtures.creationpreflight

import java.io.File
import java.security.KeyPair
import java.security.Security
import java.security.interfaces.RSAPrivateKey
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.XmlAppendedSameDocumentSignature
import kotlinxmlsigner.XmlCreatedDetachedSignature
import kotlinxmlsigner.XmlCreatedEnvelopingSignature
import kotlinxmlsigner.XmlCreatedSameDocumentSignature
import kotlinxmlsigner.XmlCreatedSignature
import kotlinxmlsigner.XmlSignatureCreation
import kotlinxmlsigner.XmlSignatureCreationRejected
import kotlinxmlsigner.XmlSignatureCreator
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureLimits
import kotlinxmlsigner.privatefixtures.creationfixture.DeterministicRsaTestKeys
import kotlinxmlsigner.privatefixtures.creationfixture.FixtureRole

private const val SOURCE_XML: String = "<r/>"
private const val RSA_BITS: Int = 2_048
private const val EXPECTED_CASES: Int = 4

internal object CreationCumulativePreflightProbe {
    @JvmStatic
    fun main(args: Array<String>): Unit = runBlocking {
        require(args.size == 1)
        val output = File(args.single())
        check(output.isDirectory && output.listFiles()?.isEmpty() == true)
        val providers = Security.getProviders().toList()
        val pair = DeterministicRsaTestKeys.keyPair(role = FixtureRole.SIGNER, bits = RSA_BITS)
        val rows = ArrayList<CreationPreflightObservation>()
        val broad = createObserved(id = "KP-OBS001", pair = pair, maximum = null)
        val created = broad.result
        writeRows(output = output, rows = listOf(broad), isCompleted = false)
        check(created is XmlCreatedSignature && broad.privateMathReads > 0)
        val inputs = creationCanonicalInputs(xml = created.xml, key = pair.public)
        rows.add(broad.copy(isOracleValidated = true))
        freezeCanonicalInputs(output = output, inputs = inputs, broadXml = created.xml)
        val generation = inputs.generationBytes
        val full = generation.toLong() * CANONICAL_PASSES
        check(full <= Int.MAX_VALUE)
        for ((id, maximum) in
            listOf("KP004" to generation, "KP005" to full.toInt(), "KP006" to full.toInt() - 1)) {
            rows.add(createObserved(id = id, pair = pair, maximum = maximum))
            writeRows(output = output, rows = rows, isCompleted = false)
        }
        for (index in rows.indices) {
            val row = rows[index]
            val result = row.result
            if (result is XmlCreatedSignature) {
                val actual = creationCanonicalInputs(xml = result.xml, key = pair.public)
                check(actual.reference.contentEquals(inputs.reference))
                check(actual.signedInfo.contentEquals(inputs.signedInfo))
                rows[index] = row.copy(isOracleValidated = true)
            }
        }
        val after = Security.getProviders()
        check(
            providers.size == after.size &&
                providers.indices.all { index -> providers[index] === after[index] },
        )
        check(rows.size == EXPECTED_CASES)
        writeRows(output = output, rows = rows, isCompleted = true)
        check(rows.all { row -> row.isPassing }) {
            "Cumulative private-access preflight contract failed."
        }
    }
}

private suspend fun createObserved(
    id: String,
    pair: KeyPair,
    maximum: Int?,
): CreationPreflightObservation {
    val softwareKey = pair.private
    check(softwareKey is RSAPrivateKey)
    val proxy = CountingRsaPrivateKey(delegate = softwareKey)
    val creator =
        if (maximum == null) {
            XmlSignatureCreator()
        } else {
            XmlSignatureCreator(signatureLimits = XmlSignatureLimits(maxCanonicalBytes = maximum))
        }
    val result =
        creator.createEnveloped(xml = SOURCE_XML, privateKey = proxy, publicKey = pair.public)
    return CreationPreflightObservation(
        id = id,
        result = result,
        privateMathReads = proxy.mathematicalAccesses,
        privateEncodingReads = proxy.encodingAccesses,
        privateMetadataReads = proxy.metadataAccesses,
    )
}

internal fun creationFailureCode(result: XmlSignatureCreation): String =
    when (result) {
        is XmlAppendedSameDocumentSignature ->
            error("An enveloped-only control returned appended XML.")
        is XmlCreatedDetachedSignature -> error("An enveloped-only control returned detached XML.")
        is XmlCreatedSignature -> "CREATED"
        is XmlCreatedEnvelopingSignature ->
            error("An enveloped-only control returned enveloping XML.")
        is XmlCreatedSameDocumentSignature ->
            error("An enveloped-only control returned same-document XML.")
        is XmlSignatureCreationRejected ->
            when (val failure = result.failure) {
                is XmlSignatureFailure.Xml -> "XML.${failure.reason.name}"
                is XmlSignatureFailure.Reference -> "REFERENCE.${failure.reason.name}"
                is XmlSignatureFailure.Signature -> "SIGNATURE.${failure.reason.name}"
                is XmlSignatureFailure.Receipt -> "RECEIPT.${failure.reason.name}"
                is XmlSignatureFailure.Coverage -> "COVERAGE.${failure.reason.name}"
            }
    }
