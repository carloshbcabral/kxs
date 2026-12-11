package kotlinxmlsigner.privatefixtures.keypreflight

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.security.PrivateKey
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.XmlCreatedSignature
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSignatureCreation
import kotlinxmlsigner.XmlSignatureCreationRejected
import kotlinxmlsigner.XmlSignatureCreator
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureLimits
import kotlinxmlsigner.privatefixtures.creationfixture.DeterministicRsaTestKeys
import kotlinxmlsigner.privatefixtures.creationfixture.FixtureRole

/** Sentinel access is observable; this diagnostic never registers a cryptographic provider. */
internal fun main(arguments: Array<String>) = runBlocking {
    require(arguments.size == 1) { "Expected an owned report path." }
    val key = DeterministicRsaTestKeys.keyPair(role = FixtureRole.SIGNER, bits = RSA_BITS)
    val baseline = XmlSignatureCreator().createEnveloped(XML, key.private, key.public)
    check(baseline is XmlCreatedSignature) { "The positive preflight control must succeed." }
    val shortOutput = baseline.xml.toByteArray(StandardCharsets.UTF_8).size - 1
    val cases = preflightCases(shortOutput)
    var isAllPassed = true
    Files.newBufferedWriter(
            Path.of(arguments.single()),
            StandardCharsets.UTF_8,
            StandardOpenOption.CREATE_NEW,
        )
        .use { output ->
            for ((id, creator, expected) in cases) {
                val accesses = AtomicInteger()
                val observed =
                    try {
                        reason(
                            creator.createEnveloped(
                                XML,
                                UnavailablePrivateKey(accesses),
                                key.public,
                            ),
                        )
                    } catch (_: AssertionError) {
                        "PRIVATE_KEY_ACCESSED"
                    }
                val isPassed = observed == expected && accesses.get() == 0
                if (!isPassed) isAllPassed = false
                output.write(
                    listOf(id, expected, observed, accesses.get().toString(), isPassed.toString())
                        .joinToString(separator = '\t'.toString()),
                )
                output.newLine()
                output.flush()
            }
        }
    check(isAllPassed) { "One or more predictable capacity failures consulted the private key." }
}

private fun preflightCases(shortOutput: Int): List<Triple<String, XmlSignatureCreator, String>> =
    listOf(
        Triple(
            "KP001",
            XmlSignatureCreator(
                signatureLimits = XmlSignatureLimits(maxSignatureLexicalCharacters = 0),
            ),
            "SIGNATURE.VALUE_LIMIT",
        ),
        Triple(
            "KP002",
            XmlSignatureCreator(
                signatureLimits = XmlSignatureLimits(maxDigestLexicalCharacters = 0),
            ),
            "SIGNATURE.VALUE_LIMIT",
        ),
        Triple(
            "KP003",
            XmlSignatureCreator(xmlLimits = XmlLimits(maxOutputBytes = shortOutput)),
            "XML.OUTPUT_LIMIT",
        ),
    )

private fun reason(result: XmlSignatureCreation): String {
    if (result !is XmlSignatureCreationRejected) return "UNEXPECTED_CREATED_OUTPUT"
    val failure = result.failure
    val category =
        when (failure) {
            is XmlSignatureFailure.Xml -> failure.reason.name
            is XmlSignatureFailure.Signature -> failure.reason.name
            is XmlSignatureFailure.Reference -> failure.reason.name
            is XmlSignatureFailure.Receipt -> failure.reason.name
            is XmlSignatureFailure.Coverage -> failure.reason.name
        }
    return "${failure.domain.name}.$category"
}

private class UnavailablePrivateKey(private val accesses: AtomicInteger) : PrivateKey {
    override fun getAlgorithm(): String = accessed()

    override fun getFormat(): String? = accessed()

    override fun getEncoded(): ByteArray? = accessed()

    private fun accessed(): Nothing {
        accesses.incrementAndGet()
        throw AssertionError("The private-key handle must not be consulted in this control.")
    }
}

private const val XML: String = "<r/>"
private const val RSA_BITS: Int = 2_048
