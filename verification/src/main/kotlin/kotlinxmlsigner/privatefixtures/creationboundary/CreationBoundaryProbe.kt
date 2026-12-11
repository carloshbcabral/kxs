package kotlinxmlsigner.privatefixtures.creationboundary

import java.io.PrintStream
import java.math.BigInteger
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.interfaces.RSAPublicKey
import java.util.concurrent.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSignatureCreation
import kotlinxmlsigner.XmlSignatureCreationRejected
import kotlinxmlsigner.XmlSignatureCreator
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureLimits
import kotlinxmlsigner.XmlSignatureReferenceLimits
import kotlinxmlsigner.privatefixtures.creationfixture.DeterministicRsaTestKeys
import kotlinxmlsigner.privatefixtures.creationfixture.FixtureRole

/** Public-caller diagnostic; all keys are ephemeral, and no provider is registered. */
internal fun main(arguments: Array<String>) = runBlocking {
    require(arguments.size == 1) { "Expected the bounded unsigned fixture." }
    val xml = Files.readString(Path.of(arguments.single()))
    val key = DeterministicRsaTestKeys.keyPair(role = FixtureRole.SIGNER, bits = RSA_BITS)
    val output = System.out
    val rows =
        xmlCases(xml) +
            signatureCases(xml) +
            BoundaryCase(
                id = "CB020",
                xml = xml,
                creator =
                    XmlSignatureCreator(
                        referenceLimits = XmlSignatureReferenceLimits(maxSelectionVisits = 0),
                    ),
                domain = "REFERENCE",
                reason = "SELECTION_LIMIT",
            )
    check(rows.size == REJECTION_CASES) { "The predeclared rejection population changed." }
    for (row in rows) {
        val result =
            row.creator.createEnveloped(
                xml = row.xml,
                privateKey = key.private,
                publicKey = key.public,
            )
        requireRejection(result = result, domain = row.domain, reason = row.reason)
        output.println("CREATION_BOUNDARY\t${row.id}\tPASS")
    }
    runAbortCases(key = key, xml = xml, output = output)
    val result =
        XmlSignatureCreator()
            .createEnveloped(
                xml = xml,
                privateKey = key.private,
                publicKey =
                    FailingPublicKey(IllegalStateException("Synthetic private native diagnostic")),
            )
    requireRejection(result = result, domain = SIGNATURE_DOMAIN, reason = "PROVIDER_FAILURE")
    output.println("CREATION_BOUNDARY\tCB025\tPASS")
    output.println("CREATION_BOUNDARY_COMPLETE\t25\tFUNCTIONAL_DIAGNOSTIC_ONLY")
}

private suspend fun runAbortCases(key: KeyPair, xml: String, output: PrintStream) {
    val cancelled = CancellationException("Synthetic cancellation")
    expectAbort(key = key, xml = xml, thrown = cancelled, expected = cancelled)
    output.println("CREATION_BOUNDARY\tCB021\tPASS")
    expectAbort(
        key = key,
        xml = xml,
        thrown = IllegalStateException("Synthetic wrapper", cancelled),
        expected = cancelled,
    )
    output.println("CREATION_BOUNDARY\tCB022\tPASS")
    val fatal = AssertionError("Synthetic fatal error")
    expectAbort(key = key, xml = xml, thrown = fatal, expected = fatal)
    output.println("CREATION_BOUNDARY\tCB023\tPASS")
    expectAbort(
        key = key,
        xml = xml,
        thrown = IllegalStateException("Synthetic wrapper", fatal),
        expected = fatal,
    )
    output.println("CREATION_BOUNDARY\tCB024\tPASS")
}

private data class BoundaryCase(
    val id: String,
    val xml: String,
    val creator: XmlSignatureCreator,
    val domain: String,
    val reason: String,
)

private fun xmlCases(xml: String): List<BoundaryCase> =
    syntaxCases() + documentBudgetCases(xml) + elementBudgetCases(xml)

private fun syntaxCases(): List<BoundaryCase> =
    listOf(
        BoundaryCase(
            id = "CB001",
            xml = "<a>",
            creator = XmlSignatureCreator(),
            domain = "XML",
            reason = "MALFORMED_XML",
        ),
        BoundaryCase(
            id = "CB002",
            xml = "<!DOCTYPE a><a/>",
            creator = XmlSignatureCreator(),
            domain = "XML",
            reason = "DTD_FORBIDDEN",
        ),
        BoundaryCase(
            id = "CB003",
            xml = """<r><x xml:id="a"/><x xml:id="a"/></r>""",
            creator = XmlSignatureCreator(),
            domain = "REFERENCE",
            reason = "DUPLICATE_ID",
        ),
        BoundaryCase(
            id = "CB004",
            xml = """<r xmlns:s="http://www.w3.org/2000/09/xmldsig#"><s:Signature/></r>""",
            creator = XmlSignatureCreator(),
            domain = SIGNATURE_DOMAIN,
            reason = "SIGNATURE_SELECTION",
        ),
    )

private fun documentBudgetCases(xml: String): List<BoundaryCase> =
    listOf(
        BoundaryCase(
            id = "CB005",
            xml = xml,
            creator = XmlSignatureCreator(xmlLimits = XmlLimits(maxInputBytes = 0)),
            domain = "XML",
            reason = "INPUT_LIMIT",
        ),
        BoundaryCase(
            id = "CB006",
            xml = xml,
            creator = XmlSignatureCreator(xmlLimits = XmlLimits(maxOutputBytes = 0)),
            domain = "XML",
            reason = "OUTPUT_LIMIT",
        ),
        BoundaryCase(
            id = "CB007",
            xml = xml,
            creator = XmlSignatureCreator(xmlLimits = XmlLimits(maxDepth = 1)),
            domain = "XML",
            reason = "DEPTH_LIMIT",
        ),
        BoundaryCase(
            id = "CB008",
            xml = xml,
            creator = XmlSignatureCreator(xmlLimits = XmlLimits(maxNodes = 0)),
            domain = "XML",
            reason = "NODE_LIMIT",
        ),
        BoundaryCase(
            id = "CB009",
            xml = xml,
            creator = XmlSignatureCreator(xmlLimits = XmlLimits(maxTextCharacters = 0)),
            domain = "XML",
            reason = "TEXT_LIMIT",
        ),
    )

private fun elementBudgetCases(xml: String): List<BoundaryCase> =
    listOf(
        BoundaryCase(
            id = "CB010",
            xml = xml,
            creator = XmlSignatureCreator(xmlLimits = XmlLimits(maxAttributesPerElement = 0)),
            domain = "XML",
            reason = "ATTRIBUTE_LIMIT",
        ),
        BoundaryCase(
            id = "CB011",
            xml = xml,
            creator = XmlSignatureCreator(xmlLimits = XmlLimits(maxNamespacesPerElement = 0)),
            domain = "XML",
            reason = "NAMESPACE_LIMIT",
        ),
    )

private fun signatureCases(xml: String): List<BoundaryCase> =
    listOf(
        signatureCase(
            id = "CB012",
            xml = xml,
            limits = XmlSignatureLimits(maxReferences = 0),
            reason = "REFERENCE_COUNT_LIMIT",
        ),
        signatureCase(
            id = "CB013",
            xml = xml,
            limits = XmlSignatureLimits(maxTransformsPerReference = 1),
            reason = "TRANSFORM_COUNT_LIMIT",
        ),
        signatureCase(
            id = "CB014",
            xml = xml,
            limits = XmlSignatureLimits(maxSignedInfoBytes = 0),
            reason = "SIGNED_INFO_LIMIT",
        ),
        signatureCase(
            id = "CB015",
            xml = xml,
            limits = XmlSignatureLimits(maxReferenceBytes = 0),
            reason = "REFERENCE_BYTES_LIMIT",
        ),
        signatureCase(
            id = "CB016",
            xml = xml,
            limits = XmlSignatureLimits(maxCanonicalBytes = 0),
            reason = "CANONICAL_BYTES_LIMIT",
        ),
    ) + signatureValueCases(xml)

private fun signatureValueCases(xml: String): List<BoundaryCase> =
    listOf(
        signatureCase(
            id = "CB017",
            xml = xml,
            limits = XmlSignatureLimits(maxSignatureBytes = SHORT_SIGNATURE_BYTES),
            reason = VALUE_LIMIT_REASON,
        ),
        signatureCase(
            id = "CB018",
            xml = xml,
            limits = XmlSignatureLimits(maxSignatureLexicalCharacters = 0),
            reason = VALUE_LIMIT_REASON,
        ),
        signatureCase(
            id = "CB019",
            xml = xml,
            limits = XmlSignatureLimits(maxDigestLexicalCharacters = 0),
            reason = VALUE_LIMIT_REASON,
        ),
    )

private fun signatureCase(
    id: String,
    xml: String,
    limits: XmlSignatureLimits,
    reason: String,
): BoundaryCase =
    BoundaryCase(
        id = id,
        xml = xml,
        creator = XmlSignatureCreator(signatureLimits = limits),
        domain = SIGNATURE_DOMAIN,
        reason = reason,
    )

private fun requireRejection(
    result: XmlSignatureCreation,
    domain: String,
    reason: String,
) {
    check(result is XmlSignatureCreationRejected) { "A rejected operation must return no XML." }
    val failure = result.failure
    val actualReason =
        when (failure) {
            is XmlSignatureFailure.Xml -> failure.reason.name
            is XmlSignatureFailure.Reference -> failure.reason.name
            is XmlSignatureFailure.Signature -> failure.reason.name
            is XmlSignatureFailure.Receipt -> failure.reason.name
            is XmlSignatureFailure.Coverage -> failure.reason.name
        }
    check(failure.domain.name == domain && actualReason == reason) {
        "Expected $domain.$reason, observed ${failure.domain.name}.$actualReason."
    }
}

// This negative fixture observes only a synthetic provider abort to assert its identity. Revisit
// this exception if it starts handling an uncontrolled operation or admits a returned result.
@Suppress("SuspendFunSwallowedCancellation")
private suspend fun expectAbort(key: KeyPair, xml: String, thrown: Throwable, expected: Throwable) {
    var observed: Throwable? = null
    try {
        XmlSignatureCreator()
            .createEnveloped(
                xml = xml,
                privateKey = key.private,
                publicKey = FailingPublicKey(thrown),
            )
    } catch (cancelled: CancellationException) {
        currentCoroutineContext().ensureActive()
        observed = cancelled
    } catch (fatal: AssertionError) {
        observed = fatal
    }
    check(observed === expected) { "The exact cancellation or fatal instance must escape." }
}

private class FailingPublicKey(private val failure: Throwable) : RSAPublicKey {
    override fun getModulus(): BigInteger = throw failure

    override fun getPublicExponent(): BigInteger = BigInteger.valueOf(PUBLIC_EXPONENT)

    override fun getAlgorithm(): String = "RSA"

    override fun getFormat(): String? = null

    override fun getEncoded(): ByteArray? = null
}

private const val RSA_BITS: Int = 2_048
private const val REJECTION_CASES: Int = 20
private const val SHORT_SIGNATURE_BYTES: Int = 255
private const val PUBLIC_EXPONENT: Long = 65_537
private const val SIGNATURE_DOMAIN: String = "SIGNATURE"
private const val VALUE_LIMIT_REASON: String = "VALUE_LIMIT"
