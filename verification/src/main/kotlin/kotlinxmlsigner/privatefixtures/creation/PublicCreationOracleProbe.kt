package kotlinxmlsigner.privatefixtures.creation

import java.io.BufferedWriter
import java.io.StringReader
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.security.KeyPair
import java.security.PublicKey
import javax.xml.XMLConstants
import javax.xml.crypto.dsig.XMLSignatureFactory
import javax.xml.crypto.dsig.dom.DOMValidateContext
import javax.xml.parsers.DocumentBuilderFactory
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.XmlCreatedSignature
import kotlinxmlsigner.XmlEnvelopedSignatureOptions
import kotlinxmlsigner.XmlSignatureCanonicalizationAlgorithm
import kotlinxmlsigner.XmlSignatureCreationRejected
import kotlinxmlsigner.XmlSignatureCreator
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureRejection
import kotlinxmlsigner.XmlWholeDocumentReference
import kotlinxmlsigner.privatefixtures.creationfixture.DeterministicRsaTestKeys
import kotlinxmlsigner.privatefixtures.creationfixture.FixtureRole
import org.w3c.dom.Document
import org.xml.sax.InputSource

/** Host-only oracle through the public suspending API, with no product friend access. */
internal fun main(arguments: Array<String>) = runBlocking {
    require(arguments.size == ARGUMENT_COUNT) { "Expected fixture and owned report paths." }
    val xml = Files.readString(Path.of(arguments.first()))
    val key = DeterministicRsaTestKeys.keyPair(role = FixtureRole.SIGNER, bits = RSA_BITS)
    val wrong = DeterministicRsaTestKeys.keyPair(role = FixtureRole.WRONG_PAIR, bits = RSA_BITS)
    Files.newBufferedWriter(
            Path.of(arguments[1]),
            StandardCharsets.UTF_8,
            StandardOpenOption.CREATE_NEW,
        )
        .use { output ->
            runMatrix(xml = xml, key = key, output = output)
            requireWrongPair(xml = xml, key = key, wrong = wrong)
            emit(output = output, fields = listOf("CREATION72", "WRONG_KEY_PAIR", "PASS"))
            emit(output = output, fields = listOf("CREATION72_MUTATIONS", "72", "72", "18", "54"))
            emit(
                output = output,
                fields = listOf("CREATION72_COMPLETE", "72", "1", "FUNCTIONAL_DIAGNOSTIC_ONLY"),
            )
        }
}

private suspend fun runMatrix(xml: String, key: KeyPair, output: BufferedWriter) {
    var completed = 0
    var committed = 0
    for (uri in XmlWholeDocumentReference.entries) {
        for (signedInfo in XmlSignatureCanonicalizationAlgorithm.entries) {
            for (reference in XmlSignatureCanonicalizationAlgorithm.entries) {
                val options =
                    XmlEnvelopedSignatureOptions(
                        signedInfoCanonicalization = signedInfo,
                        referenceCanonicalization = reference,
                        reference = uri,
                    )
                val result =
                    XmlSignatureCreator()
                        .createEnveloped(
                            xml = xml,
                            privateKey = key.private,
                            publicKey = key.public,
                            options = options,
                        )
                check(result is XmlCreatedSignature) {
                    "The positive operation must return final XML."
                }
                check(result.options === options) {
                    "The immutable options must describe the actual operation."
                }
                val isCommitted =
                    uri == XmlWholeDocumentReference.XPOINTER_ROOT && reference in COMMENT_METHODS
                requireCreated(
                    xml = result.xml,
                    key = key.public,
                    isCommentCommitted = isCommitted,
                    expectedXml = xml,
                )
                if (isCommitted) committed++
                completed++
                val id = "C${completed.toString().padStart(ID_WIDTH, '0')}"
                emit(output = output, fields = listOf("CREATION72", id, "PASS"))
            }
        }
    }
    check(
        completed == POSITIVE_CASES &&
            committed == COMMITTED_CASES &&
            completed - committed == UNCOMMITTED_CASES,
    ) {
        "Every original combination and its mutation controls must execute."
    }
}

private fun requireCreated(
    xml: String,
    key: PublicKey,
    isCommentCommitted: Boolean,
    expectedXml: String,
) {
    requirePreserved(expectedXml = expectedXml, createdXml = xml)
    check(isValid(xml, key)) { "Independent final XML verification failed." }
    val changedComment = xml.replace(oldValue = "<!--kept-->", newValue = "<!--changed-->")
    check(changedComment != xml && isValid(changedComment, key) != isCommentCommitted) {
        "Comment commitment differs from the predeclared Reference semantics."
    }
    val changedText = xml.replace(oldValue = "a&amp;b", newValue = "a&amp;c")
    check(changedText != xml && !isValid(changedText, key)) {
        "Changed payload text must invalidate every Reference."
    }
    check(xml.contains("<!--kept-->") && xml.contains("<!--trap </e:Envelope>-->")) {
        "Both original comments must remain present."
    }
    check(xml.contains("<?before data?>") && xml.contains("<?inside data?>")) {
        "Both original processing instructions must remain present."
    }
    check(parse(xml).documentElement.lookupNamespaceURI("ds") == "urn:occupied") {
        "The original namespace collision must be preserved."
    }
}

private suspend fun requireWrongPair(xml: String, key: KeyPair, wrong: KeyPair) {
    val result =
        XmlSignatureCreator()
            .createEnveloped(xml = xml, privateKey = wrong.private, publicKey = key.public)
    check(result is XmlSignatureCreationRejected) { "The wrong pair must produce no XML." }
    val failure = result.failure
    check(
        failure is XmlSignatureFailure.Signature &&
            failure.reason == XmlSignatureRejection.SIGNATURE_PROCESSING_FAILURE,
    ) {
        "The wrong-pair rejection must retain its exact reason."
    }
}

private fun isValid(xml: String, key: PublicKey): Boolean {
    val signatures = parse(xml).getElementsByTagNameNS(SIGNATURE_NAMESPACE, "Signature")
    check(signatures.length == 1) { "The diagnostic must retain exactly one Signature." }
    val context = DOMValidateContext(key, signatures.item(0))
    return XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(context).validate(context)
}

private fun parse(xml: String): Document {
    val factory = DocumentBuilderFactory.newInstance()
    factory.isNamespaceAware = true
    factory.isXIncludeAware = false
    factory.isExpandEntityReferences = false
    factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
    factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "")
    factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "")
    return StringReader(xml).use { reader ->
        factory.newDocumentBuilder().parse(InputSource(reader))
    }
}

private fun emit(output: BufferedWriter, fields: List<String>) {
    output.write(fields.joinToString(separator = '\t'.toString()))
    output.newLine()
    output.flush()
}

private const val ARGUMENT_COUNT: Int = 2
private const val RSA_BITS: Int = 2_048
private const val POSITIVE_CASES: Int = 72
private const val ID_WIDTH: Int = 3
private const val COMMITTED_CASES: Int = 18
private const val UNCOMMITTED_CASES: Int = 54
private const val SIGNATURE_NAMESPACE: String = "http://www.w3.org/2000/09/xmldsig#"
private val COMMENT_METHODS: Set<XmlSignatureCanonicalizationAlgorithm> =
    setOf(
        XmlSignatureCanonicalizationAlgorithm.INCLUSIVE_1_0_WITH_COMMENTS,
        XmlSignatureCanonicalizationAlgorithm.INCLUSIVE_1_1_WITH_COMMENTS,
        XmlSignatureCanonicalizationAlgorithm.EXCLUSIVE_1_0_WITH_COMMENTS,
    )

private fun requirePreserved(expectedXml: String, createdXml: String) {
    val expected = parse(expectedXml)
    val actual = parse(createdXml)
    val signatures = actual.getElementsByTagNameNS(SIGNATURE_NAMESPACE, "Signature")
    check(signatures.length == 1) {
        "Only the newly created signature may be removed for comparison."
    }
    val signature = signatures.item(0)
    check(signature.parentNode === actual.documentElement && signature.nextSibling == null) {
        "The generated signature must be the document element's final child."
    }
    actual.documentElement.removeChild(signature)
    check(expected.isEqualNode(actual)) {
        "Independent DOM comparison found changed source content or context."
    }
}
