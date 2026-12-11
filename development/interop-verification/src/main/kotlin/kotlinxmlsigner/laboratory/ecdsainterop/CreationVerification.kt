package kotlinxmlsigner.laboratory.ecdsainterop

import java.io.IOException
import java.security.KeyFactory
import java.security.PublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.concurrent.CancellationException
import org.apache.xml.security.exceptions.XMLSecurityException
import org.apache.xml.security.signature.XMLSignature
import org.w3c.dom.Document

/**
 * Records unexpected preparation failures explicitly for every scenario instead of omitting rows.
 */
@Suppress("TooGenericExceptionCaught")
internal fun creationObservations(input: CreationInput): List<CreationObservation> =
    try {
        val xml = readBoundCreation(input.files.xml, input.files.xmlSha256, CREATION_MAX_XML)
        val encoded =
            readBoundCreation(input.files.publicKey, input.files.publicKeySha256, CREATION_MAX_KEY)
        require(input.algorithms.key == "EC" || input.algorithms.key == "RSA")
        val key =
            KeyFactory.getInstance(input.algorithms.key).generatePublic(X509EncodedKeySpec(encoded))
        CreationScenario.entries.map { scenario ->
            markedCreation(input = input, xml = xml, key = key, scenario = scenario)
        }
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (interrupted: InterruptedException) {
        throw interrupted
    } catch (failure: Exception) {
        val exception =
            NativeObservation(
                state = CREATION_NATIVE_EXCEPTION_STATE,
                exception = failure.javaClass.name,
            )
        CreationScenario.entries.map { scenario ->
            CreationObservation(
                input = input,
                scenario = scenario,
                integrity =
                    CreationIntegrity(
                        signature = exception,
                        references = exception,
                        full = exception,
                    ),
                canonicalSha256 = "",
                signatureSha256 = "",
                phase = "PREPARATION_EXCEPTION",
            )
        }
    }

private fun markedCreation(
    input: CreationInput,
    xml: ByteArray,
    key: PublicKey,
    scenario: CreationScenario,
): CreationObservation {
    System.err.println("ORACLE_CASE_BEGIN\t${input.id}\t${scenario.name}")
    return try {
        observeCreation(input = input, xml = xml, key = key, scenario = scenario)
    } finally {
        System.err.println("ORACLE_CASE_END\t${input.id}\t${scenario.name}")
    }
}

private fun observeCreation(
    input: CreationInput,
    xml: ByteArray,
    key: PublicKey,
    scenario: CreationScenario,
): CreationObservation {
    val document = parseXml(xml)
    checkCreationShape(document, input.algorithms)
    mutateCreation(document, scenario)
    val signature = XMLSignature(signatureElement(document), "", true)
    val signedInfo = signature.signedInfo
    val canonical = signedInfo.canonicalizedOctetStream
    val raw = signature.signatureValue
    val integrity =
        CreationIntegrity(
            signature =
                nativeCreationResult {
                    val algorithm = signedInfo.signatureAlgorithm
                    algorithm.initVerify(key)
                    algorithm.update(canonical)
                    algorithm.verify(raw)
                },
            references = nativeCreationResult { signedInfo.verifyReferences() },
            full = nativeCreationResult { signature.checkSignatureValue(key) },
        )
    return CreationObservation(
        input = input,
        scenario = scenario,
        integrity = integrity,
        canonicalSha256 = creationHash(canonical),
        signatureSha256 = creationHash(raw),
        phase = "NATIVE_OBSERVATION",
    )
}

private fun checkCreationShape(document: Document, expected: CreationAlgorithms): Unit {
    val signature = signatureElement(document)
    val signedInfo = signature.child(namespace = DS, local = CREATION_SIGNED_INFO)
    check(
        signedInfo
            .child(namespace = DS, local = "SignatureMethod")
            .getAttribute(CREATION_ALGORITHM_ATTRIBUTE) == expected.signature,
    )
    check(
        signedInfo
            .child(namespace = DS, local = "CanonicalizationMethod")
            .getAttribute(CREATION_ALGORITHM_ATTRIBUTE) == expected.canonicalization,
    )
    val reference =
        signedInfo.children().single { it.namespaceURI == DS && it.localName == "Reference" }
    check(expected.reference == "" || expected.reference == "#xpointer(/)")
    check(reference.getAttribute("URI") == expected.reference)
    check(
        reference
            .child(namespace = DS, local = "DigestMethod")
            .getAttribute(CREATION_ALGORITHM_ATTRIBUTE) ==
            "http://www.w3.org/2001/04/xmlenc#sha256",
    )
    val transforms = reference.child(namespace = DS, local = "Transforms").children()
    check(transforms.size == CREATION_TRANSFORM_COUNT)
    check(
        transforms.first().getAttribute(CREATION_ALGORITHM_ATTRIBUTE) == "${DS}enveloped-signature",
    )
    check(transforms.last().getAttribute(CREATION_ALGORITHM_ATTRIBUTE) == expected.canonicalization)
    check(transforms.all { it.namespaceURI == DS && it.localName == "Transform" })
}

private fun mutateCreation(document: Document, scenario: CreationScenario): Unit {
    when (scenario) {
        CreationScenario.ORIGINAL -> {
            return
        }
        CreationScenario.PAYLOAD_TAMPER -> {
            val matches = document.getElementsByTagNameNS("urn:engine", "v")
            check(matches.length == 1)
            val value = matches.item(0)
            check(value.textContent == "signed value")
            value.textContent = "independent modified payload"
        }
        CreationScenario.SIGNED_INFO_TAMPER -> {
            val signedInfo =
                signatureElement(document).child(namespace = DS, local = CREATION_SIGNED_INFO)
            check(!signedInfo.hasAttributeNS(null, "Id"))
            signedInfo.setAttributeNS(null, "Id", "independent-signedinfo-tamper")
        }
    }
}

/** Native exceptions remain distinct from a completed false verification result. */
@Suppress("TooGenericExceptionCaught")
private fun nativeCreationResult(action: () -> Boolean): NativeObservation =
    try {
        NativeObservation(state = if (action()) "TRUE" else "FALSE")
    } catch (failure: XMLSecurityException) {
        NativeObservation(
            state = CREATION_NATIVE_EXCEPTION_STATE,
            exception = failure.javaClass.name,
        )
    } catch (failure: IOException) {
        NativeObservation(
            state = CREATION_NATIVE_EXCEPTION_STATE,
            exception = failure.javaClass.name,
        )
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (failure: RuntimeException) {
        NativeObservation(
            state = CREATION_NATIVE_EXCEPTION_STATE,
            exception = failure.javaClass.name,
        )
    }

private const val CREATION_MAX_XML: Long = 1_048_576
private const val CREATION_MAX_KEY: Long = 8192
private const val CREATION_TRANSFORM_COUNT: Int = 2
private const val CREATION_NATIVE_EXCEPTION_STATE: String = "EXCEPTION"
private const val CREATION_SIGNED_INFO: String = "SignedInfo"
private const val CREATION_ALGORITHM_ATTRIBUTE: String = "Algorithm"
