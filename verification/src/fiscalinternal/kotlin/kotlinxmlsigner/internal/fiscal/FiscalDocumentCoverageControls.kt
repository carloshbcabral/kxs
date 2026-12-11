package kotlinxmlsigner.internal.fiscal

import java.security.KeyPair
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.internal.xml.SecureXmlReader
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlName

internal fun fiscalDocumentCoverageControls(certificate: ByteArray, keys: KeyPair): List<String> =
    FiscalDocumentCoverageCases(certificate, keys).run()

private class FiscalDocumentCoverageCases(certificate: ByteArray, keys: KeyPair) {
    private val sample = alphaInvoiceSamples().first()
    private val identity = NfeInvoiceIdentity(sample.key, sample.model)
    private val limits = XmlLimits()
    private val signed =
        NfeDocumentSigning.create(
            xml = sample.xml,
            invoice = identity,
            credentials = NfeSigningCredentials(certificate, keys),
            limits = limits,
        ) {}
    private val passed = mutableListOf<String>()

    fun run(): List<String> {
        targetCases()
        wireCases()
        signatureCases()
        triviaCase()
        return passed
    }

    private fun mutate(xml: String, marker: String, replacement: String): String {
        check(marker in xml)
        return xml.replaceFirst(oldValue = marker, newValue = replacement).also { check(it != xml) }
    }

    private fun readUnsigned(xml: String): NfeDocumentAdmission =
        NfeDocumentReader.read(
            xml = xml,
            form = NfeWireForm.UNSIGNED,
            invoice = identity,
            limits = limits,
        ) {}

    private fun readSigned(xml: String): NfeDocumentAdmission =
        NfeDocumentReader.read(
            xml = xml,
            form = NfeWireForm.SIGNED,
            invoice = identity,
            limits = limits,
        ) {}

    private fun targetRejection(name: String, xml: String, reason: NfeTargetRejection) {
        val failure = runCatching { readUnsigned(xml) }.exceptionOrNull()
        check(failure is NfeTargetException && failure.reason == reason) {
            describeFailure(name, failure)
        }
        passed.add(name)
    }

    private fun signatureRejection(name: String, xml: String, reason: NfeSignatureLayoutRejection) {
        val failure = runCatching { readSigned(xml) }.exceptionOrNull()
        check(failure is NfeSignatureLayoutException && failure.reason == reason) {
            describeFailure(name, failure)
        }
        passed.add(name)
    }

    private fun wireRejection(name: String, reason: NfeWireRejection, read: () -> Unit) {
        val failure = runCatching(read).exceptionOrNull()
        check(failure is NfeWireException && failure.reason == reason) {
            describeFailure(name, failure)
        }
        passed.add(name)
    }

    private fun targetCases() {
        targetRejection(
            name = "FISCAL_INVOICE_MISPLACED_INFORMATION",
            xml =
                mutate(
                    xml = sample.xml,
                    marker = "<infNFe ",
                    replacement = "<infNFeSupl/><infNFe ",
                ),
            reason = NfeTargetRejection.MISPLACED_INVOICE_INFORMATION,
        )
        targetRejection(
            name = "FISCAL_INVOICE_INFORMATION_VERSION",
            xml =
                mutate(
                    xml = sample.xml,
                    marker = "versao=\"4.00\"",
                    replacement = "versao=\"3.10\"",
                ),
            reason = NfeTargetRejection.INVALID_INFORMATION_VERSION,
        )
        targetRejection(
            name = "FISCAL_INVOICE_INFORMATION_ID",
            xml =
                mutate(
                    xml = sample.xml,
                    marker = "Id=\"NFe${sample.key}\"",
                    replacement = "Id=\"Unrelated\"",
                ),
            reason = NfeTargetRejection.ACCESS_KEY_MISMATCH,
        )
        targetRejection(
            name = "FISCAL_INVOICE_DECLARED_MODEL",
            xml =
                mutate(
                    xml = sample.xml,
                    marker = "<mod>${sample.model.wireCode}</mod>",
                    replacement = "<mod>00</mod>",
                ),
            reason = NfeTargetRejection.DOCUMENT_MODEL_MISMATCH,
        )
    }

    private fun wireCases() {
        wireRejection("FISCAL_WIRE_NO_DOCUMENT", NfeWireRejection.DOCUMENT_NAMESPACE) {
            NfeWireNamespaces.check(XmlDocument(emptyList()), NfeWireForm.UNSIGNED) {}
        }
        wireRejection("FISCAL_WIRE_FOREIGN_DOCUMENT", NfeWireRejection.DOCUMENT_NAMESPACE) {
            readUnsigned("<Invoice xmlns=\"urn:synthetic\"/>")
        }
        wireRejection("FISCAL_WIRE_SIGNATURE_NAMESPACE", NfeWireRejection.NAMESPACE_REDECLARATION) {
            readSigned(
                mutate(
                    xml = signed,
                    marker = "<Signature ",
                    replacement = "<Signature xmlns:unused=\"urn:synthetic\" ",
                ),
            )
        }
        wireRejection("FISCAL_WIRE_NESTED_NAMESPACE", NfeWireRejection.NAMESPACE_REDECLARATION) {
            readUnsigned(
                mutate(
                    xml = sample.xml,
                    marker = "<ide>",
                    replacement = "<ide xmlns:unused=\"urn:synthetic\">",
                ),
            )
        }
        wireRejection("FISCAL_WIRE_QUALIFIED_ATTRIBUTE", NfeWireRejection.QUALIFIED_NAME) {
            readUnsigned(
                mutate(xml = sample.xml, marker = "<ide>", replacement = "<ide xml:lang=\"en\">"),
            )
        }
        val document = SecureXmlReader.read(sample.xml, limits) {}
        val qualifiedRoot =
            XmlDocument(
                document.children.map { node ->
                    if (node is XmlElement) {
                        node.copy(
                            name =
                                XmlName(
                                    namespaceUri = node.name.namespaceUri,
                                    localName = node.name.localName,
                                    prefix = "synthetic",
                                ),
                        )
                    } else {
                        node
                    }
                },
            )
        wireRejection("FISCAL_WIRE_QUALIFIED_ELEMENT", NfeWireRejection.QUALIFIED_NAME) {
            NfeWireNamespaces.check(qualifiedRoot, NfeWireForm.UNSIGNED) {}
        }
    }

    private fun signatureCases() {
        signatureRejection(
            name = "FISCAL_LAYOUT_UNEXPECTED_ALGORITHM",
            xml = mutate(xml = signed, marker = "#rsa-sha1", replacement = "#unsupported"),
            reason = NfeSignatureLayoutRejection.ALGORITHM,
        )
        signatureRejection(
            name = "FISCAL_LAYOUT_UNEXPECTED_ELEMENT",
            xml =
                mutate(
                    xml = signed,
                    marker = SIGNED_INFO_OPEN,
                    replacement = "<Other/><SignedInfo>",
                ),
            reason = NfeSignatureLayoutRejection.STRUCTURE,
        )
        signatureRejection(
            name = "FISCAL_LAYOUT_UNEXPECTED_NONSPACE_TEXT",
            xml = mutate(xml = signed, marker = SIGNED_INFO_OPEN, replacement = "text<SignedInfo>"),
            reason = NfeSignatureLayoutRejection.STRUCTURE,
        )
        signatureRejection(
            name = "FISCAL_LAYOUT_UNEXPECTED_ATTRIBUTE",
            xml =
                mutate(
                    xml = signed,
                    marker = " URI=\"#NFe${sample.key}\"",
                    replacement = " Unexpected=\"#NFe${sample.key}\"",
                ),
            reason = NfeSignatureLayoutRejection.STRUCTURE,
        )
        signatureRejection(
            name = "FISCAL_LAYOUT_UNEXPECTED_BINARY_CHILD",
            xml =
                mutate(
                    xml = signed,
                    marker = DIGEST_VALUE_OPEN,
                    replacement = "<DigestValue><Unexpected/>",
                ),
            reason = NfeSignatureLayoutRejection.STRUCTURE,
        )
        signatureRejection(
            name = "FISCAL_LAYOUT_OVERSIZE_BINARY_TEXT",
            xml =
                mutate(
                    xml = signed,
                    marker = DIGEST_VALUE_OPEN,
                    replacement = DIGEST_VALUE_OPEN + "A".repeat(OVERSIZED_DIGEST_LENGTH),
                ),
            reason = NfeSignatureLayoutRejection.BINARY_VALUE,
        )
        signatureRejection(
            name = "FISCAL_LAYOUT_INVALID_BINARY_ENCODING",
            xml = mutate(xml = signed, marker = DIGEST_VALUE_OPEN, replacement = "<DigestValue>!"),
            reason = NfeSignatureLayoutRejection.BINARY_VALUE,
        )
    }

    private fun triviaCase() {
        val decorated =
            mutate(
                xml =
                    mutate(
                        xml = signed,
                        marker = SIGNED_INFO_OPEN,
                        replacement = "\n \t<!-- XML layout control --><?control ok?><SignedInfo>",
                    ),
                marker = DIGEST_VALUE_OPEN,
                replacement = "<DigestValue>\n<!-- Binary layout control --><?control ok?>",
            )
        val reference = readSigned(signed)
        val observed = readSigned(decorated)
        check(reference.target.referenceUri == observed.target.referenceUri)
        check(
            checkNotNull(reference.signature)
                .expectedDigest
                .contentEquals(checkNotNull(observed.signature).expectedDigest),
        )
        passed.add("FISCAL_LAYOUT_XML_TRIVIA_ADMITTED")
    }
}

private const val SIGNED_INFO_OPEN = "<SignedInfo>"
private const val DIGEST_VALUE_OPEN = "<DigestValue>"
private const val OVERSIZED_DIGEST_LENGTH = 129

private fun describeFailure(name: String, failure: Throwable?): String =
    "$name: " + (failure?.toString() ?: "null")
