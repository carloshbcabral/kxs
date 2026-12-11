package kotlinxmlsigner.internal.fiscal

import java.security.KeyPair
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.internal.xml.SecureXmlReader
import kotlinxmlsigner.internal.xml.XmlAttribute
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlName

internal fun fiscalDocumentBranchControls(certificate: ByteArray, keys: KeyPair): List<String> =
    FiscalDocumentBranchCases(certificate, keys).run()

private class FiscalDocumentBranchCases(certificate: ByteArray, keys: KeyPair) {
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
    private val document = parse(sample.xml)
    private val minimalRoot = "<NFe xmlns=\"http://www.portalfiscal.inf.br/nfe\">"

    fun run(): List<String> {
        wireCases()
        binaryCases()
        signedInfoCases()
        targetCases()
        return passed
    }

    private fun parse(xml: String): XmlDocument = SecureXmlReader.read(xml, limits) {}

    private fun target(
        label: String,
        snapshot: XmlDocument,
        reason: NfeTargetRejection,
        key: String = sample.key,
    ) {
        val failure = runCatching {
            NfeSigningTarget.select(snapshot, key, sample.model) {}
        }
            .exceptionOrNull()
        check(failure is NfeTargetException && failure.reason == reason) {
            failureDescription(label, failure)
        }
        passed.add(label)
    }

    private fun wire(label: String, reason: NfeWireRejection, action: () -> Unit) {
        val failure = runCatching(action).exceptionOrNull()
        check(failure is NfeWireException && failure.reason == reason) {
            failureDescription(label, failure)
        }
        passed.add(label)
    }

    private fun layout(label: String, reason: NfeSignatureLayoutRejection, action: () -> Unit) {
        val failure = runCatching(action).exceptionOrNull()
        check(failure is NfeSignatureLayoutException && failure.reason == reason) {
            failureDescription(label, failure)
        }
        passed.add(label)
    }

    private fun digestWith(value: String): String {
        val open = "<DigestValue>"
        val close = "</DigestValue>"
        check(open in signed && close in signed)
        return signed.substringBefore(open) + open + value + close + signed.substringAfter(close)
    }

    private fun readSigned(xml: String): NfeDocumentAdmission =
        NfeDocumentReader.read(
            xml = xml,
            form = NfeWireForm.SIGNED,
            invoice = identity,
            limits = limits,
        ) {}

    private fun wireCases() {
        val root = document.children.filterIsInstance<XmlElement>().single()
        wire("FISCAL_BRANCH_WRONG_ROOT_NAMESPACE", NfeWireRejection.DOCUMENT_NAMESPACE) {
            NfeWireNamespaces.check(parse("<NFe/>"), NfeWireForm.UNSIGNED) {}
        }
        wire("FISCAL_BRANCH_MISSING_OWNER_ORDINAL", NfeWireRejection.SIGNATURE_POSITION) {
            val input = parse("$minimalRoot<!-- fixture note --><infNFe/></NFe>")
            NfeWireNamespaces.check(
                document = input,
                form = NfeWireForm.UNSIGNED,
                rootName = "NFe",
                ownerPath = listOf(2),
            ) {}
        }
        wire("FISCAL_BRANCH_SIGNATURE_LOCAL_NAME_ONLY", NfeWireRejection.SIGNATURE_POSITION) {
            NfeWireNamespaces.check(parse("$minimalRoot<Signature/></NFe>"), NfeWireForm.SIGNED) {}
        }
        val signatureStub = """<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"/>"""
        wire("FISCAL_BRANCH_TWO_SIGNATURE_ELEMENTS", NfeWireRejection.SIGNATURE_POSITION) {
            NfeWireNamespaces.check(
                parse("$minimalRoot$signatureStub$signatureStub</NFe>"),
                NfeWireForm.SIGNED,
            ) {}
        }
        wire("FISCAL_BRANCH_ELEMENT_AFTER_SIGNATURE", NfeWireRejection.SIGNATURE_POSITION) {
            NfeWireNamespaces.check(
                parse("$minimalRoot$signatureStub<Extra/></NFe>"),
                NfeWireForm.SIGNED,
            ) {}
        }
        wire("FISCAL_BRANCH_MODEL_NAMESPACE_MISMATCH", NfeWireRejection.QUALIFIED_NAME) {
            val differentName =
                XmlName(
                    namespaceUri = SYNTHETIC_NAMESPACE,
                    localName = root.name.localName,
                    prefix = "",
                )
            NfeWireNamespaces.check(
                XmlDocument(listOf(root.copy(name = differentName))),
                NfeWireForm.UNSIGNED,
            ) {}
        }
        wire("FISCAL_BRANCH_MODEL_NAMESPACED_ATTRIBUTE", NfeWireRejection.QUALIFIED_NAME) {
            val attribute =
                XmlAttribute(
                    XmlName(namespaceUri = SYNTHETIC_NAMESPACE, localName = "fixture", prefix = ""),
                    "value",
                )
            val changed = root.copy(attributes = root.attributes + attribute)
            NfeWireNamespaces.check(XmlDocument(listOf(changed)), NfeWireForm.UNSIGNED) {}
        }
    }

    private fun binaryCases() {
        layout("FISCAL_BRANCH_SHORT_DIGEST", NfeSignatureLayoutRejection.BINARY_VALUE) {
            readSigned(digestWith("AQ=="))
        }
        layout("FISCAL_BRANCH_EMPTY_DIGEST", NfeSignatureLayoutRejection.BINARY_VALUE) {
            readSigned(digestWith(""))
        }
        layout("FISCAL_BRANCH_MISSING_ALGORITHM_ATTRIBUTE", NfeSignatureLayoutRejection.STRUCTURE) {
            val algorithm = Regex("""<SignatureMethod Algorithm="[^"]+">""")
            check(algorithm.containsMatchIn(signed))
            readSigned(signed.replaceFirst(algorithm, "<SignatureMethod>"))
        }
        layout("FISCAL_BRANCH_MISSING_DIGEST_CHILD", NfeSignatureLayoutRejection.STRUCTURE) {
            val digest = Regex("""<DigestValue>[^<]*</DigestValue>""")
            check(digest.containsMatchIn(signed))
            readSigned(signed.replaceFirst(digest, ""))
        }
    }

    private fun signedInfoCases() {
        val signature =
            parse(signed)
                .children
                .filterIsInstance<XmlElement>()
                .single()
                .children
                .filterIsInstance<XmlElement>()
                .single { it.name.localName == "Signature" }
        layout("FISCAL_BRANCH_WRONG_SIGNED_INFO_NAMESPACE", NfeSignatureLayoutRejection.STRUCTURE) {
            NfeSignatureLayout {}.read(changeSignedInfoNamespace(signature), "#NFe${sample.key}")
        }
        layout(
            "FISCAL_BRANCH_WRONG_ALGORITHM_ATTRIBUTE_NAMESPACE",
            NfeSignatureLayoutRejection.STRUCTURE,
        ) {
            NfeSignatureLayout {}.read(changeAlgorithmNamespace(signature), "#NFe${sample.key}")
        }
    }

    private fun targetCases() {
        target(
            "FISCAL_BRANCH_NO_TARGET_DOCUMENT",
            XmlDocument(emptyList()),
            NfeTargetRejection.WRONG_DOCUMENT,
        )
        target(
            "FISCAL_BRANCH_WRONG_TARGET_ELEMENT",
            parse("<Other/>"),
            NfeTargetRejection.WRONG_DOCUMENT,
        )
        target(
            "FISCAL_BRANCH_MISSING_INVOICE_INFORMATION",
            parse("$minimalRoot</NFe>"),
            NfeTargetRejection.MISPLACED_INVOICE_INFORMATION,
        )
        target(
            "FISCAL_BRANCH_REPEATED_INVOICE_INFORMATION",
            parse("$minimalRoot<infNFe/><infNFe/></NFe>"),
            NfeTargetRejection.MISPLACED_INVOICE_INFORMATION,
        )
        target(
            label = "FISCAL_BRANCH_SHORT_EXPECTED_ACCESS_KEY",
            snapshot = document,
            reason = NfeTargetRejection.INVALID_EXPECTED_ACCESS_KEY,
            key = sample.key.dropLast(1),
        )
        fun invoice(information: String): XmlDocument =
            parse(
                """$minimalRoot<infNFe Id="NFe${sample.key}" versao="4.00">$information</infNFe></NFe>""",
            )
        target(
            "FISCAL_BRANCH_MISSING_INVOICE_ID",
            parse("""$minimalRoot<infNFe versao="4.00"/></NFe>"""),
            NfeTargetRejection.ACCESS_KEY_MISMATCH,
        )
        target("FISCAL_BRANCH_MISSING_IDE", invoice(""), NfeTargetRejection.DOCUMENT_MODEL_MISMATCH)
        target(
            "FISCAL_BRANCH_MISSING_MODEL",
            invoice("<ide/>"),
            NfeTargetRejection.DOCUMENT_MODEL_MISMATCH,
        )
        target(
            "FISCAL_BRANCH_NON_TEXT_MODEL",
            invoice("<ide><mod><number/></mod></ide>"),
            NfeTargetRejection.DOCUMENT_MODEL_MISMATCH,
        )
    }
}

private const val SYNTHETIC_NAMESPACE = "urn:synthetic"
private const val SIGNED_INFO = "SignedInfo"

private fun failureDescription(label: String, failure: Throwable?): String =
    "$label: " + (failure?.toString() ?: "null")

private fun changeSignedInfoNamespace(signature: XmlElement): XmlElement =
    signature.copy(
        children =
            signature.children.map { node ->
                if (node is XmlElement && node.name.localName == SIGNED_INFO) {
                    node.copy(
                        name =
                            XmlName(
                                namespaceUri = SYNTHETIC_NAMESPACE,
                                localName = SIGNED_INFO,
                                prefix = "",
                            ),
                    )
                } else {
                    node
                }
            },
    )

private fun changeAlgorithmNamespace(signature: XmlElement): XmlElement =
    signature.copy(
        children =
            signature.children.map { node ->
                if (node is XmlElement && node.name.localName == SIGNED_INFO) {
                    node.copy(
                        children =
                            node.children.map { child ->
                                if (
                                    child is XmlElement &&
                                        child.name.localName == "CanonicalizationMethod"
                                ) {
                                    val namespaced =
                                        XmlAttribute(
                                            XmlName(
                                                namespaceUri = SYNTHETIC_NAMESPACE,
                                                localName = "Algorithm",
                                                prefix = "fixture",
                                            ),
                                            "algorithm",
                                        )
                                    child.copy(attributes = listOf(namespaced))
                                } else {
                                    child
                                }
                            },
                    )
                } else {
                    node
                }
            },
    )
