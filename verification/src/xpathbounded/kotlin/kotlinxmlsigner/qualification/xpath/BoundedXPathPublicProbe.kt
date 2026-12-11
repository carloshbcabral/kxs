package kotlinxmlsigner.qualification.xpath

import java.io.File
import java.security.KeyFactory
import java.security.spec.X509EncodedKeySpec
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadCoverageState
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureIdPolicy
import kotlinxmlsigner.XmlSignatureReferenceLimits
import kotlinxmlsigner.XmlSignatureReferenceRejection
import kotlinxmlsigner.XmlSignatureVerifier

private const val NAMESPACE = "urn:example:shipment"
private const val CASE_FIELDS = 4

private data class Case(
    val id: String,
    val isNested: Boolean,
    val maxAtoms: Int,
    val expected: String,
)

internal fun main(arguments: Array<String>): Unit = runBlocking {
    val root = File(arguments.first())
    val configured =
        arguments.drop(1).map { declaration ->
            val fields = declaration.split('|')
            require(fields.size == CASE_FIELDS && fields[0].matches(Regex("XP[0-9]{3}")))
            Case(
                id = fields[0],
                isNested = fields[1] == "nested",
                maxAtoms = fields[2].toInt(),
                expected = fields[3],
            )
        }
    val signer =
        KeyFactory.getInstance("RSA")
            .generatePublic(X509EncodedKeySpec(root.resolve("signer.spki").readBytes()))
    val idPolicy =
        XmlSignatureIdPolicy(listOf(XmlExpandedName(namespaceUri = "", localName = "Id")))
    for (case in configured) {
        val verifier =
            XmlSignatureVerifier(
                referenceLimits = XmlSignatureReferenceLimits(maxSelectionAtoms = case.maxAtoms),
            )
        val result =
            verifier.verify(
                xml = root.resolve(case.id + ".xml").readText(),
                key = signer,
                requiredPayload = requirement(case.isNested),
                idPolicy = idPolicy,
            )
        check(result is XmlSignatureChecked) { "${case.id} unexpected outcome: $result" }
        expectResult(case, result)
        System.out.println(case.id)
    }
}

private fun requirement(nested: Boolean) =
    XmlPayloadRequirement(
        XmlElementLocation(
            elementPath = if (nested) listOf(0, 0) else listOf(0),
            expectedName = XmlExpandedName(namespaceUri = NAMESPACE, localName = "Payload"),
            expectedParentName =
                XmlExpandedName(
                    namespaceUri = NAMESPACE,
                    localName = if (nested) "Group" else "Bundle",
                ),
        ),
    )

private fun expectResult(case: Case, result: XmlSignatureChecked) {
    val reference = result.references.single()
    check(result.signature == XmlSignatureCheckState.VALID) { "${case.id}: invalid SignedInfo" }
    if (case.expected == "selection-limit") {
        val failure = reference.failure as? XmlSignatureFailure.Reference
        check(
            reference.state == XmlSignatureCheckState.NOT_EVALUATED &&
                failure?.reason == XmlSignatureReferenceRejection.SELECTION_LIMIT &&
                result.integrity == XmlSignatureCheckState.NOT_EVALUATED &&
                result.coverage.state == XmlPayloadCoverageState.NOT_EVALUATED &&
                result.payload == null,
        ) {
            "${case.id}: unexpected operation budget outcome: $result"
        }
        return
    }
    check(case.expected == "match" || case.expected == "mismatch")
    val isMatch = case.expected == "match"
    val expectedCoverage =
        if (isMatch) XmlPayloadCoverageState.MATCH else XmlPayloadCoverageState.MISMATCH
    check(
        reference.state == XmlSignatureCheckState.VALID &&
            result.integrity == XmlSignatureCheckState.VALID,
    ) {
        "${case.id}: digest failed: $result"
    }
    check(result.coverage.state == expectedCoverage && (result.payload != null) == isMatch) {
        "${case.id}: expected $expectedCoverage, got ${result.coverage.state}"
    }
}
