package kotlinxmlsigner.privatefixtures.multisignature

import kotlinxmlsigner.XmlSignatureCheckState

internal class AppendTamperCases(private val fixture: AppendFixture) {
    suspend fun run(): Unit {
        shared()
        disjoint()
        unsignedAncestor()
    }

    private suspend fun shared(): Unit =
        fixture.row("T01") {
            val original = checkNotNull(fixture.documents["P01"])
            val xml =
                appendReplaceOnce(xml = original.xml, old = ">alpha<", replacement = ">changed<")
            for (signer in listOf(original.oldSigner, original.newSigner)) {
                appendInvalidReference(
                    fixture.verify(appendVerification(xml, signer)),
                    listOf(XmlSignatureCheckState.INVALID, XmlSignatureCheckState.VALID),
                )
            }
            listOf(
                "BOTH_SIGNATURE_VALUES_VALID=true",
                "BOTH_A_REFERENCES_INVALID=true",
                "PAYLOADS_ABSENT=true",
            )
        }

    private suspend fun disjoint(): Unit =
        fixture.row("T02") {
            val original = checkNotNull(fixture.documents["P14"])
            val xml =
                appendReplaceOnce(xml = original.xml, old = ">beta<", replacement = ">changed<")
            appendValid(
                fixture.verify(appendVerification(xml, original.oldSigner)),
                original.oldSigner.targets,
            )
            appendInvalidReference(
                fixture.verify(appendVerification(xml, original.newSigner)),
                listOf(XmlSignatureCheckState.INVALID),
            )
            listOf(
                "OLD_A_VALID=true",
                "NEW_B_REFERENCE_INVALID=true",
                "NO_CROSS_SIGNATURE_REPAIR=true",
            )
        }

    private suspend fun unsignedAncestor(): Unit =
        fixture.row("T03") {
            val original = checkNotNull(fixture.documents["P01"])
            val xml =
                appendReplaceOnce(
                    xml = original.xml,
                    old = "stamp=\"unsigned\"",
                    replacement = "stamp=\"changed\"",
                )
            for (signer in listOf(original.oldSigner, original.newSigner)) {
                appendCoverageFailure(fixture.verify(appendVerification(xml, signer, "Body")))
            }
            listOf(
                "BOTH_INTEGRITIES_VALID=true",
                "UNSIGNED_BODY_NOT_ADMITTED=true",
                "NO_UNION_COVERAGE=true",
            )
        }
}
