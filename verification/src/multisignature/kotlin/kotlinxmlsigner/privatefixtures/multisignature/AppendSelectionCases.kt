package kotlinxmlsigner.privatefixtures.multisignature

import kotlinxmlsigner.XmlSignatureSelection

internal class AppendSelectionCases(private val fixture: AppendFixture) {
    private val original: AppendDocument
        get() = checkNotNull(fixture.documents["P01"])

    suspend fun run(): Unit {
        unique()
        wrongValue()
        malformed()
        swapped()
        duplicate()
    }

    private suspend fun unique(): Unit =
        fixture.row("S01") {
            val selected = appendVerification(original.xml, original.oldSigner)
            appendVerifyRejected(
                fixture.verify(selected.copy(selection = XmlSignatureSelection.Unique)),
                APPEND_SELECTION_FAILURE,
            )
            appendBothValid(fixture, original)
            listOf("UNIQUE_REJECTED=true", "EXACT_OLD_VALID=true", "EXACT_NEW_VALID=true")
        }

    private suspend fun wrongValue(): Unit =
        fixture.row("S02") {
            val xml = appendChangeSignature(original.xml, 1, ::appendWrongValue)
            appendValid(
                fixture.verify(appendVerification(xml, original.oldSigner)),
                original.oldSigner.targets,
            )
            appendInvalidSignature(
                fixture.verify(appendVerification(xml, original.newSigner)),
                original.newSigner.targets.size,
            )
            listOf(
                "OLD_SELECTED_VALID=true",
                "NEW_SIGNATURE_INVALID=true",
                "NEW_PAYLOAD_ABSENT=true",
                "GLOBAL_SUCCESS_NOT_INFERRED=true",
            )
        }

    private suspend fun malformed(): Unit =
        fixture.row("S03") {
            val xml =
                appendChangeSignature(original.xml, 1) {
                    "<kxsds:Signature xmlns:kxsds=\"$APPEND_DS\"></kxsds:Signature>"
                }
            appendValid(
                fixture.verify(appendVerification(xml, original.oldSigner)),
                original.oldSigner.targets,
            )
            appendVerifyRejected(
                fixture.verify(appendVerification(xml, original.newSigner)),
                "SIGNATURE.STRUCTURE",
            )
            listOf(
                "OLD_EXPLICIT_SELECTION_VALID=true",
                "MALFORMED_SELECTED_REJECTED=true",
                "ALL_SIGNATURE_SUCCESS_NOT_CLAIMED=true",
            )
        }

    private suspend fun swapped(): Unit =
        fixture.row("S04") {
            val signatures = appendSignatures(original.xml)
            val xml =
                appendReplaceOnce(
                    xml = original.xml,
                    old = signatures.joinToString(""),
                    replacement = signatures.reversed().joinToString(""),
                )
            for (signer in listOf(original.oldSigner, original.newSigner)) {
                appendInvalidSignature(
                    fixture.verify(appendVerification(xml, signer)),
                    signer.targets.size,
                )
            }
            listOf(
                "EXPECTED_PATHS_UNCHANGED=true",
                "DISTINCT_KEYS=true",
                "NO_KEY_SEARCH_FALLBACK=true",
                "PAYLOADS_ABSENT=true",
            )
        }

    private suspend fun duplicate(): Unit =
        fixture.row("S05") {
            val old = appendSignatures(original.xml).first()
            val xml =
                appendReplaceOnce(
                    xml = original.xml,
                    old = "</e:Envelope>",
                    replacement = old + "</e:Envelope>",
                )
            appendValid(
                fixture.verify(appendVerification(xml, original.oldSigner)),
                original.oldSigner.targets,
            )
            val duplicate = original.oldSigner.copy(slot = AppendTotals.DUPLICATE_SLOT)
            appendValid(fixture.verify(appendVerification(xml, duplicate)), duplicate.targets)
            listOf(
                "EXACT_ORIGINAL_SCOPE_VALID=true",
                "EXACT_DUPLICATE_SCOPE_VALID=true",
                "SAME_SIGNATURE_BYTES=true",
                "SECOND_SIGNER_OR_APPROVAL_NOT_INFERRED=true",
            )
        }
}
