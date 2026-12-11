package kotlinxmlsigner.privatefixtures.multisignature

import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.XmlSameDocumentSignatureOptions

internal class AppendTopologyCases(private val fixture: AppendFixture) {
    private val guard = AppendGuardCases(fixture)

    suspend fun run(): Unit {
        signatureTarget()
        duplicateId()
        wrongLocation()
        external()
        parameters()
        cumulative()
    }

    private suspend fun signatureTarget(): Unit {
        val request = fixture.request()
        val opening = "<kxsds:Signature xmlns:kxsds=\"$APPEND_DS\">"
        val xml =
            appendReplaceOnce(
                xml = request.xml,
                old = opening,
                replacement = opening.dropLast(1) + " Id=\"S\">",
            )
        val target =
            XmlSameDocumentReferenceTarget("#S", appendSelection(AppendTotals.OLD_SLOT).location)
        guard.rejected(
            id = "N07",
            reason = APPEND_UNSUPPORTED,
            request =
                request.copy(xml = xml, options = XmlSameDocumentSignatureOptions(listOf(target))),
        )
    }

    private suspend fun duplicateId(): Unit {
        val request = fixture.request()
        val xml = appendReplaceOnce(xml = request.xml, old = "Id=\"C\"", replacement = "Id=\"A\"")
        guard.rejected(
            id = "N08",
            reason = "REFERENCE.DUPLICATE_ID",
            request = request.copy(xml = xml),
        )
    }

    private suspend fun wrongLocation(): Unit {
        val request = fixture.request()
        val wrong = XmlSameDocumentReferenceTarget("#A", appendLocation("B"))
        guard.rejected(
            id = "N09",
            reason = "REFERENCE.LOCATION_MISMATCH",
            request = request.copy(options = XmlSameDocumentSignatureOptions(listOf(wrong))),
        )
    }

    private suspend fun external(): Unit {
        val request = fixture.request()
        val target =
            XmlSameDocumentReferenceTarget("https://invalid.example/payload", appendLocation("A"))
        guard.rejected(
            id = "N10",
            reason = APPEND_UNSUPPORTED,
            request = request.copy(options = XmlSameDocumentSignatureOptions(listOf(target))),
        )
    }

    private suspend fun parameters(): Unit {
        val request = fixture.request()
        val opening = "<kxsds:CanonicalizationMethod Algorithm=\"$APPEND_EXCLUSIVE\">"
        val parameter =
            """<ec:InclusiveNamespaces xmlns:ec="$APPEND_EXCLUSIVE" PrefixList=""></ec:InclusiveNamespaces>"""
        guard.rejected(
            id = "N11",
            reason = "SIGNATURE.UNSUPPORTED_PARAMETERS",
            request =
                request.copy(
                    xml =
                        appendReplaceOnce(
                            xml = request.xml,
                            old = opening,
                            replacement = opening + parameter,
                        ),
                ),
        )
    }

    private suspend fun cumulative(): Unit =
        fixture.row("N12") {
            val probe = AppendPrivateProbe()
            val request = fixture.request().copy(privateKey = probe)
            val creator = appendBoundedCreator(fixture, AppendGoldens.RESERVED_BYTES)
            appendRejected(fixture.append(request, creator), APPEND_CANONICAL_LIMIT)
            appendNoPrivate(probe)
            check(AppendGoldens.RESERVED_BYTES >= AppendGoldens.VERIFICATION_BYTES)
            check(AppendGoldens.RESERVED_BYTES < AppendGoldens.CANONICAL_BYTES)
            listOf(
                APPEND_CANONICAL_LIMIT,
                "INDIVIDUAL_OLD=1130",
                "INDIVIDUAL_NEW_CREATION=2260",
                "COMPOUND_REQUIRED=5784",
                "PRIVATE_READS=0",
                "NO_BUDGET_RESET=true",
            )
        }
}
