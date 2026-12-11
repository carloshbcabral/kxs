package kotlinxmlsigner.privatefixtures.multireference

import kotlinxmlsigner.XmlPayloadCoverageState
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureLimits
import kotlinxmlsigner.XmlSignatureVerifier

internal class MultiVerificationBudgetCases(private val fixture: MultiFixture) {
    private val original: MultiOriginal
        get() = checkNotNull(fixture.originals["A01"])

    suspend fun run(): Unit {
        referenceCount()
        cumulativeBytes()
        transformCount()
    }

    private suspend fun referenceCount(): Unit =
        fixture.row("E10") {
            val verifier =
                XmlSignatureVerifier(
                    signatureLimits = XmlSignatureLimits(maxReferences = 1),
                    workerDispatcher = fixture.worker,
                )
            multiVerificationFailure(
                fixture.verify(
                    xml = original.xml,
                    key = original.pair.public,
                    requirement = multiRequirement("A", 0),
                    selectedVerifier = verifier,
                ),
                "SIGNATURE.REFERENCE_COUNT_LIMIT",
            )
            listOf("SIGNATURE.REFERENCE_COUNT_LIMIT", MULTI_PAYLOAD_ABSENT)
        }

    private suspend fun cumulativeBytes(): Unit =
        fixture.row("E11") {
            val verifier =
                XmlSignatureVerifier(
                    signatureLimits =
                        XmlSignatureLimits(
                            maxCanonicalBytes = MultiGoldens.VERIFICATION_CANONICAL_BYTES - 1,
                        ),
                    workerDispatcher = fixture.worker,
                )
            val checked =
                multiChecked(
                    fixture.verify(
                        xml = original.xml,
                        key = original.pair.public,
                        requirement = multiRequirement("A", 0),
                        selectedVerifier = verifier,
                    ),
                )
            check(
                checked.signature == XmlSignatureCheckState.VALID &&
                    checked.integrity == XmlSignatureCheckState.NOT_EVALUATED,
            )
            check(
                checked.references.size == 2 &&
                    checked.references[0].state == XmlSignatureCheckState.VALID,
            )
            check(checked.references[0].index == 0 && checked.references[0].failure == null)
            check(checked.references[0].canonicalization?.uri == MULTI_EXCLUSIVE)
            check(checked.references[1].state == XmlSignatureCheckState.NOT_EVALUATED)
            check(
                checked.references[1].index == 1 && checked.references[1].canonicalization == null,
            )
            check(
                multiFailure(checkNotNull(checked.references[1].failure)) ==
                    "SIGNATURE.CANONICAL_BYTES_LIMIT",
            )
            check(
                checked.coverage.state == XmlPayloadCoverageState.NOT_EVALUATED &&
                    checked.payload == null,
            )
            check(checked.coverage.failure == null && checked.coverage.witness == null)
            listOf(
                "SIGNATURE=VALID",
                "REFERENCE1=SIGNATURE.CANONICAL_BYTES_LIMIT",
                MULTI_PAYLOAD_ABSENT,
            )
        }

    private suspend fun transformCount(): Unit =
        fixture.row("E12") {
            val verifier =
                XmlSignatureVerifier(
                    signatureLimits = XmlSignatureLimits(maxTransformsPerReference = 0),
                    workerDispatcher = fixture.worker,
                )
            multiVerificationFailure(
                fixture.verify(
                    xml = original.xml,
                    key = original.pair.public,
                    requirement = multiRequirement("A", 0),
                    selectedVerifier = verifier,
                ),
                "SIGNATURE.TRANSFORM_COUNT_LIMIT",
            )
            listOf("SIGNATURE.TRANSFORM_COUNT_LIMIT", MULTI_PAYLOAD_ABSENT)
        }
}
