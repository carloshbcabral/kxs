package kotlinxmlsigner.verification.certificate

import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Instant
import kotlinxmlsigner.evidence.certificate.OfflinePathStatus

internal enum class ExistingPathInput {
    DIRECT,
    ROOT_AND_UNRELATED,
    UNRELATED_AND_ROOT,
    NO_ANCHORS,
    EMPTY_PATH,
    UNRELATED_ONLY,
    DIFFERENT_LEAF,
    LEAF_ANCHOR,
    ANCHOR_IN_PATH,
    DUPLICATE_PATH,
    DUPLICATE_ANCHOR,
    EMPTY_ANCHOR,
    EMPTY_LEAF,
    TRAILING_ANCHOR,
    NONCANONICAL_ANCHOR,
    DETACHED_RESULT,
    PROVIDER_IDENTITIES,
    UNASSESSED_AXES,
}

internal data class ExistingPathCase(
    val id: String,
    val input: ExistingPathInput,
    val date: Instant,
    val expected: OfflinePathStatus,
)

/** Fixed public DER from the existing RFC3161 corpus; no key or wall clock is consulted. */
internal object OfflinePathExistingCases {
    private val start = Instant.parse("2026-01-01T00:00:00Z")
    private val end = Instant.parse("2026-12-31T23:59:59Z")
    private val middle = Instant.parse("2026-06-01T00:00:00Z")

    fun all(): List<ExistingPathCase> =
        positive() + boundaries() + structural() + encodingInputs() + resultChecks()

    private fun positive(): List<ExistingPathCase> =
        listOf(
            row("P001.direct", ExistingPathInput.DIRECT),
            row("P003.matching-and-unrelated", ExistingPathInput.ROOT_AND_UNRELATED),
            row("P004.root-first", ExistingPathInput.ROOT_AND_UNRELATED),
            row("P004.root-last", ExistingPathInput.UNRELATED_AND_ROOT),
            row("P006.historical-valid", ExistingPathInput.DIRECT, start),
            row(
                id = "P006.historical-not-yet-valid",
                input = ExistingPathInput.DIRECT,
                date = Instant.parse("2025-06-01T00:00:00Z"),
                reason = OfflinePathStatus.NOT_YET_VALID_AT_CALLER_DATE,
            ),
        )

    private fun boundaries(): List<ExistingPathCase> =
        listOf(
            row("P007.not-before-inclusive", ExistingPathInput.DIRECT, start),
            row("P008.not-after-inclusive", ExistingPathInput.DIRECT, end),
            row("P009.not-before-plus-1ns", ExistingPathInput.DIRECT, start + 1.nanoseconds),
            row("P010.not-after-minus-1ns", ExistingPathInput.DIRECT, end - 1.nanoseconds),
            row(
                id = "P011.not-before-minus-1ns",
                input = ExistingPathInput.DIRECT,
                date = start - 1.nanoseconds,
                reason = OfflinePathStatus.NOT_YET_VALID_AT_CALLER_DATE,
            ),
            row(
                id = "P012.not-after-plus-1ns",
                input = ExistingPathInput.DIRECT,
                date = end + 1.nanoseconds,
                reason = OfflinePathStatus.EXPIRED_AT_CALLER_DATE,
            ),
            row(
                id = "P015.platform-date-overflow",
                input = ExistingPathInput.DIRECT,
                date = Instant.fromEpochSeconds(Long.MAX_VALUE),
                reason = OfflinePathStatus.DATE_OUT_OF_RANGE,
            ),
        )

    private fun structural(): List<ExistingPathCase> =
        listOf(
            row(
                "P016.no-anchors",
                ExistingPathInput.NO_ANCHORS,
                reason = OfflinePathStatus.NO_ANCHORS,
            ),
            row(
                "P017.empty-path",
                ExistingPathInput.EMPTY_PATH,
                reason = OfflinePathStatus.EMPTY_PATH,
            ),
            row(
                "P018.unrelated-anchor",
                ExistingPathInput.UNRELATED_ONLY,
                reason = OfflinePathStatus.UNRESOLVED_ISSUER,
            ),
            row(
                "P019.different-leaf",
                ExistingPathInput.DIFFERENT_LEAF,
                reason = OfflinePathStatus.LEAF_MISMATCH,
            ),
            row(
                "P020.leaf-as-anchor",
                ExistingPathInput.LEAF_ANCHOR,
                reason = OfflinePathStatus.LEAF_AS_ANCHOR,
            ),
            row(
                "P021.anchor-in-path",
                ExistingPathInput.ANCHOR_IN_PATH,
                reason = OfflinePathStatus.ANCHOR_IN_PATH,
            ),
            row(
                "P022.duplicate-path",
                ExistingPathInput.DUPLICATE_PATH,
                reason = OfflinePathStatus.DUPLICATE_PATH_CERTIFICATE,
            ),
            row(
                "P023.duplicate-anchor",
                ExistingPathInput.DUPLICATE_ANCHOR,
                reason = OfflinePathStatus.DUPLICATE_ANCHOR,
            ),
        )

    private fun encodingInputs(): List<ExistingPathCase> =
        listOf(
            row(
                "P052.empty-anchor-bytes",
                ExistingPathInput.EMPTY_ANCHOR,
                reason = OfflinePathStatus.INPUT_LIMIT,
            ),
            row(
                "P052.empty-path-bytes",
                ExistingPathInput.EMPTY_LEAF,
                reason = OfflinePathStatus.INPUT_LIMIT,
            ),
            row(
                "P053.trailing-anchor-bytes",
                ExistingPathInput.TRAILING_ANCHOR,
                reason = OfflinePathStatus.INVALID_CERTIFICATE,
            ),
            row(
                "P053.noncanonical-anchor-length",
                ExistingPathInput.NONCANONICAL_ANCHOR,
                reason = OfflinePathStatus.INVALID_CERTIFICATE,
            ),
        )

    private fun resultChecks(): List<ExistingPathCase> =
        listOf(
            row("P059.detached-result-arrays", ExistingPathInput.DETACHED_RESULT),
            row("P064.provider-identities", ExistingPathInput.PROVIDER_IDENTITIES),
            row("P071.unassessed-trust-axes", ExistingPathInput.UNASSESSED_AXES),
        )

    private fun row(
        id: String,
        input: ExistingPathInput,
        date: Instant = middle,
        reason: OfflinePathStatus = OfflinePathStatus.PATH_ACCEPTED,
    ): ExistingPathCase = ExistingPathCase(id = id, input = input, date = date, expected = reason)
}
