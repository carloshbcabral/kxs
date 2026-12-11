package kotlinxmlsigner.verification.certificate

import kotlinxmlsigner.evidence.certificate.OfflinePathStatus

private const val BASELINE_SIGNER = "N_TSA"
private const val BASELINE_ISSUER = "N_INTER"
private const val BASELINE_ANCHOR = "N_ROOT"
private const val CHILD_ISSUER = "I_CHILD"
private const val DEEP_SIGNER = "TSA_DEEP"
private const val POLICY_SIGNER = "TSA_POLICY"
private const val POLICY_ISSUER = "I_POLICY"

internal data class SignedPathCase(
    val id: String,
    val signer: String,
    val path: List<String>,
    val anchor: String,
    val expected: OfflinePathStatus,
)

/** Genuine in-memory-factory RSA-SHA256 chains; every rejection has a matched positive. */
internal object OfflinePathSignedCases {
    fun all(): List<SignedPathCase> = ordinary() + constraintPairs() + extensionPairs()

    private fun ordinary(): List<SignedPathCase> =
        listOf(
            chain("P002.intermediate"),
            chain("P005.expired-anchor", anchor = "ROOT_EXPIRED"),
            chain("P013.valid-intermediate"),
            chain(
                "P013.expired-intermediate",
                issuer = "I_EXPIRED",
                expected = OfflinePathStatus.EXPIRED_AT_CALLER_DATE,
            ),
            chain("P014.valid-intermediate"),
            chain(
                "P014.not-yet-valid-intermediate",
                issuer = "I_NOT_YET",
                expected = OfflinePathStatus.NOT_YET_VALID_AT_CALLER_DATE,
            ),
            chain("P024.correct-order"),
            SignedPathCase(
                id = "P024.wrong-order",
                signer = BASELINE_SIGNER,
                path = listOf(BASELINE_SIGNER, CHILD_ISSUER, BASELINE_ISSUER),
                anchor = BASELINE_ANCHOR,
                expected = OfflinePathStatus.MISORDERED_PATH,
            ),
            chain("P025.complete-chain"),
            SignedPathCase(
                id = "P025.missing-nonterminal-issuer",
                signer = BASELINE_SIGNER,
                path = listOf(BASELINE_SIGNER, CHILD_ISSUER),
                anchor = BASELINE_ANCHOR,
                expected = OfflinePathStatus.INCOMPLETE_PATH,
            ),
            SignedPathCase(
                id = "P026.repeated-certificate-cycle",
                signer = BASELINE_SIGNER,
                path = listOf(BASELINE_SIGNER, BASELINE_ISSUER, BASELINE_SIGNER),
                anchor = BASELINE_ANCHOR,
                expected = OfflinePathStatus.DUPLICATE_PATH_CERTIFICATE,
            ),
            chain("P027.valid-leaf-signature"),
            SignedPathCase(
                id = "P027.invalid-leaf-issuer-signature",
                signer = "N_TSA_BAD_ISSUER_SIGNATURE",
                path = listOf("N_TSA_BAD_ISSUER_SIGNATURE", BASELINE_ISSUER),
                anchor = BASELINE_ANCHOR,
                expected = OfflinePathStatus.INVALID_SIGNATURE,
            ),
            chain("P028.valid-intermediate-signature"),
            chain(
                "P028.invalid-intermediate-signature",
                issuer = "I_BAD_ISSUER_SIGNATURE",
                expected = OfflinePathStatus.INVALID_SIGNATURE,
            ),
        )

    private fun constraintPairs(): List<SignedPathCase> =
        listOf(
            chain("P029.ca-true", issuer = "I_CA_TRUE_NO_PATHLEN"),
            chain(
                "P029.ca-false",
                issuer = "I_CA_FALSE",
                expected = OfflinePathStatus.INVALID_CONSTRAINTS,
            ),
            chain("P030.key-cert-sign-present"),
            chain(
                "P030.key-cert-sign-absent",
                issuer = "I_NO_KEY_CERT_SIGN",
                expected = OfflinePathStatus.INVALID_CONSTRAINTS,
            ),
            SignedPathCase(
                id = "P031.path-length-accepted",
                signer = DEEP_SIGNER,
                path = listOf(DEEP_SIGNER, CHILD_ISSUER, "I_PARENT_ONE"),
                anchor = BASELINE_ANCHOR,
                expected = OfflinePathStatus.PATH_ACCEPTED,
            ),
            SignedPathCase(
                id = "P031.path-length-exceeded",
                signer = DEEP_SIGNER,
                path = listOf(DEEP_SIGNER, CHILD_ISSUER, "I_PARENT_ZERO"),
                anchor = BASELINE_ANCHOR,
                expected = OfflinePathStatus.INVALID_CONSTRAINTS,
            ),
            chain("P032.permitted-subtree-matched", issuer = "I_NC_PERMITTED"),
            chain("P033.permitted-positive", issuer = "I_NC_PERMITTED"),
            chain(
                "P033.permitted-subtree-violated",
                issuer = "I_NC_VIOLATED",
                expected = OfflinePathStatus.INVALID_CONSTRAINTS,
            ),
            chain("P034.excluded-subtree-not-matched", issuer = "I_NC_EXCLUDED_MISS"),
            chain(
                "P034.excluded-subtree-matched",
                issuer = "I_NC_EXCLUDED",
                expected = OfflinePathStatus.INVALID_CONSTRAINTS,
            ),
        )

    private fun extensionPairs(): List<SignedPathCase> =
        listOf(
            SignedPathCase(
                id = "P035.required-policy-present",
                signer = POLICY_SIGNER,
                path = listOf(POLICY_SIGNER, POLICY_ISSUER),
                anchor = BASELINE_ANCHOR,
                expected = OfflinePathStatus.PATH_ACCEPTED,
            ),
            SignedPathCase(
                id = "P036.policy-present-positive",
                signer = POLICY_SIGNER,
                path = listOf(POLICY_SIGNER, POLICY_ISSUER),
                anchor = BASELINE_ANCHOR,
                expected = OfflinePathStatus.PATH_ACCEPTED,
            ),
            chain(
                "P036.required-policy-absent",
                issuer = POLICY_ISSUER,
                expected = OfflinePathStatus.INVALID_CONSTRAINTS,
            ),
            chain("P037.unknown-noncritical-positive", issuer = "I_UNKNOWN_NONCRITICAL"),
            chain(
                "P037.unknown-critical-rejected",
                issuer = "I_UNKNOWN_CRITICAL",
                expected = OfflinePathStatus.INVALID_CONSTRAINTS,
            ),
            chain("P038.unknown-noncritical-accepted", issuer = "I_UNKNOWN_NONCRITICAL"),
        )

    private fun chain(
        id: String,
        issuer: String = BASELINE_ISSUER,
        anchor: String = BASELINE_ANCHOR,
        expected: OfflinePathStatus = OfflinePathStatus.PATH_ACCEPTED,
    ): SignedPathCase =
        SignedPathCase(
            id = id,
            signer = BASELINE_SIGNER,
            path = listOf(BASELINE_SIGNER, issuer),
            anchor = anchor,
            expected = expected,
        )
}
