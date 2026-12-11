package kotlinxmlsigner.verification.certificate

import kotlinxmlsigner.evidence.certificate.OfflinePathStatus

private const val ANCHOR_RSA = "H_RSA_ROOT"
private const val SIGNER_P256 = "H_P256_ROOT_TSA"
private const val SIGNER_P384 = "H_P384_ROOT_TSA"
private const val SIGNER_P521 = "H_P521_ROOT_TSA"
private const val SIGNER_RSA = "H_RSA_ROOT_TSA"

/** Frozen policy-derived expectations; observed outcomes must never replace them. */
internal data class HardeningPathCase(
    val id: String,
    val signer: String,
    val anchor: String,
    val expected: OfflinePathStatus,
)

internal object HardeningPathCases {
    fun all(): List<HardeningPathCase> = constraintCases() + pointCases()

    private fun constraintCases(): List<HardeningPathCase> =
        listOf(
            HardeningPathCase(
                id = "P073.nameConstraints.absent",
                signer = SIGNER_RSA,
                anchor = ANCHOR_RSA,
                expected = OfflinePathStatus.PATH_ACCEPTED,
            ),
            HardeningPathCase(
                id = "P073.nameConstraints.present",
                signer = SIGNER_RSA,
                anchor = "H_RSA_ROOT_NAME_CONSTRAINTS",
                expected = OfflinePathStatus.UNSUPPORTED_CONFIGURATION,
            ),
            HardeningPathCase(
                id = "P073.policyMappings.absent",
                signer = SIGNER_RSA,
                anchor = ANCHOR_RSA,
                expected = OfflinePathStatus.PATH_ACCEPTED,
            ),
            HardeningPathCase(
                id = "P073.policyMappings.present",
                signer = SIGNER_RSA,
                anchor = "H_RSA_ROOT_POLICY_MAPPINGS",
                expected = OfflinePathStatus.UNSUPPORTED_CONFIGURATION,
            ),
            HardeningPathCase(
                id = "P073.policyConstraints.absent",
                signer = SIGNER_RSA,
                anchor = ANCHOR_RSA,
                expected = OfflinePathStatus.PATH_ACCEPTED,
            ),
            HardeningPathCase(
                id = "P073.policyConstraints.present",
                signer = SIGNER_RSA,
                anchor = "H_RSA_ROOT_POLICY_CONSTRAINTS",
                expected = OfflinePathStatus.UNSUPPORTED_CONFIGURATION,
            ),
            HardeningPathCase(
                id = "P073.inhibitAnyPolicy.absent",
                signer = SIGNER_RSA,
                anchor = ANCHOR_RSA,
                expected = OfflinePathStatus.PATH_ACCEPTED,
            ),
            HardeningPathCase(
                id = "P073.inhibitAnyPolicy.present",
                signer = SIGNER_RSA,
                anchor = "H_RSA_ROOT_INHIBIT_ANY_POLICY",
                expected = OfflinePathStatus.UNSUPPORTED_CONFIGURATION,
            ),
        )

    private fun pointCases(): List<HardeningPathCase> =
        listOf(
            HardeningPathCase(
                id = "P074.P256.valid65",
                signer = SIGNER_P256,
                anchor = "H_P256_ROOT",
                expected = OfflinePathStatus.PATH_ACCEPTED,
            ),
            HardeningPathCase(
                id = "P074.P256.empty",
                signer = SIGNER_P256,
                anchor = "H_P256_ROOT_EMPTY",
                expected = OfflinePathStatus.DISALLOWED_KEY,
            ),
            HardeningPathCase(
                id = "P074.P256.over66",
                signer = SIGNER_P256,
                anchor = "H_P256_ROOT_OVER_CAP",
                expected = OfflinePathStatus.DISALLOWED_KEY,
            ),
            HardeningPathCase(
                id = "P074.P384.valid97",
                signer = SIGNER_P384,
                anchor = "H_P384_ROOT",
                expected = OfflinePathStatus.PATH_ACCEPTED,
            ),
            HardeningPathCase(
                id = "P074.P384.empty",
                signer = SIGNER_P384,
                anchor = "H_P384_ROOT_EMPTY",
                expected = OfflinePathStatus.DISALLOWED_KEY,
            ),
            HardeningPathCase(
                id = "P074.P384.over98",
                signer = SIGNER_P384,
                anchor = "H_P384_ROOT_OVER_CAP",
                expected = OfflinePathStatus.DISALLOWED_KEY,
            ),
            HardeningPathCase(
                id = "P074.P521.valid133",
                signer = SIGNER_P521,
                anchor = "H_P521_ROOT",
                expected = OfflinePathStatus.PATH_ACCEPTED,
            ),
            HardeningPathCase(
                id = "P074.P521.empty",
                signer = SIGNER_P521,
                anchor = "H_P521_ROOT_EMPTY",
                expected = OfflinePathStatus.DISALLOWED_KEY,
            ),
            HardeningPathCase(
                id = "P074.P521.over134",
                signer = SIGNER_P521,
                anchor = "H_P521_ROOT_OVER_CAP",
                expected = OfflinePathStatus.DISALLOWED_KEY,
            ),
        )
}
