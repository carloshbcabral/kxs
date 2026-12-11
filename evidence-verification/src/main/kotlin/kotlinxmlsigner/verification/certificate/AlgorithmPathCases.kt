package kotlinxmlsigner.verification.certificate

import kotlinxmlsigner.evidence.certificate.OfflinePathStatus

internal enum class AlgorithmParameter {
    ABSENT,
    NULL,
    INTEGER,
    PSS,
}

internal enum class AlgorithmRoot {
    RSA,
    P256,
    P384,
    P521,
}

internal data class AlgorithmPathCase(
    val id: String,
    val certificate: String,
    val root: AlgorithmRoot,
    val actualSignature: String,
    val innerOid: String,
    val innerParameter: AlgorithmParameter,
    val outerOid: String = innerOid,
    val outerParameter: AlgorithmParameter = innerParameter,
    val expected: OfflinePathStatus = OfflinePathStatus.PATH_ACCEPTED,
    val isWellFormedSignatureRepresentation: Boolean = true,
)

/** Frozen expectations precede execution; provider observations never set these values. */
internal object AlgorithmPathCases {
    private const val CASE_COUNT = 30
    private const val RSA_SHA256_OID = "1.2.840.113549.1.1.11"
    private const val ECDSA_SHA256_OID = "1.2.840.10045.4.3.2"
    private const val RSA_SHA256_SIGNATURE = "SHA256withRSA"
    private val rsa =
        listOf(
            256 to RSA_SHA256_OID,
            384 to "1.2.840.113549.1.1.12",
            512 to "1.2.840.113549.1.1.13",
        )
    private val ec =
        listOf(
            256 to ECDSA_SHA256_OID,
            384 to "1.2.840.10045.4.3.3",
            512 to "1.2.840.10045.4.3.4",
        )

    fun all(): List<AlgorithmPathCase> =
        (rsaPositives() + ecPositives() + unsupported() + mismatches() + invalidParameters())
            .also { cases ->
                check(
                    cases.size == CASE_COUNT &&
                        cases.map { it.id }.toSet().size == CASE_COUNT &&
                        cases.map { it.certificate }.toSet().size == CASE_COUNT,
                )
            }

    private fun rsaPositives(): List<AlgorithmPathCase> = buildList {
        for ((bits, oid) in rsa) {
            for (parameter in listOf(AlgorithmParameter.NULL, AlgorithmParameter.ABSENT)) {
                add(
                    AlgorithmPathCase(
                        id = "P039.rsa-sha$bits-${parameter.name.lowercase()}",
                        certificate = "A_RSA_SHA${bits}_${parameter.name}",
                        root = AlgorithmRoot.RSA,
                        actualSignature = "SHA${bits}withRSA",
                        innerOid = oid,
                        innerParameter = parameter,
                    ),
                )
            }
        }
    }

    private fun ecPositives(): List<AlgorithmPathCase> = buildList {
        for (root in listOf(AlgorithmRoot.P256, AlgorithmRoot.P384, AlgorithmRoot.P521)) {
            for ((bits, oid) in ec) {
                add(
                    AlgorithmPathCase(
                        id = "P040.${root.name.lowercase()}-sha$bits",
                        certificate = "A_${root.name}_SHA$bits",
                        root = root,
                        actualSignature = "SHA${bits}withECDSA",
                        innerOid = oid,
                        innerParameter = AlgorithmParameter.ABSENT,
                    ),
                )
            }
        }
    }

    private fun unsupported(): List<AlgorithmPathCase> =
        listOf(
            AlgorithmPathCase(
                id = "P041.sha1-rsa",
                certificate = "A_RSA_SHA1",
                root = AlgorithmRoot.RSA,
                actualSignature = "SHA1withRSA",
                innerOid = "1.2.840.113549.1.1.5",
                innerParameter = AlgorithmParameter.NULL,
                expected = OfflinePathStatus.UNSUPPORTED_ALGORITHM,
            ),
            AlgorithmPathCase(
                id = "P041.md5-rsa",
                certificate = "A_RSA_MD5",
                root = AlgorithmRoot.RSA,
                actualSignature = "MD5withRSA",
                innerOid = "1.2.840.113549.1.1.4",
                innerParameter = AlgorithmParameter.NULL,
                expected = OfflinePathStatus.UNSUPPORTED_ALGORITHM,
            ),
            AlgorithmPathCase(
                id = "P041.dsa-identifier",
                certificate = "A_DSA_IDENTIFIER",
                root = AlgorithmRoot.RSA,
                actualSignature = RSA_SHA256_SIGNATURE,
                innerOid = "1.2.840.10040.4.3",
                innerParameter = AlgorithmParameter.ABSENT,
                expected = OfflinePathStatus.UNSUPPORTED_ALGORITHM,
                isWellFormedSignatureRepresentation = false,
            ),
            AlgorithmPathCase(
                id = "P041.unknown-identifier",
                certificate = "A_UNKNOWN_IDENTIFIER",
                root = AlgorithmRoot.RSA,
                actualSignature = RSA_SHA256_SIGNATURE,
                innerOid = "1.2.3.999",
                innerParameter = AlgorithmParameter.ABSENT,
                expected = OfflinePathStatus.UNSUPPORTED_ALGORITHM,
                isWellFormedSignatureRepresentation = false,
            ),
            AlgorithmPathCase(
                id = "P042.pss-sha256",
                certificate = "A_RSA_PSS_SHA256",
                root = AlgorithmRoot.RSA,
                actualSignature = "RSASSA-PSS",
                innerOid = "1.2.840.113549.1.1.10",
                innerParameter = AlgorithmParameter.PSS,
                expected = OfflinePathStatus.UNSUPPORTED_ALGORITHM,
            ),
        )

    private fun mismatches(): List<AlgorithmPathCase> =
        listOf(
            AlgorithmPathCase(
                id = "P046.rsa-oid-disagreement",
                certificate = "A_RSA_OID_MISMATCH",
                root = AlgorithmRoot.RSA,
                actualSignature = RSA_SHA256_SIGNATURE,
                innerOid = RSA_SHA256_OID,
                innerParameter = AlgorithmParameter.NULL,
                outerOid = "1.2.840.113549.1.1.12",
                expected = OfflinePathStatus.INVALID_CERTIFICATE,
                isWellFormedSignatureRepresentation = false,
            ),
            AlgorithmPathCase(
                id = "P046.ec-oid-disagreement",
                certificate = "A_EC_OID_MISMATCH",
                root = AlgorithmRoot.P256,
                actualSignature = "SHA256withECDSA",
                innerOid = ECDSA_SHA256_OID,
                innerParameter = AlgorithmParameter.ABSENT,
                outerOid = "1.2.840.10045.4.3.3",
                expected = OfflinePathStatus.INVALID_CERTIFICATE,
                isWellFormedSignatureRepresentation = false,
            ),
            AlgorithmPathCase(
                id = "P046.rsa-null-absent-disagreement",
                certificate = "A_RSA_PARAMETER_MISMATCH",
                root = AlgorithmRoot.RSA,
                actualSignature = RSA_SHA256_SIGNATURE,
                innerOid = RSA_SHA256_OID,
                innerParameter = AlgorithmParameter.NULL,
                outerParameter = AlgorithmParameter.ABSENT,
                expected = OfflinePathStatus.INVALID_CERTIFICATE,
                isWellFormedSignatureRepresentation = false,
            ),
            AlgorithmPathCase(
                id = "P046.cross-family-disagreement",
                certificate = "A_RSA_EC_MISMATCH",
                root = AlgorithmRoot.RSA,
                actualSignature = RSA_SHA256_SIGNATURE,
                innerOid = RSA_SHA256_OID,
                innerParameter = AlgorithmParameter.NULL,
                outerOid = ECDSA_SHA256_OID,
                outerParameter = AlgorithmParameter.ABSENT,
                expected = OfflinePathStatus.INVALID_CERTIFICATE,
                isWellFormedSignatureRepresentation = false,
            ),
        )

    private fun invalidParameters(): List<AlgorithmPathCase> = buildList {
        for ((bits, oid) in rsa) {
            add(
                AlgorithmPathCase(
                    id = "P047.rsa-sha$bits-integer-parameters",
                    certificate = "A_RSA_SHA${bits}_BAD_PARAMETERS",
                    root = AlgorithmRoot.RSA,
                    actualSignature = "SHA${bits}withRSA",
                    innerOid = oid,
                    innerParameter = AlgorithmParameter.INTEGER,
                    expected = OfflinePathStatus.INVALID_ALGORITHM_PARAMETERS,
                    isWellFormedSignatureRepresentation = false,
                ),
            )
        }
        for (root in listOf(AlgorithmRoot.P256, AlgorithmRoot.P384, AlgorithmRoot.P521)) {
            add(
                AlgorithmPathCase(
                    id = "P047.${root.name.lowercase()}-null-parameters",
                    certificate = "A_${root.name}_BAD_PARAMETERS",
                    root = root,
                    actualSignature = "SHA256withECDSA",
                    innerOid = ec[0].second,
                    innerParameter = AlgorithmParameter.NULL,
                    expected = OfflinePathStatus.INVALID_ALGORITHM_PARAMETERS,
                    isWellFormedSignatureRepresentation = false,
                ),
            )
        }
    }

    fun manifest(): String =
        all().joinToString("\n", postfix = "\n") { case ->
            listOf(
                    case.id,
                    case.certificate,
                    "A_TSA",
                    "A_TSA,${case.certificate}",
                    "A_${case.root.name}_ROOT",
                    "2026-06-01T00:00:00Z",
                    case.expected.name,
                    "NEX",
                )
                .joinToString("\t")
        }
}
