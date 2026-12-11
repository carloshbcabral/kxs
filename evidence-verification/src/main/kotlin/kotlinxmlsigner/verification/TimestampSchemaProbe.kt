package kotlinxmlsigner.verification

import java.security.Security
import java.util.Base64
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm
import kotlinxmlsigner.evidence.timestamp.TimestampRequest
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseAuthenticator
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseException
import kotlinxmlsigner.evidence.timestamp.response.TimestampResponseRejection

private const val SCHEMA_EXPECTED_COUNT: Int = 119
private const val SCHEMA_DIGEST_BYTES: Int = 32
private const val SCHEMA_NONCE: Byte = -128
private const val SCHEMA_MATCH: String = "MATCH"
private const val SCHEMA_MATRIX: String = "timestamp-response-schema-v1"
private const val SCHEMA_MATRIX_SHA256: String =
    "a40408a75d2c7fd4ad9325012414ab9c6c37ac98ee60744faf1a678a26de85bf"

/** Host entry for the same frozen schema corpus executed by Android consumers. */
internal object TimestampSchemaProbe {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        require(arguments.isEmpty()) { "The schema probe accepts no arguments." }
        val report = runTimestampSchemaProbe()
        System.out.println(report)
        check(report.startsWith("""{"completed":true,"allPassed":true,""")) {
            "Timestamp schema corpus failed."
        }
    }
}

/**
 * Offline schema/purpose cases; authentication never establishes trusted time or a trusted path.
 */
public suspend fun runTimestampSchemaProbe(): String {
    check(SCHEMA_MATRIX_SHA256.matches(Regex("[0-9a-f]{64}"))) { "Schema matrix is not frozen." }
    val vectors = TimestampSchemaVectors.all()
    val ids =
        (1..SCHEMA_EXPECTED_COUNT).map { "H" + it.toString().padStart(length = 3, padChar = '0') }
    check(vectors.map { it.id } == ids) { "Incomplete, duplicate or reordered schema fixtures." }
    val providers = Security.getProviders().toList()
    val results = vectors.map { vector -> schemaRun(vector) }
    val after = Security.getProviders().toList()
    check(providers.size == after.size && providers.indices.all { providers[it] === after[it] }) {
        "Schema verification changed the provider registry."
    }
    val rows =
        results.joinToString(",") { (id, observation) ->
            val status = if (observation == SCHEMA_MATCH) "PASS" else "FAIL"
            """{"id":"$id","status":"$status","observation":"$observation"}"""
        }
    val isAllPassed = results.all { it.second == SCHEMA_MATCH }
    return """{"completed":true,"allPassed":$isAllPassed,"matrix":"$SCHEMA_MATRIX","matrixSha256":"$SCHEMA_MATRIX_SHA256","scope":"CMS/ESS/TSTInfo and TSA-purpose schema supplement; UNTRUSTED; path/revocation/time NOT_ASSESSED","cases":[$rows]}"""
}

private suspend fun schemaRun(vector: TimestampSchemaVector): Pair<String, String> {
    val observation =
        try {
            val actual =
                TimestampResponseAuthenticator()
                    .authenticate(
                        encodedResponse = schemaBytes(vector.response),
                        expectedRequest = schemaRequest(vector),
                        signerCertificates = schemaCertificates(vector),
                        acceptedPolicies = setOf("1.2.3.4"),
                    )
            if (vector.rejection != null) {
                "UNEXPECTED_ACCEPTANCE"
            } else {
                schemaAssertAuthenticated(actual, vector)
                SCHEMA_MATCH
            }
        } catch (failure: CancellationException) {
            throw failure
        } catch (failure: TimestampResponseException) {
            schemaFailure(failure, vector.rejection)
        } catch (_: Exception) {
            "UNEXPECTED_EXCEPTION"
        }
    return vector.id to observation
}

private fun schemaRequest(vector: TimestampSchemaVector): TimestampRequest =
    TimestampRequest(
        algorithm = TimestampDigestAlgorithm.SHA_256,
        digest = ByteArray(SCHEMA_DIGEST_BYTES),
        requestedPolicy = "1.2.3.4",
        nonce =
            if (vector.expected.isNoncePresent) {
                byteArrayOf(SCHEMA_NONCE)
            } else {
                null
            },
        requestCertificate = true,
    )

private fun schemaCertificates(vector: TimestampSchemaVector): List<ByteArray> =
    if (vector.isCertificateSupplied) {
        listOf(schemaBytes(vector.certificate))
    } else {
        emptyList()
    }

private fun schemaFailure(
    failure: TimestampResponseException,
    expected: TimestampResponseRejection?,
): String {
    val isSafe =
        failure.cause == null &&
            failure.suppressed.isEmpty() &&
            failure.message == "Timestamp response rejected: ${failure.reason.name}."
    return when {
        !isSafe -> "UNSAFE_REJECTION"
        failure.reason == expected -> SCHEMA_MATCH
        else -> failure.reason.name
    }
}

internal fun schemaBytes(encoded: String): ByteArray = Base64.getDecoder().decode(encoded)
