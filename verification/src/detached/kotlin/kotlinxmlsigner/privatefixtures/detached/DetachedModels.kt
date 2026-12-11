package kotlinxmlsigner.privatefixtures.detached

import java.security.KeyPair
import kotlinxmlsigner.XmlDetachedResourceLimits
import kotlinxmlsigner.XmlSignatureAlgorithm
import kotlinxmlsigner.XmlSignatureCreator
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureVerifier

internal const val DETACHED_URI: String = "urn:kxs:detached:payload"
internal const val DETACHED_DS: String = "http://www.w3.org/2000/09/xmldsig#"
internal const val DETACHED_EXCLUSIVE: String = "http://www.w3.org/2001/10/xml-exc-c14n#"
internal const val DETACHED_RSA_ROLE: String = "RSA_2048_01"
internal const val DETACHED_CASES: Int = 192
internal const val DETACHED_ORIGINALS: Int = 40
internal const val DETACHED_BODY_COUNT: Int = 4
internal const val DETACHED_RESOURCE_CAP: Int = 4_194_304
internal const val DETACHED_BINARY_BYTES: Int = 256
internal const val DETACHED_SIGNED_INFO_BYTES: Int = 550
internal const val DETACHED_XML_BYTES: Int = 974
internal const val DETACHED_CANONICAL_CREATION_BYTES: Int = 1100
internal const val DETACHED_RAW_CREATION_BYTES: Long = 512L
internal const val DETACHED_RAW_VERIFICATION_BYTES: Long = 256L
private const val EC_256_ROLE: String = "EC_256_01"
private const val EC_384_ROLE: String = "EC_384_01"
private const val EC_521_ROLE: String = "EC_521_01"
private const val ID_WIDTH: Int = 3

internal fun detachedId(number: Int): String = "DD" + number.toString().padStart(ID_WIDTH, '0')

internal data class DetachedRecord(
    val id: String,
    val observation: String,
    val operations: Int,
    val resolverCalls: Int,
    val deliveries: Int,
    val details: List<String>,
)

internal data class DetachedOriginal(
    val xml: String,
    val content: ByteArray,
    val referenceUri: String,
    val pair: KeyPair,
)

internal data class DetachedRecipe(val key: String, val algorithm: XmlSignatureAlgorithm)

internal data class DetachedUriRequirement(
    val referenceUri: String = DETACHED_URI,
    val requiredUri: String = referenceUri,
)

internal data class DetachedCreationConfiguration(
    val creator: XmlSignatureCreator,
    val resourceLimits: XmlDetachedResourceLimits,
)

internal data class DetachedVerificationConfiguration(
    val verifier: XmlSignatureVerifier,
    val resourceLimits: XmlDetachedResourceLimits,
    val expectedMaxBytes: Int,
)

internal fun detachedRecipes(): List<DetachedRecipe> =
    listOf(
        DetachedRecipe(DETACHED_RSA_ROLE, XmlSignatureAlgorithm.RSA_SHA256),
        DetachedRecipe(EC_256_ROLE, XmlSignatureAlgorithm.ECDSA_SHA256),
        DetachedRecipe(EC_256_ROLE, XmlSignatureAlgorithm.ECDSA_SHA384),
        DetachedRecipe(EC_256_ROLE, XmlSignatureAlgorithm.ECDSA_SHA512),
        DetachedRecipe(EC_384_ROLE, XmlSignatureAlgorithm.ECDSA_SHA256),
        DetachedRecipe(EC_384_ROLE, XmlSignatureAlgorithm.ECDSA_SHA384),
        DetachedRecipe(EC_384_ROLE, XmlSignatureAlgorithm.ECDSA_SHA512),
        DetachedRecipe(EC_521_ROLE, XmlSignatureAlgorithm.ECDSA_SHA256),
        DetachedRecipe(EC_521_ROLE, XmlSignatureAlgorithm.ECDSA_SHA384),
        DetachedRecipe(EC_521_ROLE, XmlSignatureAlgorithm.ECDSA_SHA512),
    )

internal fun detachedFailure(failure: XmlSignatureFailure): String {
    val reason =
        when (failure) {
            is XmlSignatureFailure.Xml -> failure.reason.name
            is XmlSignatureFailure.Reference -> failure.reason.name
            is XmlSignatureFailure.Signature -> failure.reason.name
            is XmlSignatureFailure.Receipt -> failure.reason.name
            is XmlSignatureFailure.Coverage -> failure.reason.name
        }
    return "${failure.domain.name}.$reason"
}

/** Platform adapters own their Main context and report its actual identity. */
internal interface DetachedMainAdapter {
    val scope: String

    suspend fun run(operation: suspend () -> Unit)

    fun isMainThread(): Boolean
}
