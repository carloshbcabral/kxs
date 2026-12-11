package kotlinxmlsigner.privatefixtures.multireference

import java.security.KeyPair
import java.security.PublicKey
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlSameDocumentSignatureOptions
import kotlinxmlsigner.XmlSignatureAlgorithm
import kotlinxmlsigner.XmlSignatureCreator
import kotlinxmlsigner.XmlSignatureIdPolicy

internal const val MULTI_DS: String = "http://www.w3.org/2000/09/xmldsig#"
internal const val MULTI_EXCLUSIVE: String = "http://www.w3.org/2001/10/xml-exc-c14n#"
internal const val MULTI_RSA: String = "RSA_2048_01"

internal data class MultiCounts(val creation: Int, val verification: Int, val constructors: Int)

internal operator fun MultiCounts.minus(other: MultiCounts): MultiCounts =
    MultiCounts(
        creation = creation - other.creation,
        verification = verification - other.verification,
        constructors = constructors - other.constructors,
    )

internal data class MultiRow(
    val id: String,
    val status: String,
    val creationCalls: Int,
    val verificationCalls: Int,
    val constructorChecks: Int,
    val details: List<String>,
)

internal data class MultiOriginal(
    val xml: String,
    val pair: KeyPair,
    val options: XmlSameDocumentSignatureOptions,
    val targets: List<String>,
)

internal data class MultiCapture(
    val id: String,
    val xml: String,
    val publicKey: PublicKey,
    val algorithm: XmlSignatureAlgorithm,
    val targets: List<MultiCaptureTarget>,
    val isOpaque: Boolean = false,
)

internal data class MultiCaptureTarget(val id: String, val location: XmlElementLocation)

internal data class MultiRecipe(val role: String, val algorithm: XmlSignatureAlgorithm)

internal data class MultiCreationConfiguration(
    val creator: XmlSignatureCreator? = null,
    val policy: XmlSignatureIdPolicy = multiIdPolicy(),
)

/** Platform adapters provide actual Main identity; the test never installs global dispatchers. */
internal interface MultiMainAdapter {
    val scope: String

    suspend fun <T> run(operation: suspend () -> T): T

    fun isMainThread(): Boolean
}
