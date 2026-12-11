package kotlinxmlsigner.privatefixtures.multisignature

import java.security.KeyPair
import java.security.PrivateKey
import java.security.PublicKey
import kotlinx.coroutines.CoroutineDispatcher
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlPreservedSignatureRequirement
import kotlinxmlsigner.XmlSameDocumentSignatureOptions
import kotlinxmlsigner.XmlSignatureAlgorithm
import kotlinxmlsigner.XmlSignatureSelection

internal data class AppendCounts(val creation: Int, val verification: Int)

internal operator fun AppendCounts.minus(other: AppendCounts): AppendCounts =
    AppendCounts(
        creation = creation - other.creation,
        verification = verification - other.verification,
    )

internal data class AppendRow(
    val id: String,
    val status: String,
    val creationCalls: Int,
    val verificationCalls: Int,
    val details: List<String>,
)

internal data class AppendInput(
    val assetId: String,
    val oldRole: String,
    val algorithm: XmlSignatureAlgorithm,
    val targets: List<String>,
)

internal data class AppendRecipe(val role: String, val algorithm: XmlSignatureAlgorithm)

internal data class AppendRequest(
    val xml: String,
    val privateKey: PrivateKey,
    val publicKey: PublicKey,
    val options: XmlSameDocumentSignatureOptions,
    val preserved: XmlPreservedSignatureRequirement,
)

internal data class AppendSigner(
    val role: String,
    val key: PublicKey,
    val algorithm: XmlSignatureAlgorithm,
    val targets: List<String>,
    val slot: Int,
)

internal data class AppendDocument(
    val xml: String,
    val oldSource: String,
    val oldSigner: AppendSigner,
    val newSigner: AppendSigner,
)

internal data class AppendCapture(
    val id: String,
    val document: AppendDocument,
    val isOpaque: Boolean,
)

internal data class AppendVerification(
    val xml: String,
    val key: PublicKey,
    val requirement: XmlPayloadRequirement,
    val selection: XmlSignatureSelection,
)

/** Host and Android supply different actual Main adapters to the identical shared cases. */
internal interface AppendMainAdapter {
    val scope: String

    suspend fun <T> run(operation: suspend () -> T): T

    fun isMainThread(): Boolean
}

internal data class AppendPlatform(
    val keys: (String) -> KeyPair,
    val main: AppendMainAdapter,
    val worker: CoroutineDispatcher,
)
