package kotlinxmlsigner.privatefixtures.detached

import java.security.KeyPair
import java.security.PublicKey
import kotlinxmlsigner.XmlCreatedDetachedSignature
import kotlinxmlsigner.XmlDetachedPayloadRequirement
import kotlinxmlsigner.XmlDetachedResourceLimits
import kotlinxmlsigner.XmlDetachedSignatureOptions
import kotlinxmlsigner.XmlSignatureAlgorithm
import kotlinxmlsigner.XmlSignatureCreator
import kotlinxmlsigner.XmlSignatureLimits
import kotlinxmlsigner.XmlSignatureVerifier

/** Shared operations; platform adapters provide only assets, keys, Main, records and captures. */
internal class DetachedFixture(
    val keys: (String) -> KeyPair,
    private val asset: (String) -> ByteArray,
    val main: DetachedMainAdapter,
    private val record: (DetachedRecord) -> Unit,
    val capture: (DetachedCapture) -> Unit,
) {
    val creator: XmlSignatureCreator =
        XmlSignatureCreator(signatureLimits = XmlSignatureLimits(maxTransformsPerReference = 0))
    val verifier: XmlSignatureVerifier =
        XmlSignatureVerifier(signatureLimits = XmlSignatureLimits(maxTransformsPerReference = 0))
    val originals: MutableList<DetachedOriginal> = ArrayList()

    fun content(body: DetachedBody): ByteArray {
        val bytes = asset(body.asset)
        check(bytes.size == body.size && detachedHex(detachedDigest(bytes)) == body.sha256)
        return bytes.copyOf()
    }

    suspend fun create(
        pair: KeyPair,
        content: ByteArray,
        referenceUri: String = DETACHED_URI,
        algorithm: XmlSignatureAlgorithm = XmlSignatureAlgorithm.RSA_SHA256,
        configuration: DetachedCreationConfiguration? = null,
    ): XmlCreatedDetachedSignature {
        val options =
            XmlDetachedSignatureOptions(referenceUri = referenceUri, signatureAlgorithm = algorithm)
        val result =
            detachedCreated(
                (configuration?.creator ?: creator).createDetached(
                    content = content,
                    privateKey = pair.private,
                    publicKey = pair.public,
                    options = options,
                    resourceLimits = configuration?.resourceLimits ?: XmlDetachedResourceLimits(),
                ),
            )
        check(result.options === options)
        check(result.payload.referenceUri == referenceUri && result.payload.size == content.size)
        check(result.payload.bytes.contentEquals(content))
        check(result.payload.sha256Digest.contentEquals(detachedDigest(content)))
        check("<kxsds:Reference URI=\"$referenceUri\">" in result.xml)
        check("<kxsds:Transforms" !in result.xml && "<kxsds:Object" !in result.xml)
        check("<kxsds:SignatureMethod Algorithm=\"${algorithm.uri}\">" in result.xml)
        return result
    }

    suspend fun verify(
        xml: String,
        key: PublicKey,
        content: ByteArray?,
        identity: DetachedUriRequirement = DetachedUriRequirement(),
        configuration: DetachedVerificationConfiguration? = null,
    ): DetachedProbe {
        val resolver =
            DetachedResolver(
                expectedUri = identity.referenceUri,
                expectedMaxBytes = configuration?.expectedMaxBytes ?: DETACHED_RESOURCE_CAP,
                source = { content },
            )
        return probe(
            xml = xml,
            key = key,
            requiredUri = identity.requiredUri,
            resolver = resolver,
            configuration = configuration,
        )
    }

    suspend fun probe(
        xml: String,
        key: PublicKey,
        resolver: DetachedResolver,
        requiredUri: String = DETACHED_URI,
        configuration: DetachedVerificationConfiguration? = null,
    ): DetachedProbe =
        DetachedProbe(
            result =
                (configuration?.verifier ?: verifier).verifyDetached(
                    xml = xml,
                    key = key,
                    requiredPayload = XmlDetachedPayloadRequirement(referenceUri = requiredUri),
                    resolver = resolver,
                    resourceLimits = configuration?.resourceLimits ?: XmlDetachedResourceLimits(),
                ),
            resolver = resolver,
        )

    fun done(
        number: Int,
        observation: String,
        operations: Int = 1,
        probes: List<DetachedProbe> = emptyList(),
        details: List<String> = emptyList(),
    ) {
        check(number in 1..DETACHED_CASES && operations >= 0)
        record(
            DetachedRecord(
                id = detachedId(number),
                observation = observation,
                operations = operations,
                resolverCalls = probes.sumOf { it.resolver.calls.get() },
                deliveries = probes.sumOf { it.resolver.deliveries.get() },
                details = details,
            ),
        )
    }

    fun resolverEvent(
        number: Int,
        observation: String,
        resolver: DetachedResolver,
        details: List<String> = emptyList(),
    ): Unit {
        record(
            DetachedRecord(
                id = detachedId(number),
                observation = observation,
                operations = 1,
                resolverCalls = resolver.calls.get(),
                deliveries = resolver.deliveries.get(),
                details = details,
            ),
        )
    }
}
