package kotlinxmlsigner

import java.security.KeyPair
import java.security.PrivateKey
import java.security.PublicKey
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.internal.c14n.CanonicalOutputLimitExceeded
import kotlinxmlsigner.internal.c14n.CanonicalProjectionException
import kotlinxmlsigner.internal.c14n.InvalidUnicodeSequence
import kotlinxmlsigner.internal.c14n.InvalidXmlCharacter
import kotlinxmlsigner.internal.creation.AppendCreationContext
import kotlinxmlsigner.internal.creation.AppendSameDocumentEngine
import kotlinxmlsigner.internal.creation.DetachedCreationEngine
import kotlinxmlsigner.internal.creation.EnvelopedCanonicalization
import kotlinxmlsigner.internal.creation.EnvelopedCreationEngine
import kotlinxmlsigner.internal.creation.EnvelopingCreationEngine
import kotlinxmlsigner.internal.creation.ManifestCreationEngine
import kotlinxmlsigner.internal.creation.SameDocumentCreationEngine
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureFailure
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signatureapi.PayloadCoverageException
import kotlinxmlsigner.internal.signatureapi.SignaturePublicMapping
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationInputs
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationOptions
import kotlinxmlsigner.internal.soap.createSoapMessage

/**
 * Creates bounded RSA or ECDSA signatures with SHA-256 Reference digests on Android.
 *
 * The enveloped operation appends Signature as the document element's final child. Existing
 * signatures are rejected by the original creation operations rather than removed or invalidated.
 * The separate append operation preserves one explicitly selected signature in its bounded sibling
 * profile. The original content, comments and processing instructions are retained in the
 * normalized serialized XML; original lexical bytes are not promised. Keys remain owned by the
 * caller and must stay stable during the call. Opaque Android Keystore private-key handles can be
 * supplied directly: this API never requests their encoding, stores them, registers a provider or
 * performs authentication UI or network work.
 *
 * Final serialized XML is reparsed and every generated Reference is verified with the supplied
 * public key before any XML is returned. This establishes integrity, not certificate trust or
 * application-profile compliance. Cancellation propagates with no partial result. ECDSA admits
 * P-256, P-384 and P-521 with exact named-curve parameters. The selected signature hash does not
 * change the SHA-256 Reference digests.
 *
 * @param xmlLimits parsing, structure, text and complete serialized-output budgets. The generated
 *   XML is reparsed with maxOutputBytes as its input-byte bound; structural bounds are unchanged.
 * @param referenceLimits cumulative ID, URI, namespace and selection work budgets.
 * @param signatureLimits component limits and cumulative canonical-byte budget, including both
 *   generation and final verification. Whole-document serialization has its own XML output bound.
 * @param rsaPolicy allowed RSA public-key modulus sizes.
 * @param workerDispatcher borrowed worker context, whose lifetime remains the caller's.
 */
public class XmlSignatureCreator(
    xmlLimits: XmlLimits = XmlLimits(),
    referenceLimits: XmlSignatureReferenceLimits = XmlSignatureReferenceLimits(),
    signatureLimits: XmlSignatureLimits = XmlSignatureLimits(),
    rsaPolicy: XmlSignatureRsaPolicy = XmlSignatureRsaPolicy(),
    private val workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    private val limits =
        SignatureVerificationOptions(
            xml = xmlLimits,
            reference = referenceLimits,
            signature = signatureLimits,
            receipt = XmlSignatureReceiptLimits(),
            rsa = rsaPolicy,
        )

    private val creation = SignatureCreationOperations(limits, workerDispatcher)

    /**
     * Prepends one Signature inside the selected Security header of a SOAP 1.1 or 1.2 message. The
     * caller provides the Envelope, Body, selected Security header, and optional Timestamp. Every
     * signed part requires its own qualified wsu:Id. Existing XML signatures are rejected. The
     * first Reference covers the complete Body, followed by the direct Timestamp when present and
     * the exact direct application headers in [XmlSoapSignatureOptions.requiredHeaders]. Arrange
     * signer trust with the recipient independently. The signature contains no token or KeyInfo.
     */
    public suspend fun createSoap(
        xml: String,
        privateKey: PrivateKey,
        publicKey: PublicKey,
        options: XmlSoapSignatureOptions = XmlSoapSignatureOptions(),
    ): XmlSoapSignatureCreation =
        creation.creating(
            onFailure = { failure ->
                XmlSoapSignatureCreation.Rejected(SignaturePublicMapping.failure(failure))
            },
        ) { work ->
            XmlSoapSignatureCreation.Created(
                createSoapMessage(
                    xml = xml,
                    keyPair = KeyPair(publicKey, privateKey),
                    options = options,
                    limits = limits,
                    work = work,
                ),
            )
        }

    /**
     * Uses a fresh JCA Signature and fresh operation budgets. Private-key export is not required.
     * The caller supplies the corresponding public key; an incompatible pair produces no XML.
     * Existing signatures and external references are unsupported by this creation operation. The
     * options explicitly select the signature algorithm; no algorithm is inferred from a key.
     */
    public suspend fun createEnveloped(
        xml: String,
        privateKey: PrivateKey,
        publicKey: PublicKey,
        options: XmlEnvelopedSignatureOptions = XmlEnvelopedSignatureOptions(),
        idPolicy: XmlSignatureIdPolicy = XmlSignatureIdPolicy(),
    ): XmlSignatureCreation =
        creation.creating(onFailure = ::rejected) { work ->
            val xmlResult =
                envelopedEngine(
                        work = work,
                        options = options,
                        idPolicy = idPolicy,
                        limits = limits,
                    )
                    .create(
                        xml = xml,
                        keyPair = KeyPair(publicKey, privateKey),
                        signedInfoMethod =
                            checkNotNull(
                                SignatureAlgorithms.canonicalization(
                                    options.signedInfoCanonicalization.uri,
                                ),
                            ),
                        referenceMethod =
                            checkNotNull(
                                SignatureAlgorithms.canonicalization(
                                    options.referenceCanonicalization.uri,
                                ),
                            ),
                        referenceUri = options.reference.uri,
                    )
            XmlCreatedSignature(xmlResult, options)
        }

    /**
     * Creates one enveloped signature with a caller-owned suspending signer.
     *
     * The callback receives bounded canonical SignedInfo and runs at most once. No XML is returned
     * until the complete serialized signature and all References verify with [publicKey].
     * Cancellation propagates. Callback processing failures yield a typed rejection.
     */
    public suspend fun createEnvelopedWithSigner(
        xml: String,
        publicKey: PublicKey,
        signer: XmlExternalSigner,
        options: XmlEnvelopedSignatureOptions = XmlEnvelopedSignatureOptions(),
        idPolicy: XmlSignatureIdPolicy = XmlSignatureIdPolicy(),
    ): XmlSignatureCreation =
        creation.creating(onFailure = ::rejected) { work ->
            val xmlResult =
                envelopedEngine(
                        work = work,
                        options = options,
                        idPolicy = idPolicy,
                        limits = limits,
                    )
                    .createWithSigner(
                        xml = xml,
                        publicKey = publicKey,
                        methods =
                            EnvelopedCanonicalization(
                                signedInfo =
                                    checkNotNull(
                                        SignatureAlgorithms.canonicalization(
                                            options.signedInfoCanonicalization.uri,
                                        ),
                                    ),
                                reference =
                                    checkNotNull(
                                        SignatureAlgorithms.canonicalization(
                                            options.referenceCanonicalization.uri,
                                        ),
                                    ),
                            ),
                        referenceUri = options.reference.uri,
                        sign = { bytes -> signer.sign(options.signatureAlgorithm, bytes) },
                    )
            XmlCreatedSignature(xmlResult, options)
        }

    /**
     * Signs one standalone, unsigned SAML 2.0 Assertion and verifies the serialized result.
     *
     * The owning Signature follows the required Issuer. The sole Reference targets the Assertion's
     * unqualified ID, using the enveloped transform and Exclusive 1.0 without comments. The caller
     * provides both keys. This operation checks the signing structure and exposes no application
     * authentication or identity assessment.
     */
    public suspend fun createSamlAssertion(
        xml: String,
        privateKey: PrivateKey,
        publicKey: PublicKey,
        signatureAlgorithm: XmlSignatureAlgorithm = XmlSignatureAlgorithm.RSA_SHA256,
    ): XmlSamlAssertionSignatureCreation =
        creation.creating(
            onFailure = {
                XmlSamlAssertionSignatureCreation.Rejected(SignaturePublicMapping.failure(it))
            },
        ) { work ->
            val signed =
                samlEngine(algorithm = signatureAlgorithm, work = work, limits = limits)
                    .createSamlAssertion(xml, KeyPair(publicKey, privateKey))
            XmlSamlAssertionSignatureCreation.Created(signed)
        }

    /**
     * Signs one standalone SAML 2.0 protocol Response and verifies the serialized result.
     *
     * Inputs must contain no existing XML signatures. The generated Signature follows a present
     * Issuer and is the first element when Issuer is absent. The sole Reference targets the
     * Response's unqualified ID using the enveloped transform and Exclusive 1.0 without comments.
     * The caller supplies both keys. Application status, assertion semantics, trust and protocol
     * validation remain the caller's responsibility.
     */
    public suspend fun createSamlResponse(
        xml: String,
        privateKey: PrivateKey,
        publicKey: PublicKey,
        signatureAlgorithm: XmlSignatureAlgorithm = XmlSignatureAlgorithm.RSA_SHA256,
    ): XmlSamlResponseSignatureCreation =
        creation.creating(
            onFailure = {
                XmlSamlResponseSignatureCreation.Rejected(SignaturePublicMapping.failure(it))
            },
        ) { work ->
            val signed =
                samlEngine(algorithm = signatureAlgorithm, work = work, limits = limits)
                    .createSamlResponse(xml, KeyPair(publicKey, privateKey))
            XmlSamlResponseSignatureCreation.Created(signed)
        }

    /**
     * Signs the root of a SAML 2.0 metadata document using its unqualified `ID`.
     *
     * EntityDescriptor and EntitiesDescriptor use the first element slot for their direct
     * signature. This operation requires unsigned input and a root declaring validUntil or
     * cacheDuration. The caller validates freshness, metadata schema and feed policy. The
     * serialized result is self-verified with [publicKey] before return. The private key is
     * borrowed for signing.
     */
    public suspend fun createSamlMetadata(
        xml: String,
        privateKey: PrivateKey,
        publicKey: PublicKey,
        signatureAlgorithm: XmlSignatureAlgorithm = XmlSignatureAlgorithm.RSA_SHA256,
    ): XmlSamlMetadataSignatureCreation =
        creation.creating(
            onFailure = {
                XmlSamlMetadataSignatureCreation.Rejected(SignaturePublicMapping.failure(it))
            },
        ) { work ->
            val signed =
                samlEngine(algorithm = signatureAlgorithm, work = work, limits = limits)
                    .createSamlMetadata(xml, KeyPair(publicKey, privateKey))
            XmlSamlMetadataSignatureCreation.Created(signed)
        }

    /**
     * Wraps the complete logical XML input in one Object and returns a root Signature only after
     * final serialized self-verification. Both canonicalizations are Exclusive 1.0 without
     * comments; the only Reference is the Object's bare #ID with SHA-256. Comments remain present
     * but are not authenticated by this profile. Existing source signatures and external resources
     * are rejected.
     *
     * The caller must explicitly register the unqualified Id expanded name in idPolicy. No spelling
     * is inferred or policy changed. Object ID validity, uniqueness and full generated budgets are
     * checked before initSign. The borrowed private key is neither encoded nor stored. Signer
     * trust, revocation, time and profile conformance are not assessed. No partial XML escapes
     * cancellation.
     */
    public suspend fun createEnveloping(
        xml: String,
        privateKey: PrivateKey,
        publicKey: PublicKey,
        options: XmlEnvelopingSignatureOptions,
        idPolicy: XmlSignatureIdPolicy,
    ): XmlSignatureCreation =
        creation.creating(onFailure = ::rejected) { work ->
            val policy = SignatureVerificationInputs(limits, work).idPolicy(idPolicy)
            val result =
                EnvelopingCreationEngine(
                        xmlLimits = limits.xml,
                        operationLimits = limits.signature,
                        rsaPolicy = limits.rsa,
                        idPolicy = policy,
                        work = work,
                        signatureMethod = SignatureMethod.fromUri(options.signatureAlgorithm.uri),
                    )
                    .create(
                        xml = xml,
                        objectId = options.objectId,
                        keyPair = KeyPair(publicKey, privateKey),
                    )
            XmlCreatedEnvelopingSignature(result, options)
        }

    /**
     * Creates one standalone external octet-stream Reference without parsing or embedding content.
     *
     * The borrowed content is bounded and copied on the worker before private-key use. Keep it
     * stable during capture. The same frozen bytes verify the final serialized XML; no resolver is
     * used. SignedInfo is parameter-free Exclusive 1.0 without comments. The Reference has no
     * transforms and digests exact raw bytes with SHA-256. URI spelling is absolute ASCII with no
     * fragment or base processing. Cancellation returns no partial XML or protected octets.
     */
    public suspend fun createDetached(
        content: ByteArray,
        privateKey: PrivateKey,
        publicKey: PublicKey,
        options: XmlDetachedSignatureOptions,
        resourceLimits: XmlDetachedResourceLimits = XmlDetachedResourceLimits(),
    ): XmlSignatureCreation =
        creation.creating(onFailure = ::rejected) { work ->
            DetachedCreationEngine(
                    xmlLimits = limits.xml,
                    operationLimits = limits.signature,
                    rsaPolicy = limits.rsa,
                    work = work,
                )
                .create(
                    content = content,
                    keyPair = KeyPair(publicKey, privateKey),
                    options = options,
                    resourceLimits = resourceLimits,
                )
        }

    /**
     * Creates one Signature over distinct nonoverlapping same-document descendant subtrees.
     *
     * Every exact bare-ID URI must match an independent source location and the explicit ID policy.
     * The appended Signature is outside all targets; no owning-signature transform is generated.
     * Both canonicalizations are Exclusive 1.0 without comments and every Reference uses SHA-256.
     * Existing signatures, root targets, external resources and overlapping targets are rejected.
     * Final serialized XML is returned only after SignatureValue and every Reference verify.
     *
     * All known canonical replay and complete fixed-width output capacity are reserved before
     * private-key metadata or signing. Ordinary selection/namespace work remains cumulative during
     * replay and can still reject without returning XML. Caller keys remain borrowed and
     * unexported.
     */
    public suspend fun createSameDocumentReferences(
        xml: String,
        privateKey: PrivateKey,
        publicKey: PublicKey,
        options: XmlSameDocumentSignatureOptions,
        idPolicy: XmlSignatureIdPolicy,
    ): XmlSignatureCreation =
        creation.creating(onFailure = ::rejected) { work ->
            val inputs = SignatureVerificationInputs(limits, work)
            val policy = inputs.idPolicy(idPolicy)
            val result =
                SameDocumentCreationEngine(
                        xmlLimits = limits.xml,
                        operationLimits = limits.signature,
                        rsaPolicy = limits.rsa,
                        idPolicy = policy,
                        work = work,
                        inputs = inputs,
                    )
                    .create(xml = xml, keyPair = KeyPair(publicKey, privateKey), options = options)
            XmlCreatedSameDocumentSignature(result, options)
        }

    /**
     * Creates one same-document signature with explicitly ordered Manifest references.
     *
     * Existing signatures are rejected. Every leaf is resolved against its independent location and
     * the caller's ID registry. Manifest declarations use inclusive Canonical XML 1.0; SignedInfo
     * and payload leaves use Exclusive 1.0. All reference digests use SHA-256. Both the direct
     * references and the complete reachable Manifest graph are verified on the final serialized
     * result before any XML is returned.
     */
    public suspend fun createWithManifests(
        xml: String,
        privateKey: PrivateKey,
        publicKey: PublicKey,
        options: XmlManifestSignatureOptions,
        idPolicy: XmlSignatureIdPolicy,
    ): XmlManifestSignatureCreation =
        creation.creating(
            onFailure = {
                XmlManifestSignatureCreation.Rejected(SignaturePublicMapping.failure(it))
            },
        ) { work ->
            val inputs = SignatureVerificationInputs(limits, work)
            val result =
                ManifestCreationEngine(
                        xmlLimits = limits.xml,
                        operationLimits = limits.signature,
                        rsaPolicy = limits.rsa,
                        idPolicy = inputs.idPolicy(idPolicy),
                        work = work,
                        inputs = inputs,
                    )
                    .create(xml = xml, keyPair = KeyPair(publicKey, privateKey), options = options)
            XmlManifestSignatureCreation.Created(result)
        }

    /**
     * Appends one independently verified sibling while preserving exactly one existing signature.
     *
     * The old signature must be a direct child of the document element and must match the explicit
     * location, borrowed public key and payload requirement. Both signatures use bare-ID references
     * to nonroot subtrees outside every Signature, SHA-256 digests and parameter-free Exclusive 1.0
     * without comments. Object, KeyInfo, external, nested and whole-document profiles are rejected.
     * New targets are distinct and nonoverlapping; old and new signatures may share a target. This
     * operation creates no countersignature, collective payload or trust assertion.
     *
     * Source and descriptors are captured on the worker. Old integrity and coverage are checked
     * before append and again in final serialized XML. Known canonical replay, fixed-width output
     * and final ID capacity are reserved before private-key metadata or signing. Selection,
     * namespace and coverage work remain cumulative and may reject later without returning XML.
     * Keys must stay stable during the operation. Cancellation propagates without a partial result.
     */
    public suspend fun appendSameDocumentReferences(
        xml: String,
        privateKey: PrivateKey,
        publicKey: PublicKey,
        options: XmlAppendSameDocumentSignatureOptions,
        idPolicy: XmlSignatureIdPolicy,
    ): XmlSignatureCreation =
        creation.creating(onFailure = ::rejected) { work ->
            try {
                val inputs = SignatureVerificationInputs(limits, work)
                inputs.check(
                    requirement = options.preservedSignature.requiredPayload,
                    selection = options.preservedSignature.selection,
                    receiptLimits = options.preservationReceiptLimits,
                )
                val context =
                    AppendCreationContext(
                        limits = limits,
                        idPolicy = inputs.idPolicy(idPolicy),
                        work = work,
                        receiptLimits = options.preservationReceiptLimits,
                        workerDispatcher = workerDispatcher,
                    )
                AppendSameDocumentEngine(context, inputs)
                    .create(
                        xml = xml,
                        keyPair = KeyPair(publicKey, privateKey),
                        options = options.newSignature,
                        preserved = options.preservedSignature,
                    )
            } catch (failure: PayloadCoverageException) {
                XmlSignatureCreationRejected(XmlSignatureFailure.Coverage(failure.reason))
            } catch (failure: CanonicalProjectionException) {
                rejected(SignatureFailure.Projection(failure.reason))
            }
        }
}

internal class SignatureCreationOperations(
    private val limits: SignatureVerificationOptions,
    private val workerDispatcher: CoroutineDispatcher,
) {
    suspend fun <T> creating(
        onFailure: (SignatureFailure) -> T,
        action: suspend (XmlSelectionWork) -> T,
    ): T =
        withContext(workerDispatcher) {
            val context = currentCoroutineContext()
            val checkpoint: () -> Unit = { context.ensureActive() }
            checkpoint()
            val work = XmlSelectionWork(limits.reference, checkpoint)
            val result =
                try {
                    action(work)
                } catch (failure: XmlProcessingException) {
                    onFailure(SignatureFailure.Xml(failure.reason))
                } catch (failure: XmlReferenceException) {
                    onFailure(SignatureFailure.Reference(failure.reason))
                } catch (failure: SignatureOperationException) {
                    onFailure(SignatureFailure.Shape(failure.reason))
                } catch (_: CanonicalOutputLimitExceeded) {
                    onFailure(SignatureFailure.Xml(XmlRejection.OUTPUT_LIMIT))
                } catch (_: InvalidXmlCharacter) {
                    onFailure(SignatureFailure.Xml(XmlRejection.INVALID_CHARACTER))
                } catch (_: InvalidUnicodeSequence) {
                    onFailure(SignatureFailure.Xml(XmlRejection.INVALID_CHARACTER))
                }
            checkpoint()
            result
        }
}

private fun envelopedEngine(
    work: XmlSelectionWork,
    options: XmlEnvelopedSignatureOptions,
    idPolicy: XmlSignatureIdPolicy,
    limits: SignatureVerificationOptions,
): EnvelopedCreationEngine =
    EnvelopedCreationEngine(
        xmlLimits = limits.xml,
        operationLimits = limits.signature,
        rsaPolicy = limits.rsa,
        idPolicy = SignatureVerificationInputs(limits, work).idPolicy(idPolicy),
        work = work,
        signatureMethod = SignatureMethod.fromUri(options.signatureAlgorithm.uri),
    )

private fun rejected(failure: SignatureFailure): XmlSignatureCreationRejected =
    XmlSignatureCreationRejected(SignaturePublicMapping.failure(failure))

private fun samlEngine(
    algorithm: XmlSignatureAlgorithm,
    work: XmlSelectionWork,
    limits: SignatureVerificationOptions,
): EnvelopedCreationEngine {
    val idPolicy =
        XmlSignatureIdPolicy(
            registrations = listOf(XmlExpandedName(namespaceUri = "", localName = "ID")),
        )
    return EnvelopedCreationEngine(
        xmlLimits = limits.xml,
        operationLimits = limits.signature,
        rsaPolicy = limits.rsa,
        idPolicy = SignatureVerificationInputs(limits, work).idPolicy(idPolicy),
        work = work,
        signatureMethod = SignatureMethod.fromUri(algorithm.uri),
    )
}
