package kotlinxmlsigner

import java.security.PublicKey
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.internal.c14n.CanonicalProjectionException
import kotlinxmlsigner.internal.detached.DetachedVerificationOperation
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.saml.SamlSignatureElement
import kotlinxmlsigner.internal.signature.SignatureFailure
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SigningCertificateInput
import kotlinxmlsigner.internal.signatureapi.SamlPayloadVerificationOperation
import kotlinxmlsigner.internal.signatureapi.SignaturePublicMapping
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationOperation
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationOptions
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationSelection
import kotlinxmlsigner.internal.signatureapi.TimestampDiscovery

/**
 * Bounded RSA or ECDSA XML signature integrity and required-payload verification on Android.
 *
 * One owned source is parsed before explicit Signature selection. Every direct SignedInfo Reference
 * must validate before a protected payload can be issued. The caller supplies the key; KeyInfo does
 * not establish a key, signer identity or trust. Certificate paths, revocation, timestamps and
 * application signature profiles remain NOT_ASSESSED.
 *
 * The verify operation supports same-document references and admitted enveloped/canonicalization
 * chains. The separate verifyDetached operation admits one bounded raw external resource with an
 * explicit resolver and independent expected URI. Signature methods are RSA-SHA256 and
 * ECDSA-SHA256/384/512; ECDSA admits P-256, P-384 and P-521 with exact named-curve parameters.
 * Reference digests use SHA-256 independently of the signature hash. Manifest processing is
 * explicit through [verifyWithManifests]. No automatic network operation, key storage or provider
 * registration is performed.
 *
 * Each call has fresh state and budgets. CPU work and potentially large payload reads use
 * [workerDispatcher], which must provide worker execution. Its lifetime belongs to the caller.
 * Instances may be shared; the supplied key must remain stable for the duration of verification.
 * Cancellation propagates and returns no partial result. Typed rejections contain no source,
 * provider cause or native diagnostic.
 *
 * @param xmlLimits per-operation parsing, structure, text and canonical output limits.
 * @param referenceLimits operation-wide ID, URI, selection and namespace work limits.
 * @param signatureLimits per-operation signature and canonical byte limits.
 * @param receiptLimits canonical receipt and individual inspection-query limits.
 * @param rsaPolicy admitted caller RSA modulus range, within 2048 through 8192 bits.
 * @param workerDispatcher borrowed worker context; the default is CPU-oriented.
 */
public class XmlSignatureVerifier(
    xmlLimits: XmlLimits = XmlLimits(),
    referenceLimits: XmlSignatureReferenceLimits = XmlSignatureReferenceLimits(),
    signatureLimits: XmlSignatureLimits = XmlSignatureLimits(),
    receiptLimits: XmlSignatureReceiptLimits = XmlSignatureReceiptLimits(),
    rsaPolicy: XmlSignatureRsaPolicy = XmlSignatureRsaPolicy(),
    private val workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    private val options =
        SignatureVerificationOptions(
            xml = xmlLimits,
            reference = referenceLimits,
            signature = signatureLimits,
            receipt = receiptLimits,
            rsa = rsaPolicy,
        )

    /**
     * Verifies the selected Signature and the exact [requiredPayload] in decoded immutable [xml].
     *
     * [signatureSelection] defaults to a complete-document uniqueness requirement. [idPolicy]
     * registers exact ID expanded names; ordinary spellings such as Id are not guessed. [key] is
     * used by public Android JCA operations without changing the installed providers. A checked
     * result alone does not admit application data: consume its nonnull protected payload. Observed
     * source locations are policy checks, not independently authenticated ancestry. Descriptor
     * paths obey [XmlLimits.maxDepth]; each descriptor String is bounded by the operation's
     * [XmlLimits.maxInputBytes] strict UTF-8 cap and shared selection-work budget.
     *
     * @throws kotlinx.coroutines.CancellationException if the caller cancels work.
     */
    public suspend fun verify(
        xml: String,
        key: PublicKey,
        requiredPayload: XmlPayloadRequirement,
        signatureSelection: XmlSignatureSelection = XmlSignatureSelection.Unique,
        idPolicy: XmlSignatureIdPolicy = XmlSignatureIdPolicy(),
    ): XmlSignatureVerification =
        verifySameDocument(
                xml = xml,
                key = { key },
                requiredPayload = requiredPayload,
                selection = SignatureVerificationSelection(signatureSelection, idPolicy),
                timestampDiscovery = TimestampDiscovery.NONE,
            )
            .verification

    /**
     * Verifies direct SignedInfo references and same-document Manifest references owned by the
     * selected signature. Traversal starts only after direct integrity is valid. A Manifest failure
     * blocks protected payload issuance. The selected payload witness remains a direct reference to
     * application content.
     */
    public suspend fun verifyWithManifests(
        xml: String,
        key: PublicKey,
        requiredPayload: XmlPayloadRequirement,
        manifestOptions: XmlSignatureManifestOptions = XmlSignatureManifestOptions(),
    ): XmlSignatureVerification =
        verifySameDocument(
                xml = xml,
                key = { key },
                requiredPayload = requiredPayload,
                selection =
                    SignatureVerificationSelection(
                        signature = manifestOptions.signatureSelection,
                        idPolicy = manifestOptions.idPolicy,
                        manifestLimits = manifestOptions.limits,
                    ),
                timestampDiscovery = TimestampDiscovery.NONE,
            )
            .verification

    /**
     * Verifies a directly signed SAML 2.0 Assertion at the exact requested location.
     *
     * The required payload must select the Assertion and its only direct Reference (index zero).
     * The required Issuer precedes the owning Signature. The configured [trust] belongs to the
     * expected issuer and must be selected by the caller independently of the unverified XML.
     * Consume only the checked protected payload. The caller still enforces Audience, Recipient,
     * Destination, InResponseTo, Conditions, and replay policy for its SAML flow.
     */
    public suspend fun verifySamlAssertion(
        xml: String,
        requiredPayload: XmlPayloadRequirement,
        trust: XmlSamlAssertionTrust,
    ): XmlSamlAssertionVerification {
        val result =
            SamlPayloadVerificationOperation(options, workerDispatcher)
                .check(
                    xml = xml,
                    requirement = requiredPayload,
                    trust = trust.configured,
                    kind = SamlSignatureElement.ASSERTION,
                )
        return XmlSamlAssertionVerification(result.verification, result.trustedKeyIndex)
    }

    /**
     * Verifies a directly signed SAML 2.0 Response at the exact requested location.
     *
     * [requiredPayload] selects the Response and Reference index zero. Choose issuer-bound [trust]
     * independently of the input XML. A checked payload authenticates the Response content covered
     * by its signature. It conveys no separate signature assessment for embedded Assertions. The
     * caller enforces Status, Destination, InResponseTo, and other application policy.
     */
    public suspend fun verifySamlResponse(
        xml: String,
        requiredPayload: XmlPayloadRequirement,
        trust: XmlSamlResponseTrust,
    ): XmlSamlResponseVerification {
        val result =
            SamlPayloadVerificationOperation(options, workerDispatcher)
                .check(
                    xml = xml,
                    requirement = requiredPayload,
                    trust = trust.configured,
                    kind = SamlSignatureElement.RESPONSE,
                )
        return XmlSamlResponseVerification(result.verification, result.trustedKeyIndex)
    }

    /**
     * Verifies the selected Signature and returns direct XAdES timestamp inputs from its snapshot.
     *
     * Only a result with its required payload admitted can contain timestamp inputs. XML integrity
     * and payload admission retain the same meaning as in [verify]. The caller supplies [key] and
     * registers the required ID names in [idPolicy]. Unsupported or malformed timestamp properties
     * return a typed rejection. Trust, timestamp authentication, and XAdES profile assessment
     * require a separate evidence operation.
     */
    public suspend fun verifyWithTimestampInputs(
        xml: String,
        key: PublicKey,
        requiredPayload: XmlPayloadRequirement,
        signatureSelection: XmlSignatureSelection = XmlSignatureSelection.Unique,
        idPolicy: XmlSignatureIdPolicy = XmlSignatureIdPolicy(),
    ): XmlSignatureTimestampVerification =
        verifySameDocument(
            xml = xml,
            key = { key },
            requiredPayload = requiredPayload,
            selection = SignatureVerificationSelection(signatureSelection, idPolicy),
            timestampDiscovery = TimestampDiscovery.INPUTS,
        )

    /**
     * Verifies the selected signature and inspects adjacent direct XAdES timestamp validation data.
     *
     * Each result binds canonical input and CMS tokens to the admitted XML snapshot. When the next
     * direct element sibling is XAdES 1.4.1 TimeStampValidationData, its supported encapsulated
     * values are returned as bounded candidates. The URI hint is ignored for this direct layout. No
     * candidate is authenticated, used to choose an anchor, or retrieved by following a URI.
     * Property shape, encoding or budget failures produce a typed rejection.
     */
    public suspend fun verifyWithTimestampData(
        xml: String,
        key: PublicKey,
        requiredPayload: XmlPayloadRequirement,
        signatureSelection: XmlSignatureSelection = XmlSignatureSelection.Unique,
        idPolicy: XmlSignatureIdPolicy = XmlSignatureIdPolicy(),
    ): XmlSignatureTimestampVerification =
        verifySameDocument(
            xml = xml,
            key = { key },
            requiredPayload = requiredPayload,
            selection = SignatureVerificationSelection(signatureSelection, idPolicy),
            timestampDiscovery = TimestampDiscovery.INPUTS_AND_VALIDATION_DATA,
        )

    /**
     * Verifies the selected signature and reads direct XAdES validation candidates.
     *
     * The result keeps AnyValidationData candidates in source order, separately from the
     * timestamp-local material returned by [verifyWithTimestampData]. The operation shares limits
     * across all captured containers. The caller supplies the signature key and any later trust
     * policy, including anchors. No candidate is used as proof of profile or trust.
     */
    public suspend fun verifyWithValidationData(
        xml: String,
        key: PublicKey,
        requiredPayload: XmlPayloadRequirement,
        signatureSelection: XmlSignatureSelection = XmlSignatureSelection.Unique,
        idPolicy: XmlSignatureIdPolicy = XmlSignatureIdPolicy(),
    ): XmlSignatureTimestampVerification =
        verifySameDocument(
            xml = xml,
            key = { key },
            requiredPayload = requiredPayload,
            selection = SignatureVerificationSelection(signatureSelection, idPolicy),
            timestampDiscovery = TimestampDiscovery.ALL_VALIDATION_DATA,
        )

    /**
     * Verifies the selected signature and reads its direct XAdES evidence values.
     *
     * This operation also captures timestamp-local data and AnyValidationData. Direct
     * CertificateValues and RevocationValues are returned as untrusted candidates from the same
     * admitted snapshot. All captured material shares the operation's evidence budget.
     */
    public suspend fun verifyWithEvidenceValues(
        xml: String,
        key: PublicKey,
        requiredPayload: XmlPayloadRequirement,
        signatureSelection: XmlSignatureSelection = XmlSignatureSelection.Unique,
        idPolicy: XmlSignatureIdPolicy = XmlSignatureIdPolicy(),
    ): XmlSignatureTimestampVerification =
        verifySameDocument(
            xml = xml,
            key = { key },
            requiredPayload = requiredPayload,
            selection = SignatureVerificationSelection(signatureSelection, idPolicy),
            timestampDiscovery = TimestampDiscovery.INCLUDING_DIRECT_VALUES,
        )

    /**
     * Requires the caller-supplied DER certificate to match the first signed SigningCertificateV2
     * digest.
     *
     * The certificate's public key verifies SignatureValue. Payload admission also requires the
     * exact certificate digest in authenticated SignedProperties. Certificate bytes are captured
     * before dispatch and limited to 16 KiB. Additional references and issuer hints are not
     * resolved. Certificate trust, validity and revocation are separate assessments.
     */
    public suspend fun verifyWithSigningCertificate(
        xml: String,
        signingCertificateDer: ByteArray,
        requiredPayload: XmlPayloadRequirement,
        signatureSelection: XmlSignatureSelection = XmlSignatureSelection.Unique,
        idPolicy: XmlSignatureIdPolicy = XmlSignatureIdPolicy(),
    ): XmlSignatureVerification {
        currentCoroutineContext().ensureActive()
        if (signingCertificateDer.size > SigningCertificateInput.MAXIMUM_BYTES) {
            return timestampRejection(SignatureFailure.Shape(SignatureRejection.VALUE_LIMIT))
                .verification
        }
        val selection =
            SignatureVerificationSelection(
                signature = signatureSelection,
                idPolicy = idPolicy,
                signingCertificateDer = signingCertificateDer.copyOf(),
            )
        return verifySameDocument(
                xml = xml,
                key = {
                    SigningCertificateInput.publicKey(checkNotNull(selection.signingCertificateDer))
                },
                requiredPayload = requiredPayload,
                selection = selection,
                timestampDiscovery = TimestampDiscovery.NONE,
            )
            .verification
    }

    private suspend fun verifySameDocument(
        xml: String,
        key: () -> PublicKey,
        requiredPayload: XmlPayloadRequirement,
        selection: SignatureVerificationSelection,
        timestampDiscovery: TimestampDiscovery,
    ): XmlSignatureTimestampVerification =
        withContext(workerDispatcher) {
            val context = currentCoroutineContext()
            val checkpoint: () -> Unit = { context.ensureActive() }
            checkpoint()
            val result =
                try {
                    SignatureVerificationOperation(options, workerDispatcher, checkpoint)
                        .verify(
                            xml = xml,
                            key = key(),
                            requirement = requiredPayload,
                            selection = selection,
                            timestampDiscovery = timestampDiscovery,
                        )
                } catch (failure: XmlProcessingException) {
                    timestampRejection(SignatureFailure.Xml(failure.reason))
                } catch (failure: XmlReferenceException) {
                    timestampRejection(SignatureFailure.Reference(failure.reason))
                } catch (failure: SignatureOperationException) {
                    timestampRejection(SignatureFailure.Shape(failure.reason))
                } catch (failure: CanonicalProjectionException) {
                    timestampRejection(SignatureFailure.Projection(failure.reason))
                }
            checkpoint()
            result
        }

    /**
     * Verifies a standalone one-Reference signature over exact external octets.
     *
     * Complete profile and URI preflight and SignatureValue authentication precede the single
     * explicit resolver callback. The independently required URI must match exactly. Null means a
     * missing resource; empty nonnull bytes are valid. Returned bytes are bounded and cloned on the
     * worker, never parsed as XML. The resolver owns any application I/O and must keep bytes stable
     * during capture. There is no implicit fetching, normalization, retry or trusted KeyInfo.
     */
    public suspend fun verifyDetached(
        xml: String,
        key: PublicKey,
        requiredPayload: XmlDetachedPayloadRequirement,
        resolver: XmlDetachedResourceResolver,
        resourceLimits: XmlDetachedResourceLimits = XmlDetachedResourceLimits(),
    ): XmlSignatureVerification =
        withContext(workerDispatcher) {
            val context = currentCoroutineContext()
            val checkpoint: () -> Unit = { context.ensureActive() }
            checkpoint()
            val result =
                try {
                    DetachedVerificationOperation(
                            options,
                            XmlSelectionWork(options.reference, checkpoint),
                        )
                        .verify(
                            xml = xml,
                            key = key,
                            requiredPayload = requiredPayload,
                            resolver = resolver,
                            resourceLimits = resourceLimits,
                        )
                } catch (failure: XmlProcessingException) {
                    rejected(SignatureFailure.Xml(failure.reason))
                } catch (failure: XmlReferenceException) {
                    rejected(SignatureFailure.Reference(failure.reason))
                } catch (failure: SignatureOperationException) {
                    rejected(SignatureFailure.Shape(failure.reason))
                } catch (failure: CanonicalProjectionException) {
                    rejected(SignatureFailure.Projection(failure.reason))
                }
            checkpoint()
            result
        }
}

private fun timestampRejection(failure: SignatureFailure): XmlSignatureTimestampVerification =
    XmlSignatureTimestampVerification(rejected(failure), emptyList())

private fun rejected(failure: SignatureFailure): XmlSignatureRejected =
    XmlSignatureRejected(SignaturePublicMapping.failure(failure))
