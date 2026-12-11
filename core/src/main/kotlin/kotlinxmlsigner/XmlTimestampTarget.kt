package kotlinxmlsigner

import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinxmlsigner.internal.signature.SigningCertificateInput
import kotlinxmlsigner.internal.xades.attachment.BoundedLayout
import kotlinxmlsigner.internal.xades.attachment.Budget
import kotlinxmlsigner.internal.xades.attachment.OutputFailure
import kotlinxmlsigner.internal.xades.attachment.OutputLedger
import kotlinxmlsigner.internal.xades.attachment.comparePreservedDocument
import kotlinxmlsigner.internal.xmlwork.XmlPhase
import kotlinxmlsigner.internal.xmlwork.XmlWorkBudget
import kotlinxmlsigner.internal.xmlwork.XmlWorkPolicy

/** Reopened XML and the exact unassessed token selected within it. */
public class XmlTimestampAttachment
internal constructor(
    /** Complete XML with the single added unsigned timestamp property. */
    public val xml: String,
    private val canonical: ByteArray,
    private val token: ByteArray,
) {
    /** Returns a fresh copy of the canonical SignatureValue from the reopened XML. */
    public fun canonicalSignatureValue(): ByteArray = canonical.copyOf()

    /** Returns a fresh copy of the selected token bytes prior to protocol or trust assessment. */
    public fun unassessedToken(): ByteArray = token.copyOf()
}

private class OwnedTimestampInput(
    val xml: String,
    val family: XmlXadesProfile,
    val signer: ByteArray,
    val payload: XmlPayloadRequirement,
    val ids: XmlSignatureIdPolicy,
) {
    suspend fun verify(limits: XmlLimits): XmlXadesVerification {
        val verifier = XmlXadesVerifier(xmlLimits = limits)
        val checked =
            when (family) {
                XmlXadesProfile.CLASSIC_BES ->
                    verifier.verifyClassicBes(
                        xml = xml,
                        signingCertificateDer = signer,
                        requiredPayload = payload,
                        idPolicy = ids,
                    )
                XmlXadesProfile.BASELINE_B_B ->
                    verifier.verifyBaselineBb(
                        xml = xml,
                        signingCertificateDer = signer,
                        requiredPayload = payload,
                        idPolicy = ids,
                    )
            }
        require(
            checked.profile.status == XmlXadesProfileStatus.CONFORMS && checked.payload != null,
        )
        return checked
    }
}

/** Core binding for an already issued Classic BES or Baseline B-B document. */
public class XmlTimestampTarget
private constructor(
    private val source: OwnedTimestampInput,
    private val canonical: ByteArray,
    private val preparedWork: XmlWorkBudget,
    private val limits: XmlTimestampLimits,
    /** Verified integrity, profile and protected payload of the original signed document. */
    public val baseVerification: XmlXadesVerification,
) {
    /** Returns a fresh copy of the selected canonical SignatureValue from the verified base. */
    public fun canonicalSignatureValue(): ByteArray = canonical.copyOf()

    /** Each attachment admits the preparation already performed for this immutable target. */
    public suspend fun attachUnassessedToken(token: ByteArray): XmlTimestampAttachment {
        currentCoroutineContext().ensureActive()
        if (token.size !in 1..limits.maxTokenBytes) {
            throw XmlTimestampBudgetException(XmlTimestampBudget.TOKEN_BYTES)
        }
        val input = token.copyOf()
        val work = preparedWork.fork()
        val out =
            try {
                work.within(XmlPhase.ATTACH) { emit(input) }
            } catch (failure: OutputFailure) {
                throw failure.publicFailure()
            }
        val attachment = work.within(XmlPhase.REOPEN) { reopen(out, input) }
        work.within(XmlPhase.COMPARE) {
            comparePreservedDocument(original = source.xml, augmented = out, limits = limits.xml)
        }
        currentCoroutineContext().ensureActive()
        return attachment
    }

    private suspend fun emit(token: ByteArray): String =
        BoundedLayout(source.xml, currentCoroutineContext(), limits.xml)
            .addToken(
                token,
                OutputLedger(
                    inputLimit = limits.xml.maxInputBytes,
                    outputLimit = limits.maxFinalBytes,
                    tokenLimit = limits.maxTokenBytes,
                    byteLimit = TIMESTAMP_XML_MAX_BYTE_WORK.toInt(),
                    visitLimit = TIMESTAMP_XML_MAX_TREE_WORK.toInt(),
                ),
            )

    private suspend fun reopen(xml: String, input: ByteArray): XmlTimestampAttachment {
        val verifier = XmlXadesVerifier(xmlLimits = limits.xml)
        val checked =
            when (source.family) {
                XmlXadesProfile.CLASSIC_BES ->
                    verifier.inspectClassicTimestamp(
                        xml = xml,
                        signingCertificateDer = source.signer,
                        requiredPayload = source.payload,
                        idPolicy = source.ids,
                    )
                XmlXadesProfile.BASELINE_B_B ->
                    verifier.inspectBaselineTimestamp(
                        xml = xml,
                        signingCertificateDer = source.signer,
                        requiredPayload = source.payload,
                        idPolicy = source.ids,
                    )
            }
        val captured = checked.directTimestamp
        check(
            captured is XmlXadesDirectTimestamp.Captured &&
                captured.copySigningCertificateDer().contentEquals(source.signer),
        )
        val observedCanonical = captured.input.copyCanonicalInput()
        val observedToken = captured.input.copyTokens().single()
        check(observedCanonical.contentEquals(canonical) && observedToken.contentEquals(input))
        return XmlTimestampAttachment(
            xml = xml,
            canonical = observedCanonical,
            token = observedToken,
        )
    }

    /** Preparation factories for the immutable XML target. */
    public companion object {
        /** Verifies the selected base and uses the default XML attachment limits. */
        public suspend fun fromCreated(
            base: XmlXadesSignatureCreation.Created,
            family: XmlXadesProfile,
            signerCertificate: ByteArray,
            requiredPayload: XmlPayloadRequirement,
            idPolicy: XmlSignatureIdPolicy,
        ): XmlTimestampTarget =
            fromCreated(
                base = base,
                family = family,
                signerCertificate = signerCertificate,
                requiredPayload = requiredPayload,
                idPolicy = idPolicy,
                limits = XmlTimestampLimits(),
            )

        /** Verifies the selected base and retains the given XML attachment limits. */
        // Keep the already exercised overload so existing compiled consumers retain its descriptor.
        @Suppress("LongParameterList")
        public suspend fun fromCreated(
            base: XmlXadesSignatureCreation.Created,
            family: XmlXadesProfile,
            signerCertificate: ByteArray,
            requiredPayload: XmlPayloadRequirement,
            idPolicy: XmlSignatureIdPolicy,
            limits: XmlTimestampLimits,
        ): XmlTimestampTarget {
            val context = currentCoroutineContext()
            context.ensureActive()
            require(signerCertificate.size in 1..SigningCertificateInput.MAXIMUM_BYTES)
            val input =
                OwnedTimestampInput(
                    xml = base.xml,
                    family = family,
                    signer = signerCertificate.copyOf(),
                    payload = requiredPayload,
                    ids = idPolicy,
                )
            val work = XmlWorkBudget(context[XmlWorkPolicy] ?: limits.workPolicy())
            val verifiedBase = work.within(XmlPhase.BASE) { input.verify(limits.xml) }
            val value =
                work.within(XmlPhase.IMPRINT) {
                    val layout = BoundedLayout(input.xml, currentCoroutineContext(), limits.xml)
                    XmlCanonicalizer(limits.xml)
                        .canonicalizeExclusiveElement(input.xml, layout.signatureValuePath)
                }
            context.ensureActive()
            return XmlTimestampTarget(
                source = input,
                canonical = value,
                preparedWork = work,
                limits = limits,
                baseVerification = verifiedBase,
            )
        }
    }
}

private fun OutputFailure.publicFailure(): IllegalArgumentException =
    when (budget) {
        Budget.FINAL_XML -> XmlProcessingException(XmlRejection.OUTPUT_LIMIT)
        Budget.TOKEN -> XmlTimestampBudgetException(XmlTimestampBudget.TOKEN_BYTES)
        Budget.BYTE_WORK -> XmlTimestampBudgetException(XmlTimestampBudget.OUTPUT_WORK)
        Budget.VISITS -> XmlTimestampBudgetException(XmlTimestampBudget.TREE_WORK)
    }
