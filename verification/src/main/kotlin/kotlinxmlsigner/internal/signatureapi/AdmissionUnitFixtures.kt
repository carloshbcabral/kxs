package kotlinxmlsigner.internal.signatureapi

import java.security.MessageDigest
import java.util.Collections
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlPayloadComments
import kotlinxmlsigner.internal.c14n.CanonicalProjectedElement
import kotlinxmlsigner.internal.c14n.CanonicalProjectionBudget
import kotlinxmlsigner.internal.c14n.CanonicalProjectionCollector
import kotlinxmlsigner.internal.c14n.CanonicalProjectionLimits
import kotlinxmlsigner.internal.c14n.CanonicalProjectionReceipt
import kotlinxmlsigner.internal.c14n.CanonicalSelectionWriter
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlReferenceSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCanonicalization
import kotlinxmlsigner.internal.signature.SignatureReference
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.elementAtPath

internal const val AD_BASE_FIXTURE: String = "BASE_A2048"
internal const val AD_ENVELOPED_FIXTURE: String = "ENVELOPED_DOCUMENT"
internal const val AD_PAYLOAD_URI: String = "urn:payload"
internal const val AD_UNUSED_URI: String = "urn:unused"
internal const val AD_SECOND_TEXT_ANCHOR: String = ">second<"
internal const val AD_EMPTY_ROOT_OUTPUT: String = "<r></r>"
internal const val AD_SIGNED_URI: String = "urn:signed"
private const val AD_UNIT_OUTPUT_BYTES = 131_072

internal const val AD_EXCLUSIVE: String = "http://www.w3.org/2001/10/xml-exc-c14n#"
internal const val AD_C11: String = "http://www.w3.org/2006/12/xml-c14n11"

internal data class AdUnitRecipe(
    val xml: String,
    val expected: String,
    val path: List<Int> = emptyList(),
    val method: String = AD_EXCLUSIVE,
)

internal data class AdUnitSource(
    val snapshot: XmlSnapshot,
    val work: XmlSelectionWork,
    val target: XmlNodeKey,
)

/** Coverage-only subject: no SignatureEngineResult/VALID flag or JCA verification is fabricated. */
internal class AdUnitRun(
    val source: AdUnitSource,
    val selection: XmlNodeSelection,
    val method: SignatureCanonicalization,
    val receipt: CanonicalProjectionReceipt,
    val bytes: ByteArray,
) {
    val witness: AdmissionReceiptWitness = unitWitness(receipt)

    fun unitWitness(value: CanonicalProjectionReceipt): AdmissionReceiptWitness {
        val reference =
            SignatureReference(
                element = source.target,
                uri = "",
                parsed = XmlReferenceSelection.describe(true, "", source.work),
                type = null,
                transforms = emptyList(),
                digestValue = MessageDigest.getInstance("SHA-256").digest(bytes),
            )
        return AdmissionReceiptWitness(
            reference = reference,
            selection = selection,
            canonicalization = method,
            receipt = value,
            root = checkNotNull(value.root),
        )
    }

    fun sourceCoverage(value: AdmissionReceiptWitness = witness): Unit =
        AdmissionSourceCoverage(
                snapshot = source.snapshot,
                work = source.work,
                witness = value,
                payloadKey = source.target,
                excludedOwner = null,
            )
            .check(XmlPayloadComments.EXCLUDE)

    fun guard(value: AdmissionReceiptWitness = witness, excluded: XmlNodeKey? = null): Unit =
        AdmissionProjectionGuard(source.snapshot, source.work, value)
            .check(payloadKey = source.target, excludedOwner = excluded)
}

internal fun adUnit(
    recipe: AdUnitRecipe,
    selection: (AdUnitSource) -> XmlNodeSelection = { source ->
        XmlNodeSelection.Builder(source.snapshot, source.work)
            .includeSubtree(source.target)
            .build(source.target)
    },
): AdUnitRun {
    val work = XmlSelectionWork(XmlReferenceLimits()) {}
    val snapshot = XmlSnapshot.prepare(xml = recipe.xml, limits = XmlLimits(), work = work)
    val target = snapshot.elementAtPath(recipe.path, work.checkpoint)
    return adRender(
        source = AdUnitSource(snapshot = snapshot, work = work, target = target),
        selection = selection(AdUnitSource(snapshot = snapshot, work = work, target = target)),
        expected = recipe.expected,
        algorithm = recipe.method,
    )
}

internal fun adRender(
    source: AdUnitSource,
    selection: XmlNodeSelection,
    expected: String,
    algorithm: String,
): AdUnitRun {
    val method = checkNotNull(SignatureAlgorithms.canonicalization(algorithm))
    val collector =
        CanonicalProjectionCollector(
            snapshot = source.snapshot,
            target = source.target,
            budget = CanonicalProjectionBudget(CanonicalProjectionLimits(), source.work.checkpoint),
        )
    val bytes =
        CanonicalSelectionWriter.write(
            selection = selection,
            options = method.toCanonicalSelectionOptions(AD_UNIT_OUTPUT_BYTES),
            work = source.work,
            projection = collector,
        )
    check(bytes.contentEquals(expected.encodeToByteArray())) {
        "Real unit output differs from the predeclared literal canonical bytes."
    }
    return AdUnitRun(
        source = source,
        selection = selection,
        method = method,
        receipt = collector.receipt(),
        bytes = bytes,
    )
}

/** Explicit malformed receipt construction is limited to negative internal guard contracts. */
internal fun adReceiptWithRoot(
    unit: AdUnitRun,
    root: CanonicalProjectedElement,
): CanonicalProjectionReceipt {
    val elements = LinkedHashMap<XmlNodeKey, CanonicalProjectedElement>()
    val pending = ArrayDeque<CanonicalProjectedElement>()
    pending.addLast(root)
    while (pending.isNotEmpty()) {
        val element = pending.removeLast()
        elements[element.observedSource] = element
        for (child in element.children) {
            if (child is CanonicalProjectedElement) {
                pending.addLast(child)
            }
        }
    }
    val emitted = LinkedHashSet<XmlNodeKey>()
    for (ordinal in 0 until unit.source.snapshot.nodeCount) {
        val key = unit.source.snapshot.recordAtOrdinal(ordinal).key
        if (unit.receipt.hasNode(key)) {
            emitted.add(key)
        }
    }
    return CanonicalProjectionReceipt(
        snapshot = unit.source.snapshot,
        target = unit.source.target,
        elements = Collections.unmodifiableMap(elements),
        emittedNodes = Collections.unmodifiableSet(emitted),
    )
}
