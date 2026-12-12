package kotlinxmlsigner.internal.certificate

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.TagClass
import at.asitplus.awesn1.encoding.asAsn1BitString
import at.asitplus.awesn1.encoding.decodeToBoolean
import at.asitplus.awesn1.encoding.decodeToInt
import at.asitplus.awesn1.encoding.parse
import kotlinxmlsigner.internal.crypto.checkDerBounds

internal const val NAME_CONSTRAINTS = "2.5.29.30"
internal const val POLICIES = "2.5.29.32"
internal const val POLICY_MAPPINGS = "2.5.29.33"
internal const val POLICY_CONSTRAINTS = "2.5.29.36"
internal const val INHIBIT_ANY = "2.5.29.54"
internal const val ALT_NAME = "2.5.29.17"
private const val KEY_USAGE = "2.5.29.15"
private const val BASIC_CONSTRAINTS = "2.5.29.19"
private const val EXTENDED_USAGE = "2.5.29.37"
private const val CERT_SIGN = 5
private const val MAX_USAGE = 9
private const val EXTENSION_TAG = 3uL
private const val EXTENSION_FIELDS = 3
private const val MAX_NODES = 4_096
private const val MAX_DEPTH = 32

internal fun contextTag(number: ULong, constructed: Boolean = true): Asn1Element.Tag =
    Asn1Element.Tag(number, constructed = constructed, tagClass = TagClass.CONTEXT_SPECIFIC)

internal enum class ExtensionProblem {
    PURPOSE,
    KEY_USAGE,
    NON_CANONICAL,
}

internal class CertificateExtensions
private constructor(
    private val values: Map<String, Asn1Element>,
    private val critical: Set<String>,
    onInvalid: (ExtensionProblem) -> Nothing,
) {
    private val constraints =
        values[BASIC_CONSTRAINTS]
            ?.let { sequence ->
                if (sequence.tag != Asn1Element.Tag.SEQUENCE) onInvalid(ExtensionProblem.PURPOSE)
                certificateDer { sequence.asSequence().children }
            }
            .orEmpty()
    val isCa =
        constraints.firstOrNull()?.let { authority ->
            if (authority.tag != Asn1Element.Tag.BOOL) onInvalid(ExtensionProblem.PURPOSE)
            if (!certificateDer { authority.asPrimitive().decodeToBoolean() }) {
                onInvalid(ExtensionProblem.NON_CANONICAL)
            }
            true
        } == true
    val pathLength =
        constraints.getOrNull(1)?.let { certificateDer { it.asPrimitive().decodeToInt() } }
    private val usage = values[KEY_USAGE]?.let { decodeUsage(it, onInvalid) }
    private val hasSigningUsage = usage == null || usage.getOrNull(CERT_SIGN) == true

    val purposes =
        values[EXTENDED_USAGE]?.let { element ->
            if (element.tag != Asn1Element.Tag.SEQUENCE) onInvalid(ExtensionProblem.PURPOSE)
            val fields = certificateDer { element.asSequence().children }
            val oids = certificateDer { fields.map(::certificateOid).toSet() }
            if (oids.isEmpty() || oids.size != fields.size) onInvalid(ExtensionProblem.PURPOSE)
            oids
        }

    init {
        if (constraints.size > 2 || (pathLength != null && pathLength < 0)) {
            onInvalid(ExtensionProblem.PURPOSE)
        }
    }

    fun keyUsage(): BooleanArray? = usage?.copyOf()

    operator fun get(oid: String): Asn1Element? = values[oid]

    fun isCritical(oid: String): Boolean = oid in critical

    fun hasOnlyUsageConstraints(): Boolean = critical.all {
        it == BASIC_CONSTRAINTS || it == KEY_USAGE || it == EXTENDED_USAGE
    }

    fun checkAnchor() {
        requireSupported(anchorRestrictions.none { it in values })
        requireConstraint(isCa && hasSigningUsage)
    }

    fun checkPath(isIssuer: Boolean) {
        requireSupported(POLICY_MAPPINGS !in values && INHIBIT_ANY !in values)
        requireConstraint(critical.all { it in understood })
        if (isIssuer) {
            requireConstraint(isCa && hasSigningUsage)
            // No intermediate EKU narrowing is supported in this generic profile.
            requireSupported(purposes == null)
        }
        if (NAME_CONSTRAINTS in values) requireConstraint(isIssuer && NAME_CONSTRAINTS in critical)
        if (POLICY_CONSTRAINTS in values) requireConstraint(isIssuer)
    }

    private fun decodeUsage(
        element: Asn1Element,
        onInvalid: (ExtensionProblem) -> Nothing,
    ): BooleanArray {
        if (element.tag != Asn1Element.Tag.BIT_STRING) onInvalid(ExtensionProblem.KEY_USAGE)
        val bits = certificateDer { element.asPrimitive().asAsn1BitString() }
        if (bits.sizeBits <= 0 || bits.sizeBits > MAX_USAGE) onInvalid(ExtensionProblem.KEY_USAGE)
        val set = certificateDer { bits.toBitSet() }
        if (!set[bits.sizeBits - 1]) onInvalid(ExtensionProblem.NON_CANONICAL)
        return BooleanArray(bits.sizeBits.toInt()) { set[it.toLong()] }
    }

    companion object {
        private val anchorRestrictions =
            setOf(NAME_CONSTRAINTS, POLICY_CONSTRAINTS, POLICY_MAPPINGS, INHIBIT_ANY)
        private val understood =
            setOf(
                BASIC_CONSTRAINTS,
                KEY_USAGE,
                EXTENDED_USAGE,
                NAME_CONSTRAINTS,
                POLICIES,
                POLICY_CONSTRAINTS,
            )

        fun read(
            fields: List<Asn1Element>,
            checkpoint: () -> Unit,
            inspect: (Asn1Element) -> Unit = {},
            onInvalidDer: () -> Nothing = { rejectCertificate() },
            onInvalid: (ExtensionProblem) -> Nothing = { rejectCertificate() },
        ): CertificateExtensions {
            val values = mutableMapOf<String, Asn1Element>()
            val critical = mutableSetOf<String>()
            val last = fields.last()
            if (last.tag == contextTag(EXTENSION_TAG)) {
                val entries = certificateDer {
                    val sequence = last.asStructure().children.singleOrNull() ?: rejectCertificate()
                    sequence.asSequence().children
                }
                for (entry in entries) {
                    checkpoint()
                    val parts = certificateDer { entry.asSequence().children }
                    requireCertificate(parts.size in 2..EXTENSION_FIELDS)
                    val oid = certificateDer { certificateOid(parts.first()) }
                    requireCertificate(oid !in values)
                    if (parts.size == EXTENSION_FIELDS) {
                        if (!certificateDer { parts[1].asPrimitive().decodeToBoolean() }) {
                            onInvalidDer()
                        }
                        critical.add(oid)
                    }
                    val value = innerValue(parts.last(), checkpoint)
                    inspect(value)
                    values[oid] = value
                }
            }
            return CertificateExtensions(values, critical, onInvalid)
        }

        fun innerValue(element: Asn1Element, checkpoint: () -> Unit): Asn1Element {
            val bytes = certificateDer { element.asOctetString().content }
            requireCertificate(bytes.isNotEmpty())
            val root = certificateDer { Asn1Element.parse(bytes, limit = bytes.size.toLong()) }
            root.checkDerBounds(
                maxNodes = MAX_NODES,
                maxDepth = MAX_DEPTH,
                checkpoint = checkpoint,
            ) {
                rejectPath(CertificatePathStatus.INPUT_LIMIT)
            }
            requireCertificate(certificateDer { root.derEncoded.contentEquals(bytes) })
            return root
        }
    }
}
