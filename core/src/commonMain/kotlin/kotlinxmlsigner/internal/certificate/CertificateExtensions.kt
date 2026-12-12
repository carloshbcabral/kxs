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

internal class CertificateExtensions
private constructor(
    private val values: Map<String, Asn1Element>,
    private val critical: Set<String>,
) {
    private val constraints = values[BASIC_CONSTRAINTS]?.run { asSequence().children }.orEmpty()
    val isCa = constraints.firstOrNull()?.run { asPrimitive().decodeToBoolean() } == true
    val pathLength = constraints.getOrNull(1)?.run { asPrimitive().decodeToInt() }
    private val usage = values[KEY_USAGE]?.let(::decodeUsage)
    private val hasSigningUsage = usage == null || usage.getOrNull(CERT_SIGN) == true

    val purposes =
        values[EXTENDED_USAGE]?.let { element ->
            val fields = element.asSequence().children
            val oids = fields.map(::certificateOid).toSet()
            requireCertificate(oids.isNotEmpty() && oids.size == fields.size)
            oids
        }

    init {
        requireCertificate(constraints.size <= 2 && (constraints.isEmpty() || isCa))
        requireCertificate(pathLength == null || pathLength >= 0)
    }

    fun keyUsage(): BooleanArray? = usage?.copyOf()

    operator fun get(oid: String): Asn1Element? = values[oid]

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

    private fun decodeUsage(element: Asn1Element): BooleanArray {
        val bits = element.asPrimitive().asAsn1BitString()
        requireCertificate(bits.sizeBits > 0 && bits.sizeBits <= MAX_USAGE)
        val set = bits.toBitSet()
        requireCertificate(set[bits.sizeBits - 1])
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
            return certificateDer { CertificateExtensions(values, critical) }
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
