package kotlinxmlsigner.internal.signature

import java.math.BigInteger
import java.time.OffsetDateTime
import java.time.format.DateTimeParseException
import javax.security.auth.x500.X500Principal
import kotlinxmlsigner.internal.collections.snapshotList
import kotlinxmlsigner.internal.xml.XmlComment
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlInstruction
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.XmlText

/** Unauthenticated observations from the selected signature's unsigned properties. */
internal data class ClassicValidationReferences(
    val certificates: List<CertificateReference>,
    val crls: List<CrlReference>,
    val ocsp: List<OcspReference>,
) {
    override fun toString(): String = "ClassicValidationReferences"
}

internal class ReferenceDigest(bytes: ByteArray) {
    init {
        require(bytes.size == SignatureAlgorithms.SHA256_BYTES)
    }

    private val digest = bytes.copyOf()

    fun copySha256(): ByteArray = digest.copyOf()
}

internal data class CertificateReference(
    val digest: ReferenceDigest,
    val issuer: X500Principal,
    val serial: BigInteger,
)

internal data class CrlReference(
    val digest: ReferenceDigest,
    val identifier: CrlReferenceIdentifier?,
)

internal data class CrlReferenceIdentifier(
    val issuer: X500Principal,
    val issueTime: OffsetDateTime,
    val number: BigInteger?,
)

internal sealed interface ReferenceResponder {
    data class ByName(val principal: X500Principal) : ReferenceResponder

    class ByKey(encoded: ByteArray) : ReferenceResponder {
        private val der = encoded.copyOf()

        fun copyDer(): ByteArray = der.copyOf()
    }
}

internal data class OcspReference(
    val digest: ReferenceDigest,
    val responder: ReferenceResponder,
    val producedAt: OffsetDateTime,
)

private const val XADES_NAMESPACE = "http://uri.etsi.org/01903/v1.3.2#"
private const val MAXIMUM_REFERENCES = 32
private const val MAXIMUM_NAME = 1024
private const val MAXIMUM_DATE = 64
private const val MAXIMUM_INTEGER = 64
private const val MAXIMUM_HINT = 1024
private const val MAXIMUM_BINARY_TEXT = 256
private val dateTime =
    Regex(
        """[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-](?:(?:0[0-9]|1[0-3]):[0-5][0-9]|14:00))""",
    )

/** SHA-256 subset. Call with the direct unsigned container of the already verified signature. */
internal class ClassicValidationReferenceParser(private val tree: SignatureTree) {
    private var remainingReferences = MAXIMUM_REFERENCES

    fun read(unsigned: XmlNodeKey): ClassicValidationReferences? {
        remainingReferences = MAXIMUM_REFERENCES
        tree.element(
            key = unsigned,
            localName = "UnsignedSignatureProperties",
            namespace = XADES_NAMESPACE,
        )
        var certificates: XmlNodeKey? = null
        var revocation: XmlNodeKey? = null
        tree.visitReferenceElements(unsigned) { child ->
            when {
                tree.isXadesElement(child, "CompleteCertificateRefs") -> {
                    if (certificates != null) malformed()
                    certificates = child
                }

                tree.isXadesElement(child, "CompleteRevocationRefs") -> {
                    if (revocation != null) malformed()
                    revocation = child
                }
            }
        }
        val certificateContainer = certificates
        val revocationContainer = revocation
        if (certificateContainer == null && revocationContainer == null) return null
        if (certificateContainer == null || revocationContainer == null) malformed()
        return readReferences(certificateContainer, revocationContainer)
    }

    private fun readReferences(
        certificateContainer: XmlNodeKey,
        revocationContainer: XmlNodeKey,
    ): ClassicValidationReferences {
        tree.attributes(certificateContainer, setOf("Id"))
        val certRefs =
            tree.referenceFields(key = certificateContainer, minimum = 1, maximum = 1).single()
        val certs =
            readList(key = certRefs, container = "CertRefs", entry = "Cert", parse = ::certificate)
        tree.attributes(revocationContainer, setOf("Id"))
        val groups = tree.referenceFields(key = revocationContainer, minimum = 1, maximum = 3)
        if (groups.any { tree.isXadesElement(it, "OtherRefs") }) unsupported()
        val crls = groups.firstOrNull()?.takeIf { tree.isXadesElement(it, "CRLRefs") }
        val ocsp = groups.lastOrNull()?.takeIf { tree.isXadesElement(it, "OCSPRefs") }
        if (groups.size != listOfNotNull(crls, ocsp).size) malformed()
        return ClassicValidationReferences(
            certificates = certs,
            crls =
                crls
                    ?.let { group ->
                        readList(
                            key = group,
                            container = "CRLRefs",
                            entry = "CRLRef",
                            parse = ::crl,
                        )
                    }
                    .orEmpty(),
            ocsp =
                ocsp
                    ?.let { group ->
                        readList(
                            key = group,
                            container = "OCSPRefs",
                            entry = "OCSPRef",
                            parse = ::ocsp,
                        )
                    }
                    .orEmpty(),
        )
    }

    private fun certificate(key: XmlNodeKey): CertificateReference {
        attributesWithHint(key)
        val (digest, issuerSerial) = tree.referenceFields(key = key, minimum = 2, maximum = 2)
        tree.element(key = issuerSerial, localName = "IssuerSerial", namespace = XADES_NAMESPACE)
        tree.attributes(issuerSerial, emptySet())
        val (issuer, serial) = tree.referenceFields(key = issuerSerial, minimum = 2, maximum = 2)
        tree.element(key = issuer, localName = "X509IssuerName")
        tree.element(key = serial, localName = "X509SerialNumber")
        return CertificateReference(
            digest = readDigest(digest, "CertDigest"),
            issuer = tree.readPrincipal(issuer),
            serial = tree.readInteger(serial),
        )
    }

    private fun crl(key: XmlNodeKey): CrlReference {
        tree.attributes(key, emptySet())
        val parts = tree.referenceFields(key = key, minimum = 1, maximum = 2)
        val id = parts.getOrNull(1)?.let(::crlIdentifier)
        return CrlReference(readDigest(parts.first(), "DigestAlgAndValue"), id)
    }

    private fun crlIdentifier(key: XmlNodeKey): CrlReferenceIdentifier {
        tree.element(key = key, localName = "CRLIdentifier", namespace = XADES_NAMESPACE)
        attributesWithHint(key)
        val parts = tree.referenceFields(key = key, minimum = 2, maximum = 3)
        tree.element(key = parts[0], localName = "Issuer", namespace = XADES_NAMESPACE)
        tree.element(key = parts[1], localName = "IssueTime", namespace = XADES_NAMESPACE)
        val number =
            parts.getOrNull(2)?.let { field ->
                tree.element(key = field, localName = "Number", namespace = XADES_NAMESPACE)
                tree.readInteger(field)
            }
        return CrlReferenceIdentifier(tree.readPrincipal(parts[0]), tree.readDate(parts[1]), number)
    }

    private fun ocsp(key: XmlNodeKey): OcspReference {
        tree.attributes(key, emptySet())
        val parts = tree.referenceFields(key = key, minimum = 1, maximum = 2)
        if (parts.size == 1) unsupported()
        val (identifier, digest) = parts
        tree.element(key = identifier, localName = "OCSPIdentifier", namespace = XADES_NAMESPACE)
        attributesWithHint(identifier)
        val (responder, producedAt) =
            tree.referenceFields(key = identifier, minimum = 2, maximum = 2)
        tree.element(key = responder, localName = "ResponderID", namespace = XADES_NAMESPACE)
        tree.element(key = producedAt, localName = "ProducedAt", namespace = XADES_NAMESPACE)
        tree.attributes(responder, emptySet())
        val choice = tree.referenceFields(key = responder, minimum = 1, maximum = 1).single()
        val id =
            when {
                tree.isXadesElement(choice, "ByName") ->
                    ReferenceResponder.ByName(tree.readPrincipal(choice))
                tree.isXadesElement(choice, "ByKey") ->
                    ReferenceResponder.ByKey(tree.readBinary(choice, 64))
                else -> malformed()
            }
        return OcspReference(readDigest(digest, "DigestAlgAndValue"), id, tree.readDate(producedAt))
    }

    private fun readDigest(key: XmlNodeKey, local: String): ReferenceDigest {
        tree.element(key = key, localName = local, namespace = XADES_NAMESPACE)
        tree.attributes(key, emptySet())
        val (method, value) = tree.referenceFields(key = key, minimum = 2, maximum = 2)
        tree.element(key = method, localName = "DigestMethod")
        tree.element(key = value, localName = "DigestValue")
        val algorithm = tree.attributes(method, setOf("Algorithm"))["Algorithm"] ?: malformed()
        if (algorithm != SignatureAlgorithms.SHA256) unsupported()
        tree.referenceFields(key = method, minimum = 0, maximum = 0)
        val bytes = tree.readBinary(value, SignatureAlgorithms.SHA256_BYTES)
        if (bytes.size != SignatureAlgorithms.SHA256_BYTES) malformed()
        return ReferenceDigest(bytes)
    }

    private fun attributesWithHint(key: XmlNodeKey) {
        val uri = tree.attributes(key, setOf("URI"))["URI"]
        if (uri != null && uri.length > MAXIMUM_HINT) {
            rejectSignature(SignatureRejection.VALUE_LIMIT)
        }
    }

    private fun <T> readList(
        key: XmlNodeKey,
        container: String,
        entry: String,
        parse: (XmlNodeKey) -> T,
    ): List<T> {
        tree.element(key = key, localName = container, namespace = XADES_NAMESPACE)
        tree.attributes(key, emptySet())
        val result = ArrayList<T>()
        tree.visitReferenceElements(key) { child ->
            if (remainingReferences == 0) rejectSignature(SignatureRejection.VALUE_LIMIT)
            remainingReferences--
            tree.element(key = child, localName = entry, namespace = XADES_NAMESPACE)
            result.add(parse(child))
        }
        if (result.isEmpty()) malformed()
        return snapshotList(result)
    }
}

private fun SignatureTree.readBinary(key: XmlNodeKey, maximum: Int): ByteArray =
    SignatureBase64.decode(
            lexical = referenceText(key, MAXIMUM_BINARY_TEXT),
            maximumLexicalCharacters = MAXIMUM_BINARY_TEXT,
            maximumDecodedBytes = maximum,
            checkpoint = work.checkpoint,
        )
        .also { if (it.isEmpty()) malformed() }

private fun SignatureTree.readPrincipal(key: XmlNodeKey): X500Principal {
    val value = referenceText(key, MAXIMUM_NAME)
    if (value.isBlank()) malformed()
    return try {
        X500Principal(value)
    } catch (_: IllegalArgumentException) {
        malformed()
    }
}

private fun SignatureTree.readInteger(key: XmlNodeKey): BigInteger {
    val value = referenceText(key, MAXIMUM_INTEGER).trim()
    if (value.isEmpty() || value.any { it !in '0'..'9' }) malformed()
    return BigInteger(value)
}

private fun SignatureTree.readDate(key: XmlNodeKey): OffsetDateTime {
    val value = referenceText(key, MAXIMUM_DATE).trim()
    if (!dateTime.matches(value) || value.startsWith("0000-")) malformed()
    return try {
        OffsetDateTime.parse(value)
    } catch (_: DateTimeParseException) {
        malformed()
    }
}

private fun SignatureTree.referenceText(key: XmlNodeKey, maximum: Int): String {
    attributes(key, emptySet())
    return text(key, maximum)
}

private fun SignatureTree.referenceFields(
    key: XmlNodeKey,
    minimum: Int,
    maximum: Int,
): List<XmlNodeKey> {
    val result = ArrayList<XmlNodeKey>(maximum)
    visitReferenceElements(key) { child ->
        if (result.size == maximum) malformed()
        result.add(child)
    }
    if (result.size < minimum) malformed()
    return result
}

private fun SignatureTree.visitReferenceElements(key: XmlNodeKey, action: (XmlNodeKey) -> Unit) {
    visitChildren(key) { child ->
        when (val node = snapshot.record(child).node) {
            is XmlElement -> {
                action(child)
            }
            is XmlText -> {
                for (character in node.value) {
                    work.selectionVisit()
                    if (!isSignatureWhitespace(character)) malformed()
                }
            }
            is XmlComment,
            is XmlInstruction,
            null -> {}
        }
    }
}

private fun SignatureTree.isXadesElement(key: XmlNodeKey, local: String): Boolean {
    work.selectionVisit()
    val node = snapshot.record(key).node
    return node is XmlElement &&
        node.name.namespaceUri == XADES_NAMESPACE &&
        node.name.localName == local
}

private fun malformed(): Nothing = rejectSignature(SignatureRejection.STRUCTURE)

private fun unsupported(): Nothing = rejectSignature(SignatureRejection.UNSUPPORTED_PARAMETERS)
