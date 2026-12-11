package kotlinxmlsigner.internal.signature

import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.collections.snapshotList
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.xml.XmlComment
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlInstruction
import kotlinxmlsigner.internal.xml.XmlNames
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.XmlText

/** Bounded direct-child and attribute reading over the existing immutable source. */
internal class SignatureTree(val snapshot: XmlSnapshot, val work: XmlSelectionWork) {
    fun element(
        key: XmlNodeKey,
        localName: String,
        namespace: String = SignatureAlgorithms.NAMESPACE,
    ): XmlElement {
        work.selectionVisit()
        val node = snapshot.record(key).node
        if (
            node !is XmlElement ||
                node.name.namespaceUri != namespace ||
                node.name.localName != localName
        ) {
            rejectSignature(SignatureRejection.STRUCTURE)
        }
        return node
    }

    fun isElement(key: XmlNodeKey, localName: String): Boolean {
        work.selectionVisit()
        val node = snapshot.record(key).node
        return node is XmlElement &&
            node.name.namespaceUri == SignatureAlgorithms.NAMESPACE &&
            node.name.localName == localName
    }

    fun elements(
        key: XmlNodeKey,
        textRejection: SignatureRejection = SignatureRejection.STRUCTURE,
    ): List<XmlNodeKey> = boundedElements(key, Int.MAX_VALUE, textRejection)

    /** Stops before storing the first element beyond the operation's remaining allowance. */
    fun boundedElements(
        key: XmlNodeKey,
        maximumElements: Int,
        textRejection: SignatureRejection = SignatureRejection.STRUCTURE,
    ): List<XmlNodeKey> {
        val result = ArrayList<XmlNodeKey>()
        visitChildren(key) { child ->
            when (val node = snapshot.record(child).node) {
                is XmlElement -> {
                    if (result.size >= maximumElements) {
                        rejectSignature(SignatureRejection.VALUE_LIMIT)
                    }
                    result.add(child)
                }
                is XmlText -> {
                    requireWhitespace(node.value, textRejection)
                }
                is XmlComment,
                is XmlInstruction -> {
                    // Neither node contributes a selected element.
                }
                null -> {
                    rejectSignature(SignatureRejection.STRUCTURE)
                }
            }
        }
        work.frame?.tree(result.size)
        return snapshotList(result)
    }

    fun attributes(
        key: XmlNodeKey,
        allowed: Set<String>,
        rejection: SignatureRejection = SignatureRejection.STRUCTURE,
    ): Map<String, String> {
        val result = LinkedHashMap<String, String>()
        for (attribute in snapshot.element(key).attributes) {
            work.selectionVisit()
            if (attribute.name.namespaceUri.isNotEmpty() || attribute.name.localName !in allowed) {
                rejectSignature(rejection)
            }
            if (attribute.name.localName == "Id") requireNcName(attribute.value, rejection)
            result[attribute.name.localName] = attribute.value
        }
        return result
    }

    fun text(key: XmlNodeKey, maximumCharacters: Int): String {
        val result = StringBuilder()
        visitChildren(key) { child ->
            when (val node = snapshot.record(child).node) {
                is XmlText -> {
                    if (node.value.length > maximumCharacters - result.length) {
                        rejectSignature(SignatureRejection.VALUE_LIMIT)
                    }
                    result.append(node.value)
                }
                is XmlComment,
                is XmlInstruction -> {}
                is XmlElement,
                null -> {
                    rejectSignature(SignatureRejection.STRUCTURE)
                }
            }
        }
        return result.toString()
    }

    fun requireNcName(
        value: String,
        reason: SignatureRejection = SignatureRejection.STRUCTURE,
    ): Unit {
        try {
            XmlNames.requireNcName(value, work::selectionVisit)
        } catch (failure: XmlProcessingException) {
            if (failure.reason != XmlRejection.MALFORMED_XML) throw failure
            rejectSignature(reason)
        }
    }

    fun visitChildren(key: XmlNodeKey, action: (XmlNodeKey) -> Unit): Unit {
        val parent = snapshot.record(key)
        var ordinal = key.ordinal + 1
        while (ordinal < parent.subtreeEndExclusive) {
            work.selectionVisit()
            val child = snapshot.recordAtOrdinal(ordinal)
            action(child.key)
            ordinal = child.subtreeEndExclusive
        }
    }

    private fun requireWhitespace(value: String, reason: SignatureRejection): Unit {
        for (character in value) {
            work.selectionVisit()
            if (!isSignatureWhitespace(character)) rejectSignature(reason)
        }
    }
}

internal fun isSignatureWhitespace(character: Char): Boolean =
    character == ' ' || character == '\t' || character == '\r' || character == '\n'
