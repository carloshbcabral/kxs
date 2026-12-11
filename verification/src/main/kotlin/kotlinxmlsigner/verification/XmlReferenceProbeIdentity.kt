package kotlinxmlsigner.verification

import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.xml.XmlAttribute
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlNamespace
import kotlinxmlsigner.internal.xml.XmlNode
import kotlinxmlsigner.internal.xml.elementAtPath

internal object XmlReferenceProbeIdentity {
    fun distinct(vector: XmlReferenceVector, context: CoroutineContext) {
        val parsed = XmlReferenceProbeSessions.prepare(vector, context)
        assertSiblingKeys(parsed)
        val name = XmlName(namespaceUri = "", localName = "a", prefix = "")
        val sharedChildren = emptyList<XmlNode>()
        val first =
            XmlElement(
                name = name,
                namespaces = emptyList(),
                attributes = emptyList(),
                children = sharedChildren,
            )
        val second = first.copy()
        check(first !== second && first == second) {
            "Structural-equality fixture was not constructed."
        }
        val root =
            XmlElement(
                name = XmlName(namespaceUri = "", localName = "r", prefix = ""),
                namespaces = emptyList(),
                attributes = emptyList(),
                children = listOf(first, second),
            )
        val work = XmlReferenceProbeSessions.work(vector) { context.ensureActive() }
        val snapshot =
            XmlSnapshot.fromDocument(
                document = XmlDocument(listOf(root)),
                idPolicy = XmlReferenceProbeSessions.policy(vector, work),
                work = work,
            )
        val copied = XmlReferenceProbeSessions.resolve(vector, snapshot, work)
        assertSiblingKeys(copied)
        val left = snapshot.elementAtPath(listOf(0), work.checkpoint)
        val right = snapshot.elementAtPath(listOf(1), work.checkpoint)
        check(snapshot.element(left) == snapshot.element(right)) {
            "The source-value-equality condition disappeared during freezing."
        }
    }

    fun foreign(vector: XmlReferenceVector, context: CoroutineContext): Nothing {
        val first = XmlReferenceProbeSessions.prepare(vector, context)
        val second = XmlReferenceProbeSessions.prepare(vector, context)
        second.snapshot.record(checkNotNull(first.selection.targetKey))
        error("A foreign snapshot key was accepted.")
    }

    fun ownership(vector: XmlReferenceVector, context: CoroutineContext): XmlReferenceProbeSession {
        val attributes =
            mutableListOf(
                XmlAttribute(XmlName(namespaceUri = "", localName = "Id", prefix = ""), "a"),
            )
        val namespaces = mutableListOf<XmlNamespace>()
        val children = mutableListOf<XmlNode>()
        val root =
            XmlElement(
                name = XmlName(namespaceUri = "", localName = "r", prefix = ""),
                namespaces = namespaces,
                attributes = attributes,
                children = children,
            )
        val roots = mutableListOf<XmlNode>(root)
        val work = XmlReferenceProbeSessions.work(vector) { context.ensureActive() }
        val snapshot =
            XmlSnapshot.fromDocument(
                document = XmlDocument(roots),
                idPolicy = XmlReferenceProbeSessions.policy(vector, work),
                work = work,
            )
        attributes.clear()
        namespaces.add(XmlNamespace(prefix = "p", uri = "urn:changed"))
        children.add(
            XmlElement(
                name = root.name,
                namespaces = emptyList(),
                attributes = emptyList(),
                children = emptyList(),
            ),
        )
        roots.clear()
        val session = XmlReferenceProbeSessions.resolve(vector, snapshot, work)
        val frozen = snapshot.element(snapshot.rootKey)
        check(frozen.attributes.single().value == "a" && frozen.children.isEmpty()) {
            "Caller builder mutation changed the frozen tree."
        }
        check(!snapshot.namespaceContext(snapshot.rootKey, work).containsKey("p")) {
            "Caller namespace mutation changed the frozen context."
        }
        check(snapshot.findId("a") == snapshot.rootKey && snapshot.idClaimCount == 1) {
            "Caller mutation changed the frozen ID claims."
        }
        return session
    }

    fun requireForeign(first: XmlReferenceProbeSession, second: XmlReferenceProbeSession) {
        try {
            second.snapshot.record(checkNotNull(first.selection.targetKey))
            error("A concurrent operation accepted another owner's source key.")
        } catch (failure: XmlReferenceException) {
            check(failure.reason == XmlReferenceRejection.FOREIGN_SNAPSHOT) {
                "Concurrent owner isolation returned a different rejection."
            }
        }
    }

    private fun assertSiblingKeys(session: XmlReferenceProbeSession) {
        val left = session.snapshot.elementAtPath(listOf(0), session.work.checkpoint)
        val right = session.snapshot.elementAtPath(listOf(1), session.work.checkpoint)
        check(left != right && left !== right) {
            "Equal siblings were assigned one source identity."
        }
        check(
            session.snapshot.record(left).parent == session.snapshot.rootKey &&
                session.snapshot.record(right).parent == session.snapshot.rootKey,
        ) {
            "Sibling identities lost their original parent."
        }
    }
}
