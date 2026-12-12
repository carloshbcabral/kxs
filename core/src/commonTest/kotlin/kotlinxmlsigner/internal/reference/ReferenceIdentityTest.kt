package kotlinxmlsigner.internal.reference

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinxmlsigner.internal.xml.SNAPSHOT_XML_URI
import kotlinxmlsigner.internal.xml.XmlIdRegistration
import kotlinxmlsigner.internal.xml.XmlIdValuePolicy
import kotlinxmlsigner.internal.xml.children
import kotlinxmlsigner.internal.xml.elementAtPath

internal class ReferenceIdentityTest {
    private val id = XmlIdRegistration(namespaceUri = "", localName = "Id")
    private val plainId = "plain"
    private val firstId = "first"
    private val xmlId = XmlIdRegistration(namespaceUri = SNAPSHOT_XML_URI, localName = "id")
    private val source = "<r Id='plain'><a xml:id='  first  '/><b xml:id='last'/></r>"

    @Test
    fun indexesPhysicalClaimsOnce() {
        val work = referenceWork()
        val policy = XmlIdPolicy(listOf(id, id, xmlId))
        val snapshot = XmlSnapshot.prepare(xml = source, idPolicy = policy, work = work)
        val first = snapshot.elementAtPath(listOf(0)) {}
        val last = snapshot.elementAtPath(listOf(1)) {}
        assertEquals(expected = 3, actual = snapshot.idClaimCount)
        assertEquals(expected = snapshot.idClaimCount, actual = work.processedIdClaims)
        assertEquals(expected = snapshot.rootKey, actual = snapshot.findId(plainId))
        assertEquals(expected = first, actual = snapshot.findId(firstId))
        assertEquals(expected = last, actual = snapshot.findId("last"))
        assertNull(snapshot.findId("  first  "))
        assertEquals(expected = firstId, actual = snapshot.element(first).attributes.single().value)
    }

    @Test
    fun respectsExplicitRegistration() {
        val disabled = XmlIdPolicy(isXmlIdProcessing = false)
        val explicit = XmlIdPolicy(listOf(xmlId), isXmlIdProcessing = false)
        val ignored = XmlSnapshot.prepare(xml = source, idPolicy = disabled, work = referenceWork())
        val indexed = XmlSnapshot.prepare(xml = source, idPolicy = explicit, work = referenceWork())
        assertEquals(expected = 0, actual = ignored.idClaimCount)
        assertEquals(expected = 2, actual = indexed.idClaimCount)
        assertNull(indexed.findId(plainId))
        assertEquals(
            expected = indexed.elementAtPath(listOf(0)) {},
            actual = indexed.findId(firstId),
        )
        val qualified =
            XmlIdPolicy(listOf(XmlIdRegistration(namespaceUri = "urn:attrs", localName = "Id")))
        val xml = "<r xmlns:p='urn:attrs' Id='plain' p:Id='qualified'/>"
        val named = XmlSnapshot.prepare(xml = xml, idPolicy = qualified, work = referenceWork())
        assertNull(named.findId(plainId))
        assertEquals(expected = named.rootKey, actual = named.findId("qualified"))
    }

    @Test
    fun rejectsInvalidRegistryEntries() {
        val invalid =
            listOf(
                XmlIdRegistration(namespaceUri = "", localName = "p:id"),
                XmlIdRegistration(
                    namespaceUri = "",
                    localName = "Id",
                    valuePolicy = XmlIdValuePolicy.XML_ID,
                ),
                XmlIdRegistration(
                    namespaceUri = SNAPSHOT_XML_URI,
                    localName = "lang",
                    valuePolicy = XmlIdValuePolicy.XML_ID,
                ),
            )
        for (entry in invalid) {
            assertReferenceFailure(XmlReferenceRejection.INVALID_ID_POLICY) {
                XmlIdPolicy(listOf(entry))
            }
        }
        val limits = XmlReferenceLimits(maxRegistryEntries = 1)
        assertReferenceFailure(XmlReferenceRejection.ID_LIMIT) {
            XmlIdPolicy(listOf(id, id), limits = limits)
        }
    }

    @Test
    fun distinguishesIdValuePolicies() {
        val policy = XmlIdPolicy(listOf(id))
        val invalid = listOf("xml:id='a   b'", "xml:id='  '", "xml:id='1a'", "Id=' first '")
        for (entry in invalid) {
            assertReferenceFailure(XmlReferenceRejection.INVALID_ID) {
                XmlSnapshot.prepare(xml = "<r $entry/>", idPolicy = policy, work = referenceWork())
            }
        }
        val work = referenceWork()
        assertReferenceFailure(XmlReferenceRejection.DUPLICATE_ID) {
            val xml = "<r Id='target'><other xml:id=' target '/></r>"
            XmlSnapshot.prepare(xml = xml, idPolicy = policy, work = work)
        }
        assertEquals(expected = 1, actual = work.processedIdClaims)
    }

    @Test
    fun boundsClaimsAndNormalizedIds() {
        val work = referenceWork(XmlReferenceLimits(maxIdClaims = 1))
        assertReferenceFailure(XmlReferenceRejection.ID_LIMIT) {
            XmlSnapshot.prepare(xml = source, work = work)
        }
        assertEquals(expected = 1, actual = work.processedIdClaims)
        val xml = "<r xml:id='  é  '/>"
        val exact = referenceWork(XmlReferenceLimits(maxIdValueUtf8Bytes = 2))
        val snapshot = XmlSnapshot.prepare(xml = xml, work = exact)
        assertEquals(expected = snapshot.rootKey, actual = snapshot.findId("é"))
        val short = referenceWork(XmlReferenceLimits(maxIdValueUtf8Bytes = 1))
        assertReferenceFailure(XmlReferenceRejection.ID_LIMIT) {
            XmlSnapshot.prepare(xml = xml, work = short)
        }
        assertEquals(expected = 0, actual = short.processedIdClaims)
    }

    @Test
    fun distinguishesSameTargetForms() {
        val work = referenceWork()
        val xml = "<r><!--outside--><a xml:id='é'><!--inside--></a><b/></r>"
        val snapshot = XmlSnapshot.prepare(xml = xml, work = work)
        val children = snapshot.children(snapshot.rootKey) {}
        val target = snapshot.elementAtPath(listOf(0)) {}
        val inside = snapshot.children(target) {}.single()
        val shorthand = resolve(snapshot, "#%C3%A9", work)
        val pointer = resolve(snapshot, "#xpointer(id('é'))", work)
        assertEquals(expected = target, actual = shorthand.targetKey)
        assertEquals(expected = target, actual = pointer.targetKey)
        assertEquals(expected = 2, actual = work.decodedPercentTriplets)
        assertTrue(shorthand.contains(target, work))
        assertFalse(shorthand.contains(inside, work))
        assertTrue(pointer.contains(inside, work))
        assertFalse(pointer.contains(children.first(), work))
        assertFalse(pointer.contains(children.last(), work))
        assertEquals(expected = 5, actual = work.completedMembershipChecks)
        assertReferenceFailure(XmlReferenceRejection.UNRESOLVED_REFERENCE) {
            resolve(snapshot, "#absent", work)
        }
    }

    @Test
    fun distinguishesDocumentAndRoot() {
        val work = referenceWork()
        val snapshot = XmlSnapshot.prepare(xml = "<!--c--><r/>", work = work)
        val comment = snapshot.children(snapshot.documentKey) {}.first()
        val document = resolve(snapshot, "", work)
        val pointer = resolve(snapshot, "#xpointer(/)", work)
        val root = XmlReferenceSelection.rootElement(snapshot, work)
        assertEquals(expected = snapshot.documentKey, actual = document.targetKey)
        assertEquals(expected = snapshot.documentKey, actual = pointer.targetKey)
        assertEquals(expected = snapshot.rootKey, actual = root.targetKey)
        assertFalse(document.contains(comment, work))
        assertTrue(pointer.contains(comment, work))
        assertFalse(root.contains(comment, work))
        assertFalse(root.contains(snapshot.documentKey, work))
        assertTrue(root.contains(snapshot.rootKey, work))
    }

    private fun resolve(
        snapshot: XmlSnapshot,
        uri: String,
        work: XmlSelectionWork,
    ): XmlNodeSelection =
        XmlReferenceSelection.resolve(snapshot = snapshot, present = true, value = uri, work = work)
}
