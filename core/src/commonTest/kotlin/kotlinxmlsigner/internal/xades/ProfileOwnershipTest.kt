package kotlinxmlsigner.internal.xades

import kotlin.test.Test
import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.XmlXadesProfileStatus
import kotlinxmlsigner.internal.signature.SignatureAlgorithms

private const val DIRECT_REQUIRED = "DIRECT_QUALIFYING_PROPERTIES"
private const val ROUTE = "CLASSIC_SIGNED_KEYINFO_ROUTE_NOT_PROCESSED"
private const val EMPTY_PROPERTIES = "MISSING_OR_DUPLICATE_SIGNEDPROPERTIES"
private const val KEY =
    """<ds:KeyInfo xmlns:ds="${SignatureAlgorithms.NAMESPACE}" Id="key"></ds:KeyInfo>"""
private const val KEY_URI = """URI="#key""""
private const val TARGET = """ Target="#s""""
private const val EXTRA_OBJECT =
    """<ds:Object><!--ignored--><?note ok?><Other/><x:Other xmlns:x="$PROFILE_NS"/></ds:Object>"""

internal class ProfileOwnershipTest {
    private val fixture = SignedProfileFixture()
    private val data = fixture.reference(DATA_ATTRIBUTES)
    private val properties = fixture.properties(XmlXadesProfile.CLASSIC_BES)
    private val owner = fixture.qualifying(properties)
    private val references =
        data + fixture.reference(attributes = TYPED_ATTRIBUTES, text = properties)

    @Test
    fun requireOneDirectOwner() {
        val cases =
            listOf(
                "",
                "<ds:Object/>",
                "<ds:Object><QualifyingProperties/></ds:Object>",
                """<ds:Object><x:Other xmlns:x="$PROFILE_NS"/></ds:Object>""",
                owner.replace(oldValue = "</ds:Object>", newValue = "<extra/></ds:Object>"),
            )
        for (objects in cases) {
            val xml = fixture.signedEnvelope(references = data, objects = objects)
            fixture.authenticate(xml).unbound(DIRECT_REQUIRED)
        }
    }

    @Test
    fun checkSignatureAndTarget() {
        val missing = fixture.signedEnvelope(references = data, objects = owner, signatureId = "")
        fixture.authenticate(missing).unbound("SELECTED_SIGNATURE_ID")
        for (replacement in listOf("", """ Target="#p"""")) {
            val xml =
                fixture.signedEnvelope(
                    references = data,
                    objects = owner.replace(oldValue = TARGET, newValue = replacement),
                )
            fixture.authenticate(xml).unbound("TARGET_OWNER_MISMATCH")
        }
    }

    @Test
    fun locateUniqueArchiveOwner() {
        val xml = fixture.signedEnvelope(references = references, objects = EXTRA_OBJECT + owner)
        fixture
            .authenticate(xml)
            .unbound("DIRECT_SINGLE_OBJECT_ONLY", XmlXadesProfileStatus.UNSUPPORTED)
        val scopes = listOf(XadesUnsignedScope.CLASSIC_ARCHIVE, XadesUnsignedScope.BASELINE_ARCHIVE)
        for (scope in scopes) {
            val choice =
                if (scope == XadesUnsignedScope.CLASSIC_ARCHIVE) {
                    XmlXadesProfile.CLASSIC_BES
                } else {
                    XmlXadesProfile.BASELINE_B_B
                }
            val signed = fixture.properties(choice)
            val envelope =
                fixture.document(
                    properties = signed,
                    objects = EXTRA_OBJECT + fixture.qualifying(signed),
                )
            fixture
                .authenticate(envelope, choice, scope)
                .metadata(XmlXadesProfileStatus.CONFORMS, null)
            val empty = fixture.qualifying("")
            for (objects in listOf(EXTRA_OBJECT, empty + empty)) {
                val ambiguous = fixture.signedEnvelope(references = data, objects = objects)
                fixture.authenticate(ambiguous, choice, scope).unbound(DIRECT_REQUIRED)
            }
        }
    }

    @Test
    fun rejectDistributedProperties() {
        val link =
            """<ds:Object><x:QualifyingPropertiesReference xmlns:x="$PROFILE_NS" URI="#sp"/></ds:Object>"""
        val xml = fixture.signedEnvelope(references = references, objects = owner + link)
        fixture
            .authenticate(xml, scope = XadesUnsignedScope.CLASSIC_ARCHIVE)
            .unbound(
                "DISTRIBUTED_QUALIFYING_PROPERTIES_REFERENCE",
                XmlXadesProfileStatus.UNSUPPORTED,
            )
    }

    @Test
    fun returnUnsignedNodeByScope() {
        val objects = fixture.qualifying(properties, """<x:UnsignedProperties Id="u"/>""")
        val xml = fixture.signedEnvelope(references = references, objects = objects)
        fixture
            .authenticate(xml)
            .unbound("UNSIGNED_PROPERTIES_NOT_ASSESSED", XmlXadesProfileStatus.UNSUPPORTED)
        val checked = fixture.authenticate(xml, scope = XadesUnsignedScope.DIRECT_TIMESTAMP)
        val tree = checked.tree
        val obj =
            tree.one(
                checked.engine.shape.signature,
                local = "Object",
                namespace = SignatureAlgorithms.NAMESPACE,
            )
        val unsigned = tree.one(tree.one(obj, "QualifyingProperties"), "UnsignedProperties")
        checked.metadata(XmlXadesProfileStatus.CONFORMS, null, unsigned = unsigned)
    }

    @Test
    fun distinguishSignedKeyInfo() {
        val keyReference =
            fixture.reference(
                attributes = KEY_URI,
                text = KEY,
                transform = SignatureAlgorithms.C14N10,
            )
        for (objects in listOf("", fixture.qualifying(""))) {
            val xml =
                fixture.signedEnvelope(
                    references = data + keyReference,
                    objects = objects,
                    keyInfo = KEY,
                )
            fixture.authenticate(xml).unbound(ROUTE, XmlXadesProfileStatus.UNSUPPORTED)
            val baselineReason = if (objects.isEmpty()) DIRECT_REQUIRED else EMPTY_PROPERTIES
            fixture.authenticate(xml, XmlXadesProfile.BASELINE_B_B).unbound(baselineReason)
        }
    }

    @Test
    fun requirePlainSignedKeyInfo() {
        val ownerWithoutProperties = fixture.qualifying("")
        for (keyInfo in listOf("", KEY)) {
            val xml =
                fixture.signedEnvelope(
                    references = data,
                    objects = ownerWithoutProperties,
                    keyInfo = keyInfo,
                )
            fixture.authenticate(xml).unbound(EMPTY_PROPERTIES)
        }
        val transformed =
            fixture.reference(
                attributes = KEY_URI,
                text = KEY,
                transform = SignatureAlgorithms.C14N10_COMMENTS,
            )
        val xml =
            fixture.signedEnvelope(
                references = transformed,
                objects = ownerWithoutProperties,
                keyInfo = KEY,
            )
        fixture.authenticate(xml).unbound(EMPTY_PROPERTIES)
    }

    @Test
    fun disallowKeyInfoAsData() {
        val internal = fixture.reference(attributes = KEY_URI, text = KEY)
        val xml =
            fixture.signedEnvelope(
                references =
                    internal + fixture.reference(attributes = TYPED_ATTRIBUTES, text = properties),
                objects = owner,
                keyInfo = KEY,
            )
        fixture
            .authenticate(xml)
            .unbound("COUNTERSIGNATURE_OR_INTERNAL_DATA", XmlXadesProfileStatus.UNSUPPORTED)
    }
}
