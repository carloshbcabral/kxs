package kotlinxmlsigner.internal.payload

import java.security.Key
import java.security.MessageDigest
import java.security.Security
import java.security.Signature
import kotlinxmlsigner.XmlCanonicalXmlContext
import kotlinxmlsigner.XmlPayloadComments
import kotlinxmlsigner.XmlPayloadElement

private const val OV_PROVIDER_READ_REPETITIONS: Int = 3

internal suspend fun ovNoProviderSideEffect() {
    val providers = Security.getProviders().toList()
    val view = outputFixture(OutputFixture.FOREIGN).view(comments = XmlPayloadComments.REQUIRE)
    repeat(OV_PROVIDER_READ_REPETITIONS) {
        view.attributes()
        view.content()
        view.canonicalNamespace("xml")
        view.canonicalNamespaces()
        val frame = checkNotNull(view.enclosingXmlContext())
        frame.attributes()
        check(frame.enclosing() == null)
    }
    val after = Security.getProviders().toList()
    check(after.size == providers.size)
    for (index in providers.indices) check(after[index] === providers[index])
    // Direct retained field types, not a claim of auditing the entire provider/JDK closure.
    for (type in
        listOf(
            XmlPayloadElement::class.java,
            XmlCanonicalXmlContext::class.java,
            PayloadReadContext::class.java,
        )) {
        for (field in type.declaredFields) {
            check(!Key::class.java.isAssignableFrom(field.type))
            check(!Signature::class.java.isAssignableFrom(field.type))
            check(!MessageDigest::class.java.isAssignableFrom(field.type))
            check(!field.type.name.startsWith("org.w3c.dom."))
            check(!field.type.name.startsWith("javax.xml.parsers."))
            check(!field.type.name.endsWith("XmlReader"))
            check(!field.type.name.endsWith("CanonicalProjectionCollector"))
        }
    }
}
