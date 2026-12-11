package kotlinxmlsigner.internal.c14n

import kotlinxmlsigner.internal.xml.XmlAttribute
import kotlinxmlsigner.internal.xml.XmlComment
import kotlinxmlsigner.internal.xml.XmlInstruction
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlNamespace

/** Uses the existing bounded character encoder for every selected or derived output value. */
internal object CanonicalSelectionOutput {
    fun name(name: XmlName, output: CanonicalByteOutput): Unit {
        if (name.prefix.isNotEmpty()) {
            output.raw(name.prefix)
            output.raw(":")
        }
        output.raw(name.localName)
    }

    fun namespace(binding: XmlNamespace, output: CanonicalByteOutput): Unit {
        output.raw(" xmlns")
        if (binding.prefix.isNotEmpty()) {
            output.raw(":")
            output.raw(binding.prefix)
        }
        output.raw("=\"")
        output.attribute(binding.uri)
        output.raw("\"")
    }

    fun attribute(attribute: XmlAttribute, output: CanonicalByteOutput): Unit {
        output.raw(" ")
        name(name = attribute.name, output = output)
        output.raw("=\"")
        output.attribute(attribute.value)
        output.raw("\"")
    }

    fun comment(node: XmlComment, output: CanonicalByteOutput): Unit {
        output.raw("<!--")
        output.raw(node.value)
        output.raw("-->")
    }

    fun instruction(node: XmlInstruction, output: CanonicalByteOutput): Unit {
        output.raw("<?")
        output.raw(node.target)
        if (node.data.isNotEmpty()) {
            output.raw(" ")
            output.raw(node.data)
        }
        output.raw("?>")
    }
}
