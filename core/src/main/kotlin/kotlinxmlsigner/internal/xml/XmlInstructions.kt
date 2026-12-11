package kotlinxmlsigner.internal.xml

/** Converts the generic reader's complete PI body to the XPath target and string value. */
internal object XmlInstructions {
    fun read(body: String, checkpoint: () -> Unit): XmlInstruction {
        var index = 0
        while (index < body.length && body[index] !in " \t\n\r") {
            checkpoint()
            index++
        }
        val target = body.substring(startIndex = 0, endIndex = index)
        XmlNames.requireNcName(target, checkpoint)
        while (index < body.length && body[index] in " \t\n\r") {
            checkpoint()
            index++
        }
        return XmlInstruction(target, body.substring(index))
    }
}
