package kotlinxmlsigner.verification.octets

internal object OctetDocuments {
    val all: List<OctetDocument> =
        listOf(
            OctetDocument(id = "D001", xml = "<r>é😀&amp;<!--c--><?p x?><x/></r>"),
            OctetDocument(
                id = "D002",
                xml =
                    """<a xml:base="dir/" xml:lang="en" xml:space="preserve" xml:id="owner" xml:custom="v"><l xml:base="file">é<!--c--></l></a>""",
                path = listOf(0),
            ),
            OctetDocument(
                id = "D003",
                xml = """<r xmlns:p="urn:p" xmlns:u="urn:u"><p:l>u:QName</p:l></r>""",
                path = listOf(0),
                prefixes = setOf("u"),
            ),
            OctetDocument(
                id = "D004",
                xml = "<?before x?><r><!--inside--></r><?after x?><!--outside-->",
            ),
            OctetDocument(id = "D005", xml = "<r>�</r>"),
        )

    fun expected(document: OctetDocument, route: OctetRoute, comments: Boolean): String {
        val comment = if (comments) "<!--c-->" else ""
        return when (document.id) {
            "D001" -> {
                "<r>é😀&amp;$comment<?p x?><x></x></r>"
            }
            "D002" -> {
                baseExpected(route, comment)
            }
            "D003" -> {
                when {
                    route.isElement -> """<p:l xmlns:p="urn:p" xmlns:u="urn:u">u:QName</p:l>"""
                    route.isExclusive ->
                        """<r xmlns:u="urn:u"><p:l xmlns:p="urn:p">u:QName</p:l></r>"""
                    else -> """<r xmlns:p="urn:p" xmlns:u="urn:u"><p:l>u:QName</p:l></r>"""
                }
            }
            "D004" -> {
                val inside = if (comments) "<!--inside-->" else ""
                if (route.isElement) {
                    "<r>$inside</r>"
                } else {
                    val outside = if (comments) "\n<!--outside-->" else ""
                    "<?before x?>\n<r>$inside</r>\n<?after x?>$outside"
                }
            }
            "D005" -> {
                "<r>�</r>"
            }
            else -> {
                error("Unknown predeclared document.")
            }
        }
    }

    private fun baseExpected(route: OctetRoute, comment: String): String =
        when {
            !route.isElement ->
                """<a xml:base="dir/" xml:custom="v" xml:id="owner" xml:lang="en" xml:space="preserve"><l xml:base="file">é$comment</l></a>"""
            route.isExclusive -> """<l xml:base="file">é$comment</l>"""
            route.isVersion11 ->
                """<l xml:base="dir/file" xml:lang="en" xml:space="preserve">é$comment</l>"""
            else ->
                """<l xml:base="file" xml:custom="v" xml:id="owner" xml:lang="en" xml:space="preserve">é$comment</l>"""
        }
}
