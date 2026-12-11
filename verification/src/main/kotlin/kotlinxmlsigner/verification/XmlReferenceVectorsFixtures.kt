package kotlinxmlsigner.verification

internal const val XML_REFERENCE_FIXTURE_SIMPLE_ID_DOCUMENT: String = """<r Id="a"/>"""

internal const val XML_REFERENCE_FIXTURE_COMMENTED_DOCUMENT: String =
    """<?before p?><!--before--><r><a Id="a"><!--inside-->v</a></r><!--after--><?after p?>"""

internal const val XML_REFERENCE_FIXTURE_ELEMENT_WITHOUT_COMMENTS: String = """<a Id="a">v</a>"""

internal const val XML_REFERENCE_FIXTURE_DOCUMENT_WITHOUT_COMMENTS: String =
    """<?before p?>
<r><a Id="a">v</a></r>
<?after p?>"""
