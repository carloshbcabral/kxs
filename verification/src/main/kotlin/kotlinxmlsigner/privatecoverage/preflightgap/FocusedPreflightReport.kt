package kotlinxmlsigner.privatecoverage.preflightgap

private const val MATRIX = "xml-dsig-focused-preflight-v1"
private const val MATRIX_SHA256 = "aa6166d53c96ce8e7fd35fe8f54ec5f4a7ef5e30f3c992529bef8f047e777bd5"

internal fun preflightJson(rows: List<PreflightRow>): String = buildString {
    check(rows.map { it.id } == PREFLIGHT_VECTORS.map { it.id })
    append("""{"matrix":""").append('"').append(MATRIX).append('"')
    append(""","matrixSha256":""").append('"').append(MATRIX_SHA256).append('"')
    append(""","completed":true,"executionComplete":true,"allPassed":""")
    append(rows.all { it.isPassed })
    append(""","count":""").append(rows.size).append(""","cases":[""")
    rows.forEachIndexed { index, row ->
        if (index != 0) append(',')
        check(row.id.matches(Regex("NG[0-9]{3}")))
        append("""{"id":""").append('"').append(row.id).append('"')
        append(""","subject":"PUBLIC_FACADE","status":""").append('"')
        append(if (row.isPassed) "PASS" else "FAIL").append('"')
        append(""","observation":{"code":""").append('"')
        append(if (row.isPassed) "MATCH" else "ASSERTION_FAILURE").append('"').append("}}")
    }
    append("]}")
}
