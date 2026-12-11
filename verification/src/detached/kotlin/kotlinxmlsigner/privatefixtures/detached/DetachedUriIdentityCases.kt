package kotlinxmlsigner.privatefixtures.detached

private const val ENCODED_UTF8_URI: String = "urn:kxs:caf%C3%A9"

/** The consumer receives the exact authenticated token; the library does not normalize it. */
internal class DetachedUriIdentityCases(private val fixture: DetachedFixture) {
    suspend fun run(): Unit {
        pairedTokens(number = 138, left = "urn:kxs:a%2Fb", right = "urn:kxs:a/b")
        pairedTokens(number = 139, left = "urn:kxs:a+b", right = "urn:kxs:a%20b")
        pairedTokens(number = 140, left = "urn:kxs:a%252Fb", right = "urn:kxs:a%2Fb")
        val probe =
            token(
                uri = ENCODED_UTF8_URI,
                content = fixture.content(DetachedBody.ALL256),
                offered = mapOf(ENCODED_UTF8_URI to fixture.content(DetachedBody.ALL256)),
            )
        fixture.done(
            number = 141,
            observation = "PERCENT_ENCODED_UTF8_URI_VALID",
            operations = 2,
            probes = listOf(probe),
        )
        pairedTokens(number = 147, left = ENCODED_UTF8_URI, right = "urn:kxs:caf%c3%a9")
    }

    private suspend fun pairedTokens(number: Int, left: String, right: String): Unit {
        val first = fixture.content(DetachedBody.ALL256)
        val second = fixture.content(DetachedBody.BOM_CRLF)
        val offered = mapOf(left to first, right to second)
        val a = token(uri = left, content = first, offered = offered)
        val b = token(uri = right, content = second, offered = offered)
        fixture.done(
            number = number,
            observation = "EXACT_URI_TOKENS_DISTINCT",
            operations = 4,
            probes = listOf(a, b),
        )
    }

    private suspend fun token(
        uri: String,
        content: ByteArray,
        offered: Map<String, ByteArray>,
    ): DetachedProbe {
        val pair = fixture.keys(DETACHED_RSA_ROLE)
        val created = fixture.create(pair = pair, content = content, referenceUri = uri)
        val resolver =
            DetachedResolver(
                expectedUri = uri,
                expectedMaxBytes = DETACHED_RESOURCE_CAP,
                source = { offered[uri] },
            )
        val probe =
            fixture.probe(
                xml = created.xml,
                key = pair.public,
                requiredUri = uri,
                resolver = resolver,
            )
        detachedValid(probe = probe, content = content, referenceUri = uri)
        return probe
    }
}
