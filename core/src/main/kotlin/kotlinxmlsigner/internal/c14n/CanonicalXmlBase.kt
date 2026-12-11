package kotlinxmlsigner.internal.c14n

/** C14N1.1 section2.4 joins raw XML Base values; no decoding, escaping or resource access. */
internal object CanonicalXmlBase {
    fun fixup(omitted: List<String>, own: String?, checkpoint: () -> Unit): String {
        val values = if (own == null) omitted else omitted + own
        var result = values.last()
        for (index in values.lastIndex - 1 downTo 0) {
            checkpoint()
            result = join(base = values[index], reference = result, checkpoint = checkpoint)
        }
        return result
    }

    private fun join(base: String, reference: String, checkpoint: () -> Unit): String {
        val outer = BaseParts.parse(base)
        val inner = BaseParts.parse(reference)
        // RFC3986 section5.2.2 permits this non-strict same-scheme interoperability option.
        val scheme = inner.scheme?.takeUnless { it.equals(outer.scheme, ignoreCase = true) }
        val resolved =
            when {
                scheme != null ->
                    BaseParts(
                        scheme = scheme,
                        authority = inner.authority,
                        path = removeDots(inner.path, checkpoint),
                        query = inner.query,
                    )
                inner.authority != null ->
                    BaseParts(
                        scheme = outer.scheme,
                        authority = inner.authority,
                        path = removeDots(inner.path, checkpoint),
                        query = inner.query,
                    )
                else -> resolvePath(base = outer, reference = inner, checkpoint = checkpoint)
            }
        return resolved.render()
    }

    private fun resolvePath(
        base: BaseParts,
        reference: BaseParts,
        checkpoint: () -> Unit,
    ): BaseParts {
        val basePath = trailingParent(base.path)
        if (reference.path.isEmpty()) {
            return BaseParts(
                scheme = base.scheme,
                authority = base.authority,
                path = basePath,
                query = reference.query ?: base.query,
            )
        }
        val merged =
            when {
                reference.path.startsWith('/') -> reference.path
                base.authority != null && basePath.isEmpty() -> "/${reference.path}"
                else ->
                    basePath.substring(startIndex = 0, endIndex = basePath.lastIndexOf('/') + 1) +
                        reference.path
            }
        return BaseParts(
            scheme = base.scheme,
            authority = base.authority,
            path = removeDots(merged, checkpoint),
            query = reference.query,
        )
    }

    private fun trailingParent(path: String): String =
        if (path == ".." || path.endsWith("/..")) "$path/" else path

    private fun removeDots(path: String, checkpoint: () -> Unit): String {
        val isAbsolute = path.startsWith('/')
        val segments = ArrayList<String>()
        var offset = 0
        var last = ""
        while (offset <= path.length) {
            checkpoint()
            val slash = path.indexOf('/', offset).let { if (it < 0) path.length else it }
            last = path.substring(startIndex = offset, endIndex = slash)
            appendSegment(segments, last, isAbsolute)
            offset = slash + 1
        }
        val body = segments.joinToString("/")
        val leading = if (isAbsolute) "/" else ""
        val isTerminated = last.isEmpty() || last == "." || last == ".."
        val trailing = if (body.isNotEmpty() && isTerminated) "/" else ""
        return leading + body + trailing
    }

    private fun appendSegment(segments: MutableList<String>, segment: String, isAbsolute: Boolean) {
        when (segment) {
            "",
            "." -> Unit
            ".." -> removeParent(segments, isAbsolute)
            else -> segments.add(segment)
        }
    }

    private fun removeParent(segments: MutableList<String>, isAbsolute: Boolean) {
        if (segments.isNotEmpty() && segments.last() != "..") {
            segments.removeAt(segments.lastIndex)
        } else if (!isAbsolute) {
            segments.add("..")
        }
    }
}

/** AppendixB-style decomposition, retaining absent/empty query and raw LEIRI components. */
private class BaseParts(
    val scheme: String?,
    val authority: String?,
    val path: String,
    val query: String?,
) {
    fun render(): String = buildString {
        if (scheme != null) append(scheme).append(':')
        if (authority != null) append("//").append(authority)
        append(path)
        if (query != null) append('?').append(query)
    }

    companion object {
        fun parse(value: String): BaseParts {
            val withoutFragment = value.substringBefore('#')
            val queryAt = withoutFragment.indexOf('?')
            val query = if (queryAt < 0) null else withoutFragment.substring(queryAt + 1)
            val head =
                if (queryAt < 0) {
                    withoutFragment
                } else {
                    withoutFragment.substring(startIndex = 0, endIndex = queryAt)
                }
            val colon = head.indexOf(':')
            val slash = head.indexOf('/')
            val hasScheme = colon > 0 && (slash < 0 || colon < slash)
            val scheme = if (hasScheme) head.substring(startIndex = 0, endIndex = colon) else null
            val remainder = if (hasScheme) head.substring(colon + 1) else head
            if (!remainder.startsWith("//")) {
                return BaseParts(scheme = scheme, authority = null, path = remainder, query = query)
            }
            val pathAt = remainder.indexOf('/', startIndex = 2)
            val authority =
                if (pathAt < 0) {
                    remainder.substring(2)
                } else {
                    remainder.substring(startIndex = 2, endIndex = pathAt)
                }
            val path = if (pathAt < 0) "" else remainder.substring(pathAt)
            return BaseParts(scheme = scheme, authority = authority, path = path, query = query)
        }
    }
}
