package kotlinxmlsigner.verification.coverage.raw

// Original synthetic raw150 matrix
// b487688c19c15e1a838d3f0f961d9f82bec66d9145674a6ef46e467ba33ccb27.
internal val rawCases0: List<RawCase> =
    listOf(
        RawCase(
            id = "A01",
            xml = "<root/>",
            expectation = RAW_FIXED_VALUE_001,
            group = RAW_FIXED_VALUE_019,
            expected = RawExpected(tokens = listOf("S|||root", "E|||root"), version = null),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "A02",
            xml = "<r a='v'/>",
            expectation = RAW_FIXED_VALUE_001,
            group = RAW_FIXED_VALUE_019,
            expected =
                RawExpected(
                    tokens = listOf(RAW_FIXED_VALUE_015, "A|||a|v", RAW_FIXED_VALUE_005),
                    version = null,
                ),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "A03",
            xml = "<p:r xmlns:p='urn:x' p:a='v'/>",
            expectation = RAW_FIXED_VALUE_001,
            group = RAW_FIXED_VALUE_019,
            expected =
                RawExpected(
                    tokens = listOf("S|urn:x|p|r", "A|urn:x|p|a|v", "E|urn:x|p|r"),
                    version = null,
                ),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "A04",
            xml = "<?target data?><r/>",
            expectation = RAW_FIXED_VALUE_001,
            group = RAW_FIXED_VALUE_019,
            expected =
                RawExpected(
                    tokens = listOf("P|target|data", RAW_FIXED_VALUE_015, RAW_FIXED_VALUE_005),
                    version = null,
                ),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "B01",
            xml = "<\u00e9/>",
            expectation = RAW_FIXED_VALUE_001,
            group = "bmp",
            expected =
                RawExpected(
                    tokens = listOf(RAW_FIXED_VALUE_017, RAW_FIXED_VALUE_007),
                    version = null,
                ),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "B02",
            xml = "<r \u6f22='v'/>",
            expectation = RAW_FIXED_VALUE_001,
            group = "bmp",
            expected =
                RawExpected(
                    tokens = listOf(RAW_FIXED_VALUE_015, "A|||\u6f22|v", RAW_FIXED_VALUE_005),
                    version = null,
                ),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "B03",
            xml = "<\u00e9:r xmlns:\u00e9='urn:x' \u00e9:a='v'/>",
            expectation = RAW_FIXED_VALUE_001,
            group = "bmp",
            expected =
                RawExpected(
                    tokens = listOf("S|urn:x|\u00e9|r", "A|urn:x|\u00e9|a|v", "E|urn:x|\u00e9|r"),
                    version = null,
                ),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "B04",
            xml = "<?\u6f22 data?><r/>",
            expectation = RAW_FIXED_VALUE_001,
            group = "bmp",
            expected =
                RawExpected(
                    tokens = listOf("P|\u6f22|data", RAW_FIXED_VALUE_015, RAW_FIXED_VALUE_005),
                    version = null,
                ),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "B05",
            xml = "<a\u0301/>",
            expectation = RAW_FIXED_VALUE_001,
            group = "bmp",
            expected = RawExpected(tokens = listOf("S|||a\u0301", "E|||a\u0301"), version = null),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "B06",
            xml = "<?xml version='1.0'?><\u00e9/>",
            expectation = RAW_FIXED_VALUE_001,
            group = RAW_FIXED_VALUE_030,
            expected =
                RawExpected(
                    tokens = listOf(RAW_FIXED_VALUE_017, RAW_FIXED_VALUE_007),
                    version = "1.0",
                ),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "V01",
            xml = "<?xml version='1.1'?><\u00e9/>",
            expectation = RAW_FIXED_VALUE_001,
            group = RAW_FIXED_VALUE_030,
            expected =
                RawExpected(
                    tokens = listOf(RAW_FIXED_VALUE_017, RAW_FIXED_VALUE_007),
                    version = "1.1",
                ),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "S01",
            xml = "<\ud800\udc00/>",
            expectation = RAW_FIXED_VALUE_001,
            group = RAW_FIXED_VALUE_027,
            expected =
                RawExpected(
                    tokens = listOf(RAW_FIXED_VALUE_018, RAW_FIXED_VALUE_008),
                    version = null,
                ),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "S02",
            xml = "<r \ud800\udc00='v'/>",
            expectation = RAW_FIXED_VALUE_001,
            group = RAW_FIXED_VALUE_027,
            expected =
                RawExpected(
                    tokens = listOf(RAW_FIXED_VALUE_015, RAW_FIXED_VALUE_003, RAW_FIXED_VALUE_005),
                    version = null,
                ),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "S03",
            xml = "<\ud800\udc00:r xmlns:\ud800\udc00='urn:x' \ud800\udc00:a='v'/>",
            expectation = RAW_FIXED_VALUE_001,
            group = RAW_FIXED_VALUE_027,
            expected =
                RawExpected(
                    tokens =
                        listOf(
                            RAW_FIXED_VALUE_014,
                            "A|urn:x|\ud800\udc00|a|v",
                            RAW_FIXED_VALUE_004,
                        ),
                    version = null,
                ),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "S04",
            xml = "<?\ud800\udc00 data?><r/>",
            expectation = RAW_FIXED_VALUE_001,
            group = RAW_FIXED_VALUE_027,
            expected =
                RawExpected(
                    tokens = listOf(RAW_FIXED_VALUE_010, RAW_FIXED_VALUE_015, RAW_FIXED_VALUE_005),
                    version = null,
                ),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "S05",
            xml = "<r\ud800\udc00/>",
            expectation = RAW_FIXED_VALUE_001,
            group = RAW_FIXED_VALUE_027,
            expected =
                RawExpected(
                    tokens = listOf(RAW_FIXED_VALUE_016, RAW_FIXED_VALUE_006),
                    version = null,
                ),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "S06",
            xml = "<r a\ud800\udc00='v'/>",
            expectation = RAW_FIXED_VALUE_001,
            group = RAW_FIXED_VALUE_027,
            expected =
                RawExpected(
                    tokens = listOf(RAW_FIXED_VALUE_015, RAW_FIXED_VALUE_002, RAW_FIXED_VALUE_005),
                    version = null,
                ),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "S07",
            xml = "<p\ud800\udc00:r xmlns:p\ud800\udc00='urn:x'/>",
            expectation = RAW_FIXED_VALUE_001,
            group = RAW_FIXED_VALUE_027,
            expected =
                RawExpected(
                    tokens = listOf("S|urn:x|p\ud800\udc00|r", "E|urn:x|p\ud800\udc00|r"),
                    version = null,
                ),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "S08",
            xml = "<?p\ud800\udc00 data?><r/>",
            expectation = RAW_FIXED_VALUE_001,
            group = RAW_FIXED_VALUE_027,
            expected =
                RawExpected(
                    tokens =
                        listOf("P|p\ud800\udc00|data", RAW_FIXED_VALUE_015, RAW_FIXED_VALUE_005),
                    version = null,
                ),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "S09",
            xml = "<p:\ud800\udc00 xmlns:p='urn:x'/>",
            expectation = RAW_FIXED_VALUE_001,
            group = RAW_FIXED_VALUE_027,
            expected =
                RawExpected(
                    tokens = listOf("S|urn:x|p|\ud800\udc00", "E|urn:x|p|\ud800\udc00"),
                    version = null,
                ),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "S10",
            xml = "<r xmlns:p='urn:x' p:\ud800\udc00='v'/>",
            expectation = RAW_FIXED_VALUE_001,
            group = RAW_FIXED_VALUE_027,
            expected =
                RawExpected(
                    tokens =
                        listOf(
                            RAW_FIXED_VALUE_015,
                            "A|urn:x|p|\ud800\udc00|v",
                            RAW_FIXED_VALUE_005,
                        ),
                    version = null,
                ),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "S11",
            xml = "<\udb7f\udfff/>",
            expectation = RAW_FIXED_VALUE_001,
            group = RAW_FIXED_VALUE_027,
            expected =
                RawExpected(
                    tokens = listOf("S|||\udb7f\udfff", "E|||\udb7f\udfff"),
                    version = null,
                ),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "S12",
            xml = "<r \udb7f\udfff='v'/>",
            expectation = RAW_FIXED_VALUE_001,
            group = RAW_FIXED_VALUE_027,
            expected =
                RawExpected(
                    tokens = listOf(RAW_FIXED_VALUE_015, "A|||\udb7f\udfff|v", RAW_FIXED_VALUE_005),
                    version = null,
                ),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "S13",
            xml = "<?\udb7f\udfff data?><r/>",
            expectation = RAW_FIXED_VALUE_001,
            group = RAW_FIXED_VALUE_027,
            expected =
                RawExpected(
                    tokens =
                        listOf("P|\udb7f\udfff|data", RAW_FIXED_VALUE_015, RAW_FIXED_VALUE_005),
                    version = null,
                ),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "S14",
            xml = "<?xml version='1.1'?><\ud800\udc00/>",
            expectation = RAW_FIXED_VALUE_001,
            group = RAW_FIXED_VALUE_030,
            expected =
                RawExpected(
                    tokens = listOf(RAW_FIXED_VALUE_018, RAW_FIXED_VALUE_008),
                    version = "1.1",
                ),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "N01",
            xml = "<\udb80\udc00/>",
            expectation = RAW_FIXED_VALUE_012,
            group = RAW_FIXED_VALUE_022,
            expected = RawExpected(tokens = emptyList(), version = null),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "N02",
            xml = "<r\udb80\udc00/>",
            expectation = RAW_FIXED_VALUE_012,
            group = RAW_FIXED_VALUE_022,
            expected = RawExpected(tokens = emptyList(), version = null),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "N03",
            xml = "<r \udb80\udc00='v'/>",
            expectation = RAW_FIXED_VALUE_012,
            group = RAW_FIXED_VALUE_022,
            expected = RawExpected(tokens = emptyList(), version = null),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "N04",
            xml = "<r a\udb80\udc00='v'/>",
            expectation = RAW_FIXED_VALUE_012,
            group = RAW_FIXED_VALUE_022,
            expected = RawExpected(tokens = emptyList(), version = null),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "N05",
            xml = "<\udb80\udc00:r xmlns:\udb80\udc00='urn:x'/>",
            expectation = RAW_FIXED_VALUE_012,
            group = RAW_FIXED_VALUE_022,
            expected = RawExpected(tokens = emptyList(), version = null),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "N06",
            xml = "<?\udb80\udc00 data?><r/>",
            expectation = RAW_FIXED_VALUE_012,
            group = RAW_FIXED_VALUE_022,
            expected = RawExpected(tokens = emptyList(), version = null),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "N07",
            xml = "<?p\udb80\udc00 data?><r/>",
            expectation = RAW_FIXED_VALUE_012,
            group = RAW_FIXED_VALUE_022,
            expected = RawExpected(tokens = emptyList(), version = null),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "N08",
            xml = "<\udbff\udfff/>",
            expectation = RAW_FIXED_VALUE_012,
            group = RAW_FIXED_VALUE_022,
            expected = RawExpected(tokens = emptyList(), version = null),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "N09",
            xml = "<\ud800/>",
            expectation = RAW_FIXED_VALUE_012,
            group = RAW_FIXED_VALUE_022,
            expected = RawExpected(tokens = emptyList(), version = null),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "N10",
            xml = "<\udc00/>",
            expectation = RAW_FIXED_VALUE_012,
            group = RAW_FIXED_VALUE_022,
            expected = RawExpected(tokens = emptyList(), version = null),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "N11",
            xml = "<\ud800a/>",
            expectation = RAW_FIXED_VALUE_012,
            group = RAW_FIXED_VALUE_022,
            expected = RawExpected(tokens = emptyList(), version = null),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "N12",
            xml = "<r \ud800='v'/>",
            expectation = RAW_FIXED_VALUE_012,
            group = RAW_FIXED_VALUE_022,
            expected = RawExpected(tokens = emptyList(), version = null),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "N13",
            xml = "<r \udc00='v'/>",
            expectation = RAW_FIXED_VALUE_012,
            group = RAW_FIXED_VALUE_022,
            expected = RawExpected(tokens = emptyList(), version = null),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "N14",
            xml = "<?p\ud800a data?><r/>",
            expectation = RAW_FIXED_VALUE_012,
            group = RAW_FIXED_VALUE_022,
            expected = RawExpected(tokens = emptyList(), version = null),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "N15",
            xml = "<?\udc00 data?><r/>",
            expectation = RAW_FIXED_VALUE_012,
            group = RAW_FIXED_VALUE_022,
            expected = RawExpected(tokens = emptyList(), version = null),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "N16",
            xml = "<\ud800:r xmlns:p='urn:x'/>",
            expectation = RAW_FIXED_VALUE_012,
            group = RAW_FIXED_VALUE_022,
            expected = RawExpected(tokens = emptyList(), version = null),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "N17",
            xml = "<1bad/>",
            expectation = RAW_FIXED_VALUE_012,
            group = RAW_FIXED_VALUE_022,
            expected = RawExpected(tokens = emptyList(), version = null),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "N18",
            xml = "<r 1bad='v'/>",
            expectation = RAW_FIXED_VALUE_012,
            group = RAW_FIXED_VALUE_022,
            expected = RawExpected(tokens = emptyList(), version = null),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "N19",
            xml = "<\u037e/>",
            expectation = RAW_FIXED_VALUE_012,
            group = RAW_FIXED_VALUE_022,
            expected = RawExpected(tokens = emptyList(), version = null),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "N20",
            xml = "<r></s>",
            expectation = RAW_FIXED_VALUE_012,
            group = RAW_FIXED_VALUE_022,
            expected = RawExpected(tokens = emptyList(), version = null),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "G01",
            xml = "<r a='x'b='y'/>",
            expectation = RAW_FIXED_VALUE_012,
            group = "known_guard_required",
            expected = RawExpected(tokens = emptyList(), version = null),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "G02",
            xml = "<r xmlns:p='urn:a' xmlns:p='urn:b'/>",
            expectation = RAW_FIXED_VALUE_012,
            group = "known_guard_required",
            expected = RawExpected(tokens = emptyList(), version = null),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "T01",
            xml = "<r>\ud800\udc00\ud83d\ude00\udb80\udc00\udbff\udfff</r>",
            expectation = RAW_FIXED_VALUE_001,
            group = "text",
            expected =
                RawExpected(
                    tokens =
                        listOf(
                            RAW_FIXED_VALUE_015,
                            "T|\ud800\udc00\ud83d\ude00\udb80\udc00\udbff\udfff",
                            RAW_FIXED_VALUE_005,
                        ),
                    version = null,
                ),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "T02",
            xml = "<r>&amp;&#x1F600;&#65;</r>",
            expectation = RAW_FIXED_VALUE_001,
            group = "text",
            expected =
                RawExpected(
                    tokens = listOf(RAW_FIXED_VALUE_015, "T|&\ud83d\ude00A", RAW_FIXED_VALUE_005),
                    version = null,
                ),
            adapter = RAW_FIXED_VALUE_013,
        ),
        RawCase(
            id = "T03",
            xml = "<r a='&amp;&#x1F600;'/>",
            expectation = RAW_FIXED_VALUE_001,
            group = "text",
            expected =
                RawExpected(
                    tokens =
                        listOf(RAW_FIXED_VALUE_015, "A|||a|&\ud83d\ude00", RAW_FIXED_VALUE_005),
                    version = null,
                ),
            adapter = RAW_FIXED_VALUE_013,
        ),
    )
