package kotlinxmlsigner.verification

import kotlinxmlsigner.evidence.timestamp.TimestampDigestAlgorithm

/** Literal bytes and fields copied from the predeclared matrix without DER reconstruction. */
internal object TimestampRequestPositiveVectors {
    fun all(): List<TimestampWireVector> = group1() + group2() + group3() + group4() + group5()

    private fun group1(): List<TimestampWireVector> =
        listOf(
            TimestampWireVector(
                id = "R001",
                wireHex = TS_MINIMAL_DER,
                fields = TimestampProbeFields(),
            ),
            TimestampWireVector(
                id = "R002",
                wireHex =
                    "3044020101303f300b06096086480165030402020430000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                fields =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_384,
                        digestHex = TS_DIGEST_384,
                    ),
            ),
            TimestampWireVector(
                id = "R003",
                wireHex =
                    "3054020101304f300b0609608648016503040203044000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                fields =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_512,
                        digestHex = TS_DIGEST_512,
                    ),
            ),
            TimestampWireVector(
                id = "R004",
                wireHex =
                    "3037020101302f300b0609608648016503040201042000000000000000000000000000000000000000000000000000000000000000000101ff",
                fields =
                    TimestampProbeFields(
                        isCertificateRequested = true,
                    ),
            ),
        )

    private fun group2(): List<TimestampWireVector> =
        listOf(
            TimestampWireVector(
                id = "R005",
                wireHex =
                    "3039020101302f300b06096086480165030402010420000000000000000000000000000000000000000000000000000000000000000006032a0304",
                fields =
                    TimestampProbeFields(
                        policy = "1.2.3.4",
                    ),
            ),
            TimestampWireVector(
                id = "R006",
                wireHex =
                    "3037020101302f300b060960864801650304020104200000000000000000000000000000000000000000000000000000000000000000020100",
                fields =
                    TimestampProbeFields(
                        nonceHex = "00",
                    ),
            ),
            TimestampWireVector(
                id = "R007",
                wireHex =
                    "3037020101302f300b06096086480165030402010420000000000000000000000000000000000000000000000000000000000000000002017f",
                fields =
                    TimestampProbeFields(
                        nonceHex = "7f",
                    ),
            ),
            TimestampWireVector(
                id = "R008",
                wireHex =
                    "3038020101302f300b06096086480165030402010420000000000000000000000000000000000000000000000000000000000000000002020080",
                fields =
                    TimestampProbeFields(
                        nonceHex = "80",
                    ),
            ),
        )

    private fun group3(): List<TimestampWireVector> =
        listOf(
            TimestampWireVector(
                id = "R009",
                wireHex =
                    "303f020101302f300b060960864801650304020104200000000000000000000000000000000000000000000000000000000000000000020900ffffffffffffffff",
                fields =
                    TimestampProbeFields(
                        nonceHex = "ffffffffffffffff",
                    ),
            ),
            TimestampWireVector(
                id = "R010",
                wireHex =
                    "3057020101302f300b060960864801650304020104200000000000000000000000000000000000000000000000000000000000000000022100ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                fields =
                    TimestampProbeFields(
                        nonceHex =
                            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                    ),
            ),
            TimestampWireVector(
                id = "R011",
                wireHex =
                    "3040020101302f300b06096086480165030402010420000000000000000000000000000000000000000000000000000000000000000006032a0304020200800101ff",
                fields =
                    TimestampProbeFields(
                        policy = "1.2.3.4",
                        nonceHex = "80",
                        isCertificateRequested = true,
                    ),
            ),
            TimestampWireVector(
                id = "R012",
                wireHex =
                    "30360201013031300d0609608648016503040201050004200000000000000000000000000000000000000000000000000000000000000000",
                fields = TimestampProbeFields(),
                canonicalHex = TS_MINIMAL_DER,
            ),
        )

    private fun group4(): List<TimestampWireVector> =
        listOf(
            TimestampWireVector(
                id = "R013",
                wireHex =
                    "30460201013041300d060960864801650304020205000430000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                fields =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_384,
                        digestHex = TS_DIGEST_384,
                    ),
                canonicalHex =
                    "3044020101303f300b06096086480165030402020430000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            ),
            TimestampWireVector(
                id = "R014",
                wireHex =
                    "30560201013051300d06096086480165030402030500044000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                fields =
                    TimestampProbeFields(
                        algorithm = TimestampDigestAlgorithm.SHA_512,
                        digestHex = TS_DIGEST_512,
                    ),
                canonicalHex =
                    "3054020101304f300b0609608648016503040203044000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            ),
            TimestampWireVector(
                id = "R015",
                wireHex =
                    "3034020101302f300b06096086480165030402010420301e301c301a30183016301430123010300e300c300a30083006300430020500",
                fields =
                    TimestampProbeFields(
                        digestHex =
                            "301e301c301a30183016301430123010300e300c300a30083006300430020500",
                    ),
            ),
            TimestampWireVector(
                id = "R016",
                wireHex =
                    "3034020101302f300b060960864801650304020104203106020102020101050005000500050005000500050005000500050005000500",
                fields =
                    TimestampProbeFields(
                        digestHex =
                            "3106020102020101050005000500050005000500050005000500050005000500",
                    ),
            ),
        )

    private fun group5(): List<TimestampWireVector> =
        listOf(
            TimestampWireVector(
                id = "R017",
                wireHex =
                    "3034020101302f300b06096086480165030402010420ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                fields =
                    TimestampProbeFields(
                        digestHex =
                            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                    ),
            ),
            TimestampWireVector(
                id = "R018",
                wireHex =
                    "3034020101302f300b060960864801650304020104203080000000000000000000000000000000000000000000000000000000000000",
                fields =
                    TimestampProbeFields(
                        digestHex =
                            "3080000000000000000000000000000000000000000000000000000000000000",
                    ),
            ),
            TimestampWireVector(
                id = "R019",
                wireHex =
                    "3038020101302f300b06096086480165030402010420000000000000000000000000000000000000000000000000000000000000000006022700",
                fields =
                    TimestampProbeFields(
                        policy = "0.39.0",
                    ),
            ),
            TimestampWireVector(
                id = "R020",
                wireHex =
                    "3039020101302f300b0609608648016503040201042000000000000000000000000000000000000000000000000000000000000000000603883703",
                fields =
                    TimestampProbeFields(
                        policy = "2.999.3",
                    ),
            ),
        )
}
