package kotlinxmlsigner.privatefixtures.ecformat

internal data class EcJcaVector(val algorithm: String, val blobs: List<String>)

internal val ecJcaVectors: List<EcJcaVector> =
    listOf(
        EcJcaVector(
            algorithm = EC_JCA_SHA256,
            blobs =
                listOf(
                    EC_JCA_ASSET_01,
                    EC_JCA_ASSET_02,
                    """MEUCIQCdjoGSi8yfS2ZGkPZ4dbq3LcrXjiZgiq3duF9GR2c98AIgBs1XN8P78lUwo6Ia6rW1+PdO4V9cJE+Ig6WGl7VLrfs=""",
                    EC_JCA_ASSET_04,
                    EC_JCA_ASSET_05,
                ),
        ),
        EcJcaVector(
            algorithm = EC_JCA_SHA384,
            blobs =
                listOf(
                    EC_JCA_ASSET_01,
                    EC_JCA_ASSET_02,
                    """MEUCIQD5HZpr2ZeFc/gll5eOBrmXMc5Kzh84R6XPuMcWIJ/NzgIgHfns0AopQni1sI9L+mXYdefyxtbCUwwBVnQ44lN4iDY=""",
                    EC_JCA_ASSET_04,
                    EC_JCA_ASSET_05,
                ),
        ),
        EcJcaVector(
            algorithm = EC_JCA_SHA512,
            blobs =
                listOf(
                    EC_JCA_ASSET_01,
                    EC_JCA_ASSET_02,
                    """MEQCIH2cbOxHMpjpWwYuUTgAOsAT5xXeMF/4Ew0MHmilZFn9AiAUjeCBkUsE1XGz2tfgrfP9C99lubR7P69YDWoBwRPzVw==""",
                    EC_JCA_ASSET_04,
                    EC_JCA_ASSET_05,
                ),
        ),
        EcJcaVector(
            algorithm = EC_JCA_SHA256,
            blobs =
                listOf(
                    EC_JCA_ASSET_08,
                    EC_JCA_ASSET_09,
                    """MGQCMEAHi5TLrt/UQ19RuQHfvgPk6O5Jft1UaydCKci9V26zkB6tsmJFIE2G3QIQvnFMUgIwO0ZQAL1SERtv+zyAjNoYpE1iXKcmOIObf+/rFfK42Nic/C3mQPYojLNbpA8ZpWjY""",
                    EC_JCA_ASSET_04,
                    EC_JCA_ASSET_05,
                ),
        ),
        EcJcaVector(
            algorithm = EC_JCA_SHA384,
            blobs =
                listOf(
                    EC_JCA_ASSET_08,
                    EC_JCA_ASSET_09,
                    """MGYCMQCRAziAtUyJPkU2IhwnR2/Zy0vdnqYjDWzaC3NgSjtDaqywy37LsCkSTRqDaUVuJEACMQD5iajSr+MH4Ade0+/bw+k4RqhAM3mFNusIgk23PS8s+9U2ml3/EmFfZnW9e9Xx2AY=""",
                    EC_JCA_ASSET_04,
                    EC_JCA_ASSET_05,
                ),
        ),
        EcJcaVector(
            algorithm = EC_JCA_SHA512,
            blobs =
                listOf(
                    EC_JCA_ASSET_08,
                    EC_JCA_ASSET_09,
                    """MGYCMQCe0PqVXVvRYplvznrgcdivAR/ZuEnrMdEOpkGgMxvqubzMRUuFPb79/kgXD0T8JcsCMQCVeMj/jXUORAZUJxW7OQwEQTVUpngDwl9TK+P1eh/39uluHUOttF7GpGbiypfmftI=""",
                    EC_JCA_ASSET_04,
                    EC_JCA_ASSET_05,
                ),
        ),
        EcJcaVector(
            algorithm = EC_JCA_SHA256,
            blobs =
                listOf(
                    EC_JCA_ASSET_13,
                    EC_JCA_ASSET_14,
                    """MIGIAkIBNKvLzrwfnGKKtkB6xQh9HCq8HmjzWnTF7SSmk7o4SSlFmGc89k1nuIyhj6ZdTN7y3jCQUsi032eXDJ+qJi6DePsCQgHhYPiLnpDX5a3eA1ME4avAEZhyM0P/R3ft6erY40PlsI05iUfqLRA5JUiAdFm5vkk0KB3sy4XrxzQwalzHeardxQ==""",
                    EC_JCA_ASSET_04,
                    EC_JCA_ASSET_05,
                ),
        ),
        EcJcaVector(
            algorithm = EC_JCA_SHA384,
            blobs =
                listOf(
                    EC_JCA_ASSET_13,
                    EC_JCA_ASSET_14,
                    """MIGIAkIAwWIrQtdo3J9KWL7Arij2ujj4lrQPraz79KTQHdnjxHPvDrXIL6GGc2+vKg4TMhMFeXYBaJ1LlSsXpSlYEhyGfRYCQgCnbzPFKoTgMxu8gbf+hpFpvNku2UEvWvrhnEKq6/tugiC7YHFFeqNouEqSWdmOHURC4YMfvcLeXJKpsx2CoygRYQ==""",
                    EC_JCA_ASSET_04,
                    EC_JCA_ASSET_05,
                ),
        ),
        EcJcaVector(
            algorithm = EC_JCA_SHA512,
            blobs =
                listOf(
                    EC_JCA_ASSET_13,
                    EC_JCA_ASSET_14,
                    """MIGHAkIBSYrX4BEIS2QF1kzc+NaLFdHXZ89PbDSVNfeUPk5y89sGrZqWK6B0GTBlrNIhVyDeTDpjAERh/S8+tI/UJqMjzygCQUnFuPip0YRR/b0u/TEjWvYMLwrwU4VAIOEBdh+XcXMOjjoMrhSAMzP1rP/EOh9yUfMUBnbqCSTR9h8ngdv8NAQ5""",
                    EC_JCA_ASSET_04,
                    EC_JCA_ASSET_05,
                ),
        ),
    )

private const val EC_JCA_ASSET_01: String =
    """MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEv8EawIFXhK2JRHGrAtFlfEvI58iaCL5duQOYUYL7uUOsr1RkJegaSpPaTEJR1FtLksdacNmfQ1Y4d/YY0LCIfg=="""
private const val EC_JCA_ASSET_02: String =
    """MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEsUf7+IBjX91gJWafVFlgiMv6NmqWyxqjhd+goZwT715BTLIAMeCniSkRBxzynACyESO6jhs/zGqWJn+GZSpL9Q=="""
private const val EC_JCA_ASSET_04: String =
    """S290bGluWG1sU2lnbmVyIEVDRFNBIEFuZHJvaWQgZm9ybWF0IGNhcGFiaWxpdHkgdjE="""
private const val EC_JCA_ASSET_05: String =
    """S290bGluWG1sU2lnbmVyIEVDRFNBIEFuZHJvaWQgZm9ybWF0IGNhcGFiaWxpdHkgdjEh"""
private const val EC_JCA_ASSET_08: String =
    """MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEpqRSsqXcFZXRnEKFoHJYjnEOLHSE4vt7r6NRoUN2/nxq+hTWIi6PJ3OObZPH2YVcgCOhvPobwh/XdHldOpLXV2xojbFhHa9Ps50q+GRyRNMSUlT+7k3diWEQYXpK1Xtl"""
private const val EC_JCA_ASSET_09: String =
    """MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEJ8gSU/X1sfgrhcsH6Dr9x18ZQsih//Sb6brFZoD4jUeJmZnEqBnCdIbogkf3q1itJNNyDObHhjltQbGqV9JzKaVv9RYXG7dxqe8scLNwUlOLcC80GfPcDI1bFkr91VEY"""
private const val EC_JCA_ASSET_13: String =
    """MIGbMBAGByqGSM49AgEGBSuBBAAjA4GGAAQBlzJKd7h4F8CWjFWZs6Z0JLgBbqfK5GX+j1cAkQQvWduTC31TOfUiyI18zkY5r6TEa3vCctj9Fz9rywDHC4m5t+kAWLWxyQfq0T/QMYUrVt//QnkVkyCZf3PXB4O9+CUIWTiEivP6AS6qKsS/C2uBkrivesFLBZR4Bc+Q7fV74T5yMmM="""
private const val EC_JCA_ASSET_14: String =
    """MIGbMBAGByqGSM49AgEGBSuBBAAjA4GGAAQBwYIE89ntSaShRRhJ1CidIMdQ7bMYVNeLNjp+afTGRlzgc3fO3Lr2Dk7upSr3dwCp9OlCrcCygxnWMUDqS2sZ+yYAt71gjwN6HtmANEjAJIUWlUyII3V07eLrVDDHtv4EDVY73V9vT3mMnSH6zW4rlWGSoUE2vp832uA/seiwkuA2Q5w="""

private const val EC_JCA_SHA256: String = "SHA256withECDSA"

private const val EC_JCA_SHA384: String = "SHA384withECDSA"

private const val EC_JCA_SHA512: String = "SHA512withECDSA"
