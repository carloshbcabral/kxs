package kotlinxmlsigner.detachedandroid

import java.security.KeyFactory
import java.security.KeyPair
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec

/** The exact seven test-only key pairs also consumed by the bound host source manifest. */
internal class AndroidDetachedKeys(private val assets: AndroidDetachedAssets) {
    private val pairs: Map<String, KeyPair> =
        assets
            .text("paired/SYNTHETIC-KEYS.tsv")
            .lineSequence()
            .filter { it.isNotEmpty() }
            .mapIndexed { index, line ->
                val fields = line.split('\t')
                check(fields.size == FIELDS && index < ROLES.size)
                val role = fields[0]
                check(role == ROLES[index])
                check(role == "${fields[1]}_${fields[2]}_" + role.substringAfterLast('_'))
                val publicBytes = assets.data("paired/$role.public.x509")
                val privateBytes = assets.data("paired/$role.SYNTHETIC.private.pk8")
                check(detachedDigest(publicBytes) == fields[PUBLIC_HASH])
                check(detachedDigest(privateBytes) == fields[PRIVATE_HASH])
                val factory = KeyFactory.getInstance(fields[1])
                role to
                    KeyPair(
                        factory.generatePublic(X509EncodedKeySpec(publicBytes)),
                        factory.generatePrivate(PKCS8EncodedKeySpec(privateBytes)),
                    )
            }
            .toList()
            .also { check(it.map { pair -> pair.first } == ROLES) }
            .toMap()

    fun pair(role: String): KeyPair = checkNotNull(pairs[role])

    fun usage(): String {
        check(pairs.keys.toList() == ROLES)
        val digest = detachedDigest(assets.data("paired/SYNTHETIC-KEYS.tsv"))
        return (listOf("manifestSha256\t$digest") + pairs.keys.map { "key\t$it" }).joinToString(
            "\n",
            postfix = "\n",
        )
    }

    private companion object {
        const val FIELDS: Int = 5
        const val PUBLIC_HASH: Int = 3
        const val PRIVATE_HASH: Int = 4
        val ROLES: List<String> =
            listOf(
                "EC_256_01",
                "EC_384_01",
                "EC_521_01",
                "RSA_2048_01",
                "EC_256_02",
                "RSA_2048_02",
                "EC_256_03",
            )
    }
}
