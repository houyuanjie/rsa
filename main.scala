@main
def main(): Unit =
    val p = BigInt(61)
    val q = BigInt(53)

    rsa.generate(p, q) match
        case Left(err) =>
            println(s"生成密钥失败: ${err}")
        case Right(rsa.KeyPair(pub, priv)) =>
            println("RSA 密钥对生成成功:")
            println(s"模数 n = ${pub.n}, p * q, p = ${p}, q = ${q}")
            println(s"公钥指数 e = ${pub.e}")
            println(s"私钥指数 d = ${priv.d}")
            println("=" * 40)

            val message = BigInt(65)
            println(s"明文 message = ${message}")

            val ciphertext = pub.encrypt(message)
            println(s"加密 → 密文 ciphertext = ${ciphertext}")

            val decrypted = priv.decrypt(ciphertext)
            println(s"解密 → 明文 decrypted meassge = ${decrypted}")

            // 验证
            if message == decrypted then println("验证成功")
            else println("验证失败")
