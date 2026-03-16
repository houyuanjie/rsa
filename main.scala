@main
def main(): Unit =
    rsa.generateInline(61, 53) match
        case rsa.KeyPair(pub, pri) =>
            println("RSA 密钥对生成成功:")
            println(s"模数 n = ${pub.n}")
            println(s"公钥指数 e = ${pub.e}")
            println(s"私钥指数 d = ${pri.d}")
            println("=" * 40)

            val message = BigInt(65)
            println(s"明文 message = ${message}")

            val ciphertext = pub.encrypt(message)
            println(s"加密 → 密文 ciphertext = ${ciphertext}")

            val decrypted = pri.decrypt(ciphertext)
            println(s"解密 → 明文 decrypted message = ${decrypted}")

            // 验证
            if message == decrypted then println("验证成功")
            else println("验证失败")
