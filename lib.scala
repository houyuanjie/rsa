package rsa

/** 公钥
  *
  * @param n
  *   模数（modulus），n = p × q
  * @param e
  *   公钥指数（public exponent），质数，与 φ(n) 互质且小于 φ(n)
  */
final case class PublicKey(n: BigInt, e: BigInt):
    /** 加密
      *
      * @param m
      *   明文，0 ≤ m < n
      * @return
      *   密文，c = m^e mod n
      */
    def encrypt(m: BigInt): BigInt = m.modPow(e, n)

/** 私钥
  *
  * @param n
  *   模数，与公钥相同
  * @param d
  *   私钥指数（private exponent），满足 (e * d) mod φ(n) == 1
  */
final case class PrivateKey(n: BigInt, d: BigInt):
    /** 解密
      *
      * @param c
      *   密文
      * @return
      *   明文，m = c^d mod n
      */
    def decrypt(c: BigInt): BigInt = c.modPow(d, n)

/** 密钥对
  *
  * @param publicKey
  *   公钥
  * @param privateKey
  *   私钥
  */
final case class KeyPair(publicKey: PublicKey, privateKey: PrivateKey)

/** * 生成 RSA 密钥对
  *
  * @param p
  *   大素数
  * @param q
  *   大素数，p != q
  * @param e
  *   公钥指数，默认 65537
  * @return
  *   成功时返回密钥对 KeyPair； 失败时返回错误描述
  */
def generate(p: BigInt, q: BigInt, e: BigInt = 65537): Either[String, KeyPair] =
    if p == q then return Left(s"需要保证 p 和 q 不同: p = ${p}, q = ${q}")

    // 模数（modulus），RSA 的公开部分
    val n = p * q
    // Euler's totient φ(n)，用于计算私钥
    val φ = (p - 1) * (q - 1)

    // e 必须与 φ(n) 互质
    if e.gcd(φ) != 1 then return Left(s"需要保证 e 和 φ 互质: e = ${e}, φ = ${φ}")

    // 私钥指数， e 的模反
    val d = e.modInverse(φ)
    Right(KeyPair(PublicKey(n, e), PrivateKey(n, d)))
