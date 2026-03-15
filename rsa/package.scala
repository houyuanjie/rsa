package rsa

import scala.quoted.*
import scala.compiletime.*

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
  *   KeyPair
  */
inline def generateInline(
    inline p: BigInt,
    inline q: BigInt,
    inline e: BigInt = 65537
): KeyPair =
    ${ meta.generateInlineImpl('p, 'q, 'e) }
