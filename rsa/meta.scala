package rsa.meta

import rsa.*

import scala.quoted.*

given BigIntFromExpr: FromExpr[BigInt] with
    def unapply(x: Expr[BigInt])(using Quotes): Option[BigInt] =
        import quotes.reflect.*
        x match
            case '{ BigInt(${ Expr(n) }: Long) }   => Some(BigInt(n))
            case '{ BigInt(${ Expr(n) }: Int) }    => Some(BigInt(n))
            case '{ BigInt(${ Expr(s) }: String) } => Some(BigInt(s))
            case '{ scala.math.BigInt.int2bigInt(${ Expr(n) }: Int) } =>
                Some(BigInt(n))
            case '{ scala.math.BigInt.long2bigInt(${ Expr(n) }: Long) } =>
                Some(BigInt(n))
            case _ => None

def generateInlineImpl(
    pExpr: Expr[BigInt],
    qExpr: Expr[BigInt],
    eExpr: Expr[BigInt]
)(using
    Quotes
): Expr[KeyPair] =
    import quotes.reflect.*

    val pVal: BigInt = pExpr.valueOrAbort
    val qVal: BigInt = qExpr.valueOrAbort
    val eVal: BigInt = eExpr.valueOrAbort

    if pVal <= 1 then report.errorAndAbort(s"p 必须 > 1, p = ${pVal}", pExpr)
    if qVal <= 1 then report.errorAndAbort(s"q 必须 > 1, q = ${qVal}", qExpr)

    if pVal == qVal then
        report.errorAndAbort(s"p 和 q 必须不同: p = ${pVal}, q = ${qVal}", qExpr)

    if !pVal.isProbablePrime(100) then
        report.errorAndAbort(s"p 必须是素数: p = ${pVal}", pExpr)
    if !qVal.isProbablePrime(100) then
        report.errorAndAbort(s"q 必须是素数: q = ${qVal}", qExpr)

    val phi = (pVal - 1) * (qVal - 1)
    if eVal.gcd(phi) != 1 then
        report.errorAndAbort(
          s"e 与 φ(n) 必须互质: e = ${eVal}, φ(n) = ${phi}",
          eExpr
        )

    val n = pVal * qVal
    val d = eVal.modInverse(phi)

    '{
        KeyPair(
          PublicKey(${ Expr(n) }, ${ Expr(eVal) }),
          PrivateKey(${ Expr(n) }, ${ Expr(d) })
        )
    }
