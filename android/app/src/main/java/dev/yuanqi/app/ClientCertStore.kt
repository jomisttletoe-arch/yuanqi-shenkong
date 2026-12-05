// 元启深空 (yuanqi-shenkong) — Android client: mTLS client certificate.
//
// Original code written for this project. The user imports a PKCS#12
// bundle (.p12/.pfx) through the system file picker; the private key
// and certificate chain are moved into the Android KeyStore under one
// alias, where the key is non-exportable, and the bundle password is
// used once for the import and never stored. Connections present the
// certificate through a KeyManager built from that entry (see
// core/Tls.kt ClientIdentity). Only public facts (fingerprint,
// subject, expiry) are ever shown or logged.
//
// To make a bundle from the PEM files the CLI generates:
//   openssl pkcs12 -export -inkey client-key.pem -in client-cert.pem \
//       -out client.p12
// No extra Android permission is involved: the file picker grants
// read access to the one file the user chose.

package dev.yuanqi.app

import android.security.keystore.KeyProperties
import android.security.keystore.KeyProtection
import dev.yuanqi.core.ClientIdentity
import dev.yuanqi.core.leafFingerprint
import java.io.InputStream
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateNotYetValidException
import java.security.cert.X509Certificate
import java.util.Date
import javax.net.ssl.KeyManager
import javax.net.ssl.KeyManagerFactory

/** Public facts about the imported client certificate, for the UI. */
data class ClientCertInfo(
    val fingerprint: String,
    val subject: String,
    val notAfter: Date
)

/** Owns the one imported mTLS client identity in the Android KeyStore. */
class ClientCertStore {

    /** Imported certificate facts, or null when none is imported. */
    fun info(): ClientCertInfo? {
        val leaf = leafCertificate() ?: return null
        return ClientCertInfo(
            fingerprint = leafFingerprint(leaf),
            subject = leaf.subjectX500Principal.name,
            notAfter = leaf.notAfter
        )
    }

    /**
     * The identity to present on connections, or null when no client
     * certificate is imported (the default; servers without mTLS are
     * unaffected).
     */
    fun identity(): ClientIdentity? {
        val leaf = leafCertificate() ?: return null
        val fingerprint = leafFingerprint(leaf)
        return object : ClientIdentity {
            override val fingerprint: String = fingerprint

            override fun keyManagers(): Array<KeyManager> {
                val keyStore = androidKeyStore()
                val factory = KeyManagerFactory.getInstance(
                    KeyManagerFactory.getDefaultAlgorithm()
                )
                factory.init(keyStore, null)
                return factory.keyManagers
            }
        }
    }

    /**
     * Import a PKCS#12 bundle, replacing any previous identity.
     * [password] is the bundle password; the caller wipes it after
     * this returns. Throws IllegalArgumentException with a
     * user-facing Chinese message on any problem; the previous
     * identity is left untouched unless the new one is fully valid.
     */
    fun importPkcs12(input: InputStream, password: CharArray): ClientCertInfo {
        val bundle = KeyStore.getInstance("PKCS12")
        try {
            bundle.load(input, password)
        } catch (e: Exception) {
            throw IllegalArgumentException(
                "打不开这个证书文件：密码不对，或者它不是 PKCS#12（.p12/.pfx）文件。" +
                    "用 cert 子命令生成的 PEM 证书需要先转成 .p12 再导入。"
            )
        }
        var privateKey: PrivateKey? = null
        var chain: Array<X509Certificate>? = null
        val aliases = bundle.aliases()
        while (aliases.hasMoreElements()) {
            val alias = aliases.nextElement()
            if (!bundle.isKeyEntry(alias)) continue
            val key = try {
                bundle.getKey(alias, password) as? PrivateKey
            } catch (e: Exception) {
                null
            } ?: continue
            val certs = bundle.getCertificateChain(alias)
                ?.filterIsInstance<X509Certificate>()
                ?.takeIf { it.isNotEmpty() }
                ?: continue
            privateKey = key
            chain = certs.toTypedArray()
            break
        }
        val key = privateKey ?: throw IllegalArgumentException(
            "这个文件里没有客户端私钥和证书链，导入不了。" +
                "请确认它是为本机签发的客户端证书 .p12 文件。"
        )
        val certChain = chain!!
        val leaf = certChain[0]
        try {
            leaf.checkValidity()
        } catch (e: CertificateExpiredException) {
            throw IllegalArgumentException(
                "这张客户端证书已过期（${leaf.notAfter}），请重新签发后再导入。"
            )
        } catch (e: CertificateNotYetValidException) {
            throw IllegalArgumentException(
                "这张客户端证书还没生效（${leaf.notBefore}），" +
                    "请检查证书和本机日期时间。"
            )
        }
        val protection = KeyProtection.Builder(KeyProperties.PURPOSE_SIGN)
            .setDigests(
                KeyProperties.DIGEST_SHA256,
                KeyProperties.DIGEST_SHA384,
                KeyProperties.DIGEST_SHA512
            )
            .apply {
                if (key.algorithm.equals("RSA", ignoreCase = true)) {
                    setSignaturePaddings(
                        KeyProperties.SIGNATURE_PADDING_RSA_PSS,
                        KeyProperties.SIGNATURE_PADDING_RSA_PKCS1
                    )
                }
            }
            .build()
        val keyStore = androidKeyStore()
        try {
            if (keyStore.containsAlias(ALIAS)) {
                keyStore.deleteEntry(ALIAS)
            }
            keyStore.setEntry(
                ALIAS,
                KeyStore.PrivateKeyEntry(key, certChain),
                protection
            )
        } catch (e: Exception) {
            throw IllegalArgumentException(
                "证书导入本机密钥库失败（${e.message ?: e.javaClass.simpleName}），" +
                    "原来的证书状态未改变，请重试或换一张证书。"
            )
        }
        return ClientCertInfo(
            fingerprint = leafFingerprint(leaf),
            subject = leaf.subjectX500Principal.name,
            notAfter = leaf.notAfter
        )
    }

    /** Remove the imported identity. True when one existed. */
    fun clear(): Boolean {
        val keyStore = androidKeyStore()
        if (!keyStore.containsAlias(ALIAS)) return false
        keyStore.deleteEntry(ALIAS)
        return true
    }

    private fun leafCertificate(): X509Certificate? {
        return try {
            val keyStore = androidKeyStore()
            if (!keyStore.containsAlias(ALIAS)) return null
            keyStore.getCertificate(ALIAS) as? X509Certificate
        } catch (e: Exception) {
            null
        }
    }

    private fun androidKeyStore(): KeyStore {
        val keyStore = KeyStore.getInstance("AndroidKeyStore")
        keyStore.load(null)
        return keyStore
    }

    private companion object {
        const val ALIAS = "yuanqi-shenkong-client-cert"
    }
}
