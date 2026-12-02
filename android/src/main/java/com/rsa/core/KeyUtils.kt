package com.rsa.core

import java.security.KeyFactory
import java.security.PublicKey
import java.security.interfaces.RSAPrivateCrtKey
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.RSAPrivateCrtKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

/**
 * PEM parsing and key loading utilities for Android.
 *
 * Handles conversion between PEM-encoded key strings and Java security key objects.
 * Supports both PKCS#1 ("BEGIN RSA PRIVATE KEY") and PKCS#8 ("BEGIN PRIVATE KEY")
 * private key formats, and SPKI ("BEGIN PUBLIC KEY") public key format.
 */
object KeyUtils {

    /**
     * Extract the base64-encoded content from a PEM string,
     * stripping the header/footer lines and all whitespace.
     */
    fun extractBase64(pem: String): String {
        return pem.lines()
            .filter { !it.startsWith("-----") }
            .joinToString("")
            .replace("\\s".toRegex(), "")
    }

    /**
     * Format raw DER bytes as a PEM string with the given header.
     *
     * @param derBytes The raw DER-encoded key bytes
     * @param header   The PEM header label (e.g. "RSA PRIVATE KEY", "PRIVATE KEY", "PUBLIC KEY")
     * @return A properly formatted PEM string with 64-char line wrapping
     */
    fun toPEM(derBytes: ByteArray, header: String): String {
        val base64Key = Base64.getEncoder().encodeToString(derBytes)
        return "-----BEGIN $header-----\n" +
                base64Key.chunked(64).joinToString("\n") +
                "\n-----END $header-----"
    }

    /**
     * Load an RSA private key from a PEM string.
     *
     * Accepts both PKCS#1 and PKCS#8 formats:
     *   - PKCS#1 ("BEGIN RSA PRIVATE KEY"): wraps in PKCS#8 first, since Java's
     *     KeyFactory only accepts PKCS#8 (PKCS8EncodedKeySpec)
     *   - PKCS#8 ("BEGIN PRIVATE KEY"): used directly
     *
     * On Android 12 and lower, Conscrypt's KeyFactory returns a non-CRT
     * OpenSSLRSAPrivateKey for PKCS#8 input. In that case the key is rebuilt
     * from its PKCS#1 components through RSAPrivateCrtKeySpec.
     *
     * @return The private key as RSAPrivateCrtKey (gives access to CRT components)
     */
    fun loadPrivateKey(pem: String): RSAPrivateCrtKey {
        val keyFactory = KeyFactory.getInstance("RSA")
        val base64 = extractBase64(pem)
        val derBytes = Base64.getDecoder().decode(base64)

        // Java only accepts PKCS#8, so wrap PKCS#1 if needed
        val pkcs8Bytes = if (pem.contains("BEGIN RSA PRIVATE KEY")) {
            ASN1Utils.wrapPkcs1InPkcs8(derBytes)
        } else {
            derBytes
        }

        val key = keyFactory.generatePrivate(PKCS8EncodedKeySpec(pkcs8Bytes))
        if (key is RSAPrivateCrtKey) {
            return key
        }

        val values = ASN1Utils.decodeAsn1IntegerSequence(ASN1Utils.extractPkcs1FromPkcs8(pkcs8Bytes))
        require(values.size >= 9) { "Unsupported RSA private key: CRT components missing" }
        val crtSpec = RSAPrivateCrtKeySpec(
            values[1], values[2], values[3], values[4],
            values[5], values[6], values[7], values[8]
        )
        return keyFactory.generatePrivate(crtSpec) as RSAPrivateCrtKey
    }

    /**
     * Load an RSA public key from a PEM string (SPKI/X.509 format).
     *
     * Expects "BEGIN PUBLIC KEY" (SPKI) format, which is what Java's
     * X509EncodedKeySpec accepts directly.
     */
    fun loadPublicKey(pem: String): PublicKey {
        val keyFactory = KeyFactory.getInstance("RSA")
        val base64 = extractBase64(pem)
        val derBytes = Base64.getDecoder().decode(base64)
        val spec = X509EncodedKeySpec(derBytes)
        return keyFactory.generatePublic(spec)
    }
}
