package com.mh.tunnellite

import android.util.Base64
import com.jcraft.jsch.HostKey
import com.jcraft.jsch.HostKeyRepository
import com.jcraft.jsch.JSch
import com.jcraft.jsch.Session
import java.security.MessageDigest

/**
 * SSH authentication foundation.
 * This establishes an SSH session only.
 * It does not create an Android VPN/TUN tunnel.
 */
object SshEngine {

    private const val CONNECT_TIMEOUT_MS = 15000
    private const val KEEPALIVE_INTERVAL_MS = 15000

    fun connect(
        host: String,
        port: Int,
        username: String,
        password: String,
        expectedHostKeySha256: String
    ): Session {
        require(validHost(host)) {
            "SSH server host is invalid"
        }

        require(port in 1..65535) {
            "SSH port must be between 1 and 65535"
        }

        require(username.isNotBlank()) {
            "SSH username is required"
        }

        require(password.isNotEmpty()) {
            "SSH password is required"
        }

        require(isValidFingerprint(expectedHostKeySha256)) {
            "A valid SHA256 host key fingerprint is required"
        }

        val session = JSch().getSession(username, host, port)

        session.setHostKeyRepository(
            PinnedHostKeyRepository(expectedHostKeySha256)
        )

        session.setConfig("StrictHostKeyChecking", "yes")
        session.setConfig("PreferredAuthentications", "password")
        session.setPassword(password)
        session.setServerAliveInterval(KEEPALIVE_INTERVAL_MS)
        session.setServerAliveCountMax(3)

        try {
            session.connect(CONNECT_TIMEOUT_MS)
            return session
        } catch (error: Exception) {
            runCatching { session.disconnect() }

            throw IllegalStateException(
                "SSH connection failed: ${error.message ?: error.javaClass.simpleName}",
                error
            )
        }
    }

    fun disconnect(session: Session?) {
        session?.let {
            runCatching { it.disconnect() }
        }
    }

    fun isValidFingerprint(value: String): Boolean {
        val normalized = value.trim()

        if (!normalized.startsWith("SHA256:")) return false

        val encoded = normalized.removePrefix("SHA256:")
        if (encoded.isBlank()) return false

        return try {
            val decoded = Base64.decode(
                encoded,
                Base64.DEFAULT or Base64.NO_WRAP
            )
            decoded.size == 32
        } catch (_: Exception) {
            false
        }
    }

    fun fingerprintOf(hostKey: ByteArray): String {
        val digest = MessageDigest
            .getInstance("SHA-256")
            .digest(hostKey)

        return "SHA256:" + Base64.encodeToString(
            digest,
            Base64.NO_WRAP or Base64.NO_PADDING
        )
    }

    private fun validHost(host: String): Boolean {
        val value = host.trim()
        return value.isNotEmpty() &&
            value.length <= 253 &&
            !value.any { it.isWhitespace() }
    }

    private class PinnedHostKeyRepository(
        expectedFingerprint: String
    ) : HostKeyRepository {

        private val expected = expectedFingerprint.trim()

        override fun check(host: String, key: ByteArray): Int {
            val actual = fingerprintOf(key)

            return if (actual == expected) {
                HostKeyRepository.OK
            } else {
                HostKeyRepository.NOT_INCLUDED
            }
        }

        override fun add(
            hostkey: HostKey,
            ui: com.jcraft.jsch.UserInfo?
        ) {
            // Pinned keys only. No trust-on-first-use.
        }

        override fun remove(host: String, type: String?) {
            // No mutable known-hosts database.
        }

        override fun remove(
            host: String,
            type: String?,
            key: ByteArray?
        ) {
            // No mutable known-hosts database.
        }

        override fun getHostKey(): Array<HostKey> = emptyArray()

        override fun getHostKey(
            host: String?,
            type: String?
        ): Array<HostKey> = emptyArray()

        override fun getKnownHostsRepositoryID(): String {
            return "MH-Tunnel-Lite-Pinned-Host-Key"
        }
    }
}
