package com.mh.tunnellite

import com.jcraft.jsch.Session
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

enum class SshSessionState {
    IDLE,
    CONNECTING,
    CONNECTED,
    DISCONNECTING,
    DISCONNECTED,
    RECONNECTING,
    FAILED
}

data class SshSessionStatus(
    val state: SshSessionState = SshSessionState.IDLE,
    val serverId: String? = null,
    val host: String? = null,
    val connectedAtMillis: Long? = null,
    val error: String? = null
)

object SshSessionManager {

    private val mutex = Mutex()

    @Volatile
    private var activeSession: Session? = null

    private val mutableStatus = MutableStateFlow(SshSessionStatus())

    val status: StateFlow<SshSessionStatus> = mutableStatus.asStateFlow()

    val isConnected: Boolean
        get() = activeSession?.isConnected == true

    suspend fun connect(server: Server): Boolean {
        return mutex.withLock {
            val existing = activeSession

            if (existing?.isConnected == true) {
                if (mutableStatus.value.serverId == server.id) {
                    return@withLock true
                }
                return@withLock fail("আগের SSH সংযোগটি আগে বন্ধ করতে হবে")
            }

            activeSession = null

            existing?.let {
                withContext(Dispatchers.IO) {
                    SshEngine.disconnect(it)
                }
            }

            val host = server.host.trim()
            val port = server.port.toIntOrNull()
            val username = server.user.trim()
            val password = server.pass
            val fingerprint = server.hostKeySha256.trim()

            val type = if (
                server.tunnelType == "WireGuard" &&
                server.protocol != "WireGuard"
            ) {
                server.protocol
            } else {
                server.tunnelType
            }

            if (!type.startsWith("SSH")) {
                return@withLock fail("এই প্রোফাইলটি SSH প্রোফাইল নয়")
            }

            if (
                host.isBlank() ||
                port == null ||
                port !in 1..65535 ||
                username.isBlank() ||
                password.isEmpty() ||
                !SshEngine.isValidFingerprint(fingerprint)
            ) {
                return@withLock fail("SSH প্রোফাইলের তথ্য সঠিক নয়")
            }

            mutableStatus.value = SshSessionStatus(
                state = SshSessionState.CONNECTING,
                serverId = server.id,
                host = host
            )

            var newSession: Session? = null

            try {
                val session = withContext(Dispatchers.IO) {
                    SshEngine.connect(
                        host = host,
                        port = port,
                        username = username,
                        password = password,
                        expectedHostKeySha256 = fingerprint
                    )
                }

                newSession = session

                if (!session.isConnected) {
                    SshEngine.disconnect(session)
                    return@withLock fail("SSH সংযোগ চালু হয়নি")
                }

                activeSession = session

                mutableStatus.value = SshSessionStatus(
                    state = SshSessionState.CONNECTED,
                    serverId = server.id,
                    host = host,
                    connectedAtMillis = System.currentTimeMillis()
                )

                true
            } catch (error: CancellationException) {
                newSession?.let {
                    withContext(Dispatchers.IO) {
                        SshEngine.disconnect(it)
                    }
                }

                mutableStatus.value = SshSessionStatus(
                    state = SshSessionState.DISCONNECTED,
                    serverId = server.id,
                    host = host,
                    error = "SSH connection cancelled"
                )

                throw error
            } catch (error: Exception) {
                newSession?.let {
                    withContext(Dispatchers.IO) {
                        SshEngine.disconnect(it)
                    }
                }

                fail(error.message ?: "SSH connection failed")
            }
        }
    }

    suspend fun disconnect() {
        mutex.withLock {
            val oldSession = activeSession

            mutableStatus.value = mutableStatus.value.copy(
                state = SshSessionState.DISCONNECTING,
                error = null
            )

            activeSession = null

            withContext(Dispatchers.IO) {
                SshEngine.disconnect(oldSession)
            }

            mutableStatus.value = SshSessionStatus(
                state = SshSessionState.DISCONNECTED
            )
        }
    }

    suspend fun reconnect(
        server: Server,
        maxAttempts: Int = 3,
        retryDelayMillis: Long = 2000L
    ): Boolean {
        require(maxAttempts in 1..5) {
            "Reconnect attempts must be between 1 and 5"
        }

        require(retryDelayMillis in 500L..30000L) {
            "Retry delay must be between 500 and 30000 ms"
        }

        disconnect()

        repeat(maxAttempts) { attempt ->
            mutableStatus.value = SshSessionStatus(
                state = SshSessionState.RECONNECTING,
                serverId = server.id,
                host = server.host
            )

            if (connect(server)) {
                return true
            }

            if (attempt < maxAttempts - 1) {
                delay(retryDelayMillis)
            }
        }

        mutableStatus.value = mutableStatus.value.copy(
            state = SshSessionState.FAILED,
            error = "SSH reconnect attempts exhausted"
        )

        return false
    }

    suspend fun close() {
        disconnect()
    }

    private fun fail(message: String): Boolean {
        mutableStatus.value = mutableStatus.value.copy(
            state = SshSessionState.FAILED,
            error = message
        )
        return false
    }
}
