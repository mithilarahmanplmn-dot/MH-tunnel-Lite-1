package com.mh.tunnellite

import android.content.Context
import android.content.Intent
import androidx.compose.runtime.*
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import com.wireguard.config.Config
import kotlinx.coroutines.*
import java.net.InetSocketAddress
import java.net.Socket

enum class State {
    IDLE,
    PERMISSION_REQUIRED,
    CONNECTING,
    CONNECTED,
    DISCONNECTING,
    DISCONNECTED,
    FAILED;

    val stopped: Boolean
        get() = this == IDLE || this == DISCONNECTED || this == FAILED
}

fun ping(host: String, port: Int): Long? = try {
    val start = System.nanoTime()
    Socket().use {
        it.connect(InetSocketAddress(host, port), 3000)
    }
    (System.nanoTime() - start) / 1_000_000
} catch (_: Exception) {
    null
}

object Vpn : Tunnel {

    var state by mutableStateOf(State.IDLE)
        internal set

    var seconds by mutableStateOf(0L)
        internal set

    var rx by mutableStateOf(0L)
        internal set

    var tx by mutableStateOf(0L)
        internal set

    var down by mutableStateOf(0L)
        internal set

    var up by mutableStateOf(0L)
        internal set

    var latency by mutableStateOf<Long?>(null)
        internal set

    val logs = mutableStateListOf<String>()

    var current by mutableStateOf("")

    private var app: Context? = null
    private var xray = false
    private var clock: Job? = null
    private var backend: GoBackend? = null
    private var job: Job? = null

    private val scope =
        CoroutineScope(SupervisorJob() + Dispatchers.Main)

    override fun getName(): String = "mhtunnel"

    override fun onStateChange(newState: Tunnel.State) {
        if (newState == Tunnel.State.DOWN) {
            scope.launch {
                job?.cancel()
                down = 0
                up = 0
                latency = null

                if (state != State.FAILED) {
                    state = State.DISCONNECTED
                    log("টানেল বন্ধ হয়েছে")
                }
            }
        }
    }

    fun log(message: String) {
        logs.add(
            0,
            "${java.time.LocalTime.now().withNano(0)}  $message"
        )

        while (logs.size > 300) {
            logs.removeAt(logs.lastIndex)
        }
    }

    fun report(newState: State, message: String) {
        state = newState
        log(message)

        if (newState == State.CONNECTED && clock?.isActive != true) {
            clock = scope.launch {
                while (isActive) {
                    delay(1000)
                    seconds++
                }
            }
        }

        if (newState.stopped) {
            clock?.cancel()
            up = 0
            down = 0
            latency = null
        }
    }

    fun traffic(upload: Long, download: Long) {
        val newTx = upload.coerceAtLeast(0L)
        val newRx = download.coerceAtLeast(0L)

        up = (newTx - tx).coerceAtLeast(0L)
        down = (newRx - rx).coerceAtLeast(0L)

        tx = newTx
        rx = newRx
    }

    fun permission() {
        state = State.PERMISSION_REQUIRED
        log("VPN permission প্রয়োজন")
    }

    private fun fail(message: String) {
        clock?.cancel()
        state = State.FAILED
        latency = null
        log(message)
    }

    private fun resetSession() {
        clock?.cancel()
        seconds = 0
        rx = 0
        tx = 0
        down = 0
        up = 0
        latency = null
    }

    fun connect(context: Context, server: Server) {

        if (!state.stopped &&
            state != State.PERMISSION_REQUIRED
        ) {
            log("আগের সংযোগটি এখনো চালু আছে")
            return
        }

        job?.cancel()

        current = server.name

        // XRAY FAMILY CONNECTION
        if (server.protocol in XRAY) {

            val validation = runCatching {
                validateXrayProfile(server.config)
            }

            if (validation.isFailure) {
                xray = false

                val reason = validation.exceptionOrNull()
                    ?.message
                    ?: "অজানা Xray configuration error"

                fail("Xray profile invalid: $reason")
                return
            }

            resetSession()
            xray = true
            app = context.applicationContext
            state = State.CONNECTING

            log("${server.name}-এ Xray সংযোগ শুরু হচ্ছে")

            try {
                val intent = Intent(
                    context,
                    TunnelService::class.java
                ).putExtra("config", server.config)

                if (android.os.Build.VERSION.SDK_INT >= 26) {
                    context.startForegroundService(intent)
                } else {
                    context.startService(intent)
                }

            } catch (e: Exception) {
                xray = false
                fail(
                    "Xray service চালু করা যায়নি: " +
                        (e.message ?: e.javaClass.simpleName)
                )
            }

            return
        }

        // WIREGUARD CONNECTION
        if (server.protocol != "WireGuard") {
            xray = false
            fail("${server.protocol}: এই ভার্সনে ইঞ্জিন যুক্ত নেই")
            return
        }

        resetSession()
        xray = false

        state = State.CONNECTING
        log("${server.name}-এ WireGuard সংযোগ হচ্ছে")

        val wireguard = try {
            backend ?: GoBackend(
                context.applicationContext
            ).also {
                backend = it
            }
        } catch (e: Exception) {
            fail(
                "WireGuard backend error: " +
                    (e.message ?: "Unknown error")
            )
            return
        }

        job = scope.launch {

            try {
                val config = withContext(Dispatchers.IO) {
                    Config.parse(
                        server.config.byteInputStream()
                    )
                }

                withContext(Dispatchers.IO) {
                    wireguard.setState(
                        this@Vpn,
                        Tunnel.State.UP,
                        config
                    )
                }

                var attempts = 0

                while (isActive) {

                    if (state == State.CONNECTING ||
                        seconds % 5L == 0L
                    ) {
                        latency = withContext(Dispatchers.IO) {
                            ping("1.1.1.1", 443)
                        }
                    }

                    val statistics = withContext(Dispatchers.IO) {
                        wireguard.getStatistics(this@Vpn)
                    }

                    val totalRx = statistics.totalRx()
                    val totalTx = statistics.totalTx()

                    down = (totalRx - rx).coerceAtLeast(0L)
                    up = (totalTx - tx).coerceAtLeast(0L)

                    rx = totalRx
                    tx = totalTx

                    if (state == State.CONNECTING) {

                        if (rx > 0L) {
                            state = State.CONNECTED
                            log("WireGuard সংযুক্ত")
                        } else {
                            attempts++

                            if (attempts >= 5) {
                                fail("সার্ভার থেকে সাড়া পাওয়া যায়নি")

                                withContext(
                                    NonCancellable + Dispatchers.IO
                                ) {
                                    wireguard.setState(
                                        this@Vpn,
                                        Tunnel.State.DOWN,
                                        null
                                    )
                                }

                                break
                            }
                        }

                    } else if (state == State.CONNECTED) {
                        seconds++
                    }

                    delay(1000)
                }

            } catch (e: CancellationException) {
                throw e

            } catch (e: Exception) {
                fail(
                    "WireGuard connection error: " +
                        (e.message ?: e.javaClass.simpleName)
                )
            }
        }
    }

    fun disconnect() {

        if (state.stopped) {
            log("VPN ইতিমধ্যে বন্ধ")
            return
        }

        state = State.DISCONNECTING
        log("VPN সংযোগ বন্ধ হচ্ছে")

        if (xray) {

            val context = app

            if (context == null) {
                fail("Xray service context পাওয়া যায়নি")
                return
            }

            try {
                context.startService(
                    Intent(
                        context,
                        TunnelService::class.java
                    ).setAction(TunnelService.ACTION_STOP)
                )
            } catch (e: Exception) {
                fail(
                    "Xray বন্ধ করা যায়নি: " +
                        (e.message ?: e.javaClass.simpleName)
                )
            }

            return
        }

        job?.cancel()

        scope.launch {
            try {
                withContext(Dispatchers.IO) {
                    backend?.setState(
                        this@Vpn,
                        Tunnel.State.DOWN,
                        null
                    )
                }

                state = State.DISCONNECTED
                clock?.cancel()
                down = 0
                up = 0
                latency = null

                log("WireGuard সংযোগ বন্ধ হয়েছে")

            } catch (e: Exception) {
                fail(
                    "WireGuard বন্ধ করা যায়নি: " +
                        (e.message ?: e.javaClass.simpleName)
                )
            }
        }
    }
}
