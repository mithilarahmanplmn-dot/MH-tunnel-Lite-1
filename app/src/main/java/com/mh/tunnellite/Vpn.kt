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

enum class State { IDLE, PERMISSION_REQUIRED, CONNECTING, CONNECTED, DISCONNECTING, DISCONNECTED, FAILED;
    val stopped get() = this == IDLE || this == DISCONNECTED || this == FAILED }

fun ping(host: String, port: Int): Long? = try {
    val start = System.nanoTime()
    Socket().use { it.connect(InetSocketAddress(host, port), 3000) }
    (System.nanoTime() - start) / 1_000_000
} catch (e: Exception) { null }

object Vpn : Tunnel {
    var state by mutableStateOf(State.IDLE); internal set
    var seconds by mutableStateOf(0L); internal set
    var rx by mutableStateOf(0L); internal set
    var tx by mutableStateOf(0L); internal set
    var down by mutableStateOf(0L); internal set
    var up by mutableStateOf(0L); internal set
    var latency by mutableStateOf<Long?>(null); internal set
    val logs = mutableStateListOf<String>()

    var current by mutableStateOf("")
    private var app: Context? = null
    private var xray = false
    private var clock: Job? = null

    fun report(s: State, message: String) {
        state = s; log(message)
        if (s == State.CONNECTED && clock?.isActive != true) clock = scope.launch { while (true) { delay(1000); seconds++ } }
        if (s.stopped) { clock?.cancel(); up = 0; down = 0; latency = null }
    }
    fun traffic(u: Long, d: Long) {
        val newTx = u.coerceAtLeast(0L)
        val newRx = d.coerceAtLeast(0L)

        up = (newTx - tx).coerceAtLeast(0L)
        down = (newRx - rx).coerceAtLeast(0L)

        tx = newTx
        rx = newRx
    }

    private var backend: GoBackend? = null
    private var job: Job? = null
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)

    override fun getName() = "mhtunnel"
    override fun onStateChange(newState: Tunnel.State) {
        if (newState == Tunnel.State.DOWN) scope.launch {
            job?.cancel(); down = 0; up = 0; latency = null
            if (state != State.FAILED) state = State.DISCONNECTED
            log("টানেল বন্ধ হয়েছে")
        }
    }

    fun log(m: String) { logs.add(0, "${java.time.LocalTime.now().withNano(0)}  $m") }
    fun permission() { state = State.PERMISSION_REQUIRED }
    private fun fail(m: String) { state = State.FAILED; log(m) }

    fun connect(context: Context, s: Server) {
        if (!state.stopped && state != State.PERMISSION_REQUIRED) return
        current = s.name; xray = s.protocol in XRAY
        if (xray) {
            val json = try { xrayConfig(s.config) } catch (e: Exception) { return fail("কনফিগ সঠিক নয়: ${e.message}") }
            clock?.cancel(); seconds = 0; rx = 0; tx = 0; state = State.CONNECTING
            app = context.applicationContext
            val i = Intent(context, TunnelService::class.java).putExtra("config", json)
            if (android.os.Build.VERSION.SDK_INT >= 26) context.startForegroundService(i) else context.startService(i)
            return
        }
        if (s.protocol != "WireGuard") return fail("${s.protocol}: এই ভার্সনে ইঞ্জিন যুক্ত নেই")
        state = State.CONNECTING; seconds = 0; rx = 0; tx = 0
        log("${s.name}-এ সংযোগ হচ্ছে")
        val b = backend ?: GoBackend(context.applicationContext).also { backend = it }
        job = scope.launch {
            try {
                withContext(Dispatchers.IO) { b.setState(Vpn, Tunnel.State.UP, Config.parse(s.config.byteInputStream())) }
                // CONNECTED only after the server has actually sent data back
                var tries = 0
                while (true) {
                    if (state == State.CONNECTING || seconds % 5 == 0L) latency = withContext(Dispatchers.IO) { ping("1.1.1.1", 443) }
                    val st = withContext(Dispatchers.IO) { b.getStatistics(Vpn) }
                    down = (st.totalRx() - rx).coerceAtLeast(0); up = (st.totalTx() - tx).coerceAtLeast(0)
                    rx = st.totalRx(); tx = st.totalTx()
                    if (state == State.CONNECTING) {
                        if (rx > 0) { state = State.CONNECTED; log("সংযুক্ত") }
                        else if (++tries >= 5) {
                            fail("সার্ভার থেকে সাড়া নেই")
                            withContext(NonCancellable + Dispatchers.IO) { b.setState(Vpn, Tunnel.State.DOWN, null) }
                            break
                        }
                    } else seconds++
                    delay(1000)
                }
            } catch (e: CancellationException) { throw e }
            catch (e: Exception) { fail("সমস্যা: $e") }
        }
    }

    fun disconnect() {
        state = State.DISCONNECTING
        if (xray) { app?.let { it.startService(Intent(it, TunnelService::class.java).setAction(TunnelService.ACTION_STOP)) }; return }
        job?.cancel()
        scope.launch {
            try {
                withContext(Dispatchers.IO) { backend?.setState(Vpn, Tunnel.State.DOWN, null) }
                state = State.DISCONNECTED; down = 0; up = 0
            } catch (e: Exception) { fail("বন্ধ করা যায়নি: $e") }
        }
    }
}
