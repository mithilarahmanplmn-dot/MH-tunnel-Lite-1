package com.mh.tunnellite

import android.app.*
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.*
import android.net.VpnService
import android.os.*
import go.Seq
import libv2ray.CoreCallbackHandler
import libv2ray.CoreController
import libv2ray.Libv2ray
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class TunnelService : VpnService() {

    companion object {
        const val ACTION_STOP = "com.mh.tunnellite.STOP"
    }

    private val worker = Executors.newSingleThreadScheduledExecutor()
    private val main = Handler(Looper.getMainLooper())
    private val stopping = AtomicBoolean(false)

    private var core: CoreController? = null
    private var tun: ParcelFileDescriptor? = null
    private var config: String? = null
    private var network: Network? = null
    private var ticks = 0
    private var failures = 0
    private var totalUp = 0L
    private var totalDown = 0L

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(n: Network) {
            postWorker {
                if (!isPhysicalNetwork(n)) return@postWorker

                if (network == null) {
                    network = n
                    if (config != null) start()
                }
            }
        }

        override fun onLost(n: Network) {
            postWorker {
                if (network == n) {
                    val cm = getSystemService(ConnectivityManager::class.java)
                    network = cm.allNetworks.firstOrNull {
                        it != n && isPhysicalNetwork(it)
                    }

                    if (config != null) {
                        if (network != null) {
                            ui {
                                Vpn.report(State.CONNECTING, "নেটওয়ার্ক বদলেছে, পুনঃসংযোগ")
                            }
                            start()
                        } else {
                            release()
                            ui {
                                Vpn.report(State.CONNECTING, "ইন্টারনেট নেটওয়ার্কের অপেক্ষায়")
                            }
                        }
                    }
                }
            }
        }
    }

    private fun isPhysicalNetwork(n: Network): Boolean {
        val cm = getSystemService(ConnectivityManager::class.java)
        val caps = cm.getNetworkCapabilities(n) ?: return false

        return !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
    }

    override fun onCreate() {
        super.onCreate()

        Seq.setContext(applicationContext)
        Libv2ray.initCoreEnv(filesDir.absolutePath, "")

        getSystemService(ConnectivityManager::class.java)
            .registerNetworkCallback(
                NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .build(),
                callback
            )

        worker.scheduleWithFixedDelay(
            { monitor() },
            1,
            1,
            TimeUnit.SECONDS
        )
    }

    override fun onStartCommand(
        intent: Intent?,
        flags: Int,
        startId: Int
    ): Int {

        if (intent?.action == ACTION_STOP) {
            finish(State.DISCONNECTED, "সংযোগ বন্ধ")
            return START_NOT_STICKY
        }

        val next = intent?.getStringExtra("config")

        if (next == null) {
            finish(State.DISCONNECTED, "সংযোগ বন্ধ")
            return START_NOT_STICKY
        }

        val nm = getSystemService(NotificationManager::class.java)

        if (Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(
                NotificationChannel(
                    "vpn",
                    "VPN",
                    NotificationManager.IMPORTANCE_LOW
                )
            )
        }

        val builder =
            if (Build.VERSION.SDK_INT >= 26) {
                Notification.Builder(this, "vpn")
            } else {
                Notification.Builder(this)
            }

        val note = builder
            .setContentTitle("MH TUNNEL LITE")
            .setContentText("VPN সার্ভিস চলছে")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .setContentIntent(
                PendingIntent.getActivity(
                    this,
                    0,
                    Intent(this, MainActivity::class.java),
                    PendingIntent.FLAG_IMMUTABLE
                )
            )
            .build()

        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(
                1,
                note,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED
            )
        } else {
            startForeground(1, note)
        }

        postWorker {
            if (config != next) {
                release()
                config = next
                failures = 0
                ticks = 0
                totalUp = 0L
                totalDown = 0L
                start()
            }
        }

        return START_NOT_STICKY
    }

    private fun postWorker(task: () -> Unit) {
        runCatching { worker.execute(task) }
    }

    private fun ui(f: () -> Unit) {
        main.post(f)
    }

    private fun release() {
        runCatching { core?.stopLoop() }
        core = null

        runCatching { tun?.close() }
        tun = null
    }

    private fun physicalInterfaceName(): String {
        val cm = getSystemService(ConnectivityManager::class.java)

        fun findName(n: Network?): String? {
            if (n == null) return null

            val caps = cm.getNetworkCapabilities(n) ?: return null
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return null
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return null

            return cm.getLinkProperties(n)?.interfaceName
                ?.takeIf { it.isNotBlank() && it != "xray0" }
        }

        findName(network)?.let { return it }
        findName(cm.activeNetwork)?.let { return it }

        return cm.allNetworks
            .mapNotNull { findName(it) }
            .firstOrNull()
            ?: error("সক্রিয় Wi-Fi/Mobile interface পাওয়া যায়নি")
    }

    private fun start() {
        if (stopping.get()) return
        release()

        try {
            val coreConfig = xrayConfig(config!!, physicalInterfaceName())

            val fd = Builder()
                .setSession("MH TUNNEL LITE")
                .setMtu(1500)
                .addAddress("10.10.0.2", 30)
                .addRoute("0.0.0.0", 0)
                .addAddress("fd00:10::2", 126)
                .addRoute("::", 0)
                .addDnsServer("1.1.1.1")
                .addDnsServer("8.8.8.8")
                .addDisallowedApplication(packageName)
                .establish() ?: error("TUN তৈরি হয়নি")

            tun = fd

            val c = Libv2ray.newCoreController(
                object : CoreCallbackHandler {
                    override fun startup() = 0L

                    override fun shutdown() = 0L

                    override fun onEmitStatus(
                        p0: Long,
                        p1: String?
                    ): Long {
                        ui {
                            Vpn.log(p1 ?: "")
                        }
                        return 0L
                    }
                }
            )

            core = c
            c.startLoop(coreConfig, fd.fd)

            check(c.isRunning) {
                "ইঞ্জিন চালু হয়নি"
            }

            val ms = c.measureDelay(
                "https://www.gstatic.com/generate_204"
            )

            failures = 0
            ticks = 0
            totalUp = 0L
            totalDown = 0L

            ui {
                Vpn.traffic(0L, 0L)
                Vpn.latency = ms
                Vpn.report(State.CONNECTED, "সংযুক্ত")
            }

        } catch (e: Exception) {
            finish(
                State.FAILED,
                "সংযোগ ব্যর্থ: ${e.message}"
            )
        }
    }

    private fun monitor() {
        val c = core ?: return
        if (config == null) return

        try {
            if (!c.getIsRunning()) {
            finish(State.FAILED, "Xray ইঞ্জিন বন্ধ হয়ে গেছে")
            return
        }

            var up = 0L
            var down = 0L

            c.queryAllOutboundTrafficStats().split(';').forEach { entry ->
                if (entry.isBlank()) return@forEach

                val fields = entry.split(',', limit = 3)
                if (fields.size != 3 || fields[0] != "proxy") {
                    return@forEach
                }

                val bytes = fields[2].toLongOrNull() ?: return@forEach

                when (fields[1]) {
                    "uplink" -> up += bytes
                    "downlink" -> down += bytes
                }
            }

            ui {
                totalUp += up
                totalDown += down
                Vpn.traffic(totalUp, totalDown)
            }

            if (++ticks % 15 == 0) {
                try {
                    val ms = c.measureDelay(
                        "https://www.gstatic.com/generate_204"
                    )

                    failures = 0

                    ui {
                        Vpn.latency = ms
                    }

                } catch (e: Exception) {
                    failures++

                    if (failures == 2) {
                        ui {
                            Vpn.report(
                                State.CONNECTING,
                                "সাড়া নেই, পুনঃসংযোগ"
                            )
                        }
                        start()

                    } else if (failures > 2) {
                        finish(
                            State.FAILED,
                            "সার্ভার সাড়া দিচ্ছে না"
                        )
                    }
                }
            }

        } catch (e: Exception) {
            ui {
                Vpn.log("মনিটর: ${e.message}")
            }
        }
    }

    private fun finish(state: State, message: String) {
        if (!stopping.compareAndSet(false, true)) return

        postWorker {
            config = null
            release()

            ui {
                Vpn.report(state, message)
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
        }
    }

    override fun onRevoke() {
        finish(
            State.DISCONNECTED,
            "VPN অনুমতি প্রত্যাহার হয়েছে"
        )
    }

    override fun onDestroy() {
        stopping.set(true)

        runCatching {
            getSystemService(ConnectivityManager::class.java)
                .unregisterNetworkCallback(callback)
        }

        postWorker {
            config = null
            release()
        }

        worker.shutdown()
        super.onDestroy()
    }
}
