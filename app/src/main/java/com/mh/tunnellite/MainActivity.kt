@file:OptIn(ExperimentalMaterial3Api::class)
package com.mh.tunnellite

import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.*
import androidx.activity.result.contract.ActivityResultContracts.*
import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.*
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.*
import androidx.lifecycle.viewmodel.compose.viewModel
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.*

private val Neon = Color(0xFF39FF88)
private val Background = Color(0xFF050807)
private val Panel = Color(0xFF101A15)
private val Muted = Color(0xFF91A49A)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (android.os.Build.VERSION.SDK_INT >= 33) {
            requestPermissions(
                arrayOf("android.permission.POST_NOTIFICATIONS"), 2
            )
        }
        setContent {
            MaterialTheme(
                colorScheme = darkColorScheme(
                    primary = Neon,
                    onPrimary = Color.Black,
                    background = Background,
                    surface = Panel,
                    surfaceVariant = Panel,
                    onBackground = Color.White,
                    onSurface = Color.White
                )
            ) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = Background
                ) {
                    App()
                }
            }
        }
    }
}

@Composable
fun App(vm: Servers = viewModel()) {
    var page by remember { mutableStateOf("home") }
    BackHandler(page != "home") { page = "home" }

    Column(
        Modifier.fillMaxSize().systemBarsPadding().padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("MH", color = Neon, fontSize = 30.sp, fontWeight = FontWeight.Black)
            Spacer(Modifier.width(10.dp))
            Column {
                Text("TUNNEL LITE", color = Color.White, fontSize = 20.sp, fontWeight = FontWeight.Bold)
                Text("SECURE CONNECTION", color = Muted, fontSize = 10.sp)
            }
        }

        HorizontalDivider(color = Neon.copy(alpha = 0.25f))

        if (page != "home") {
            TextButton(onClick = { page = "home" }) {
                Text("← HOME", color = Neon)
            }
        }

        when (page) {
            "home" -> Home(vm) { page = it }
            "servers" -> Manager(vm)
            else -> LogsPage()
        }
    }
}

private fun size(b: Long): String {
    return if (b < 1_048_576) "${b / 1024} KB"
    else "%.1f MB".format(b / 1_048_576.0)
}

@Composable
fun Stats(a: String, b: String) {
    Row(
        Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Card(
            Modifier.weight(1f),
            colors = CardDefaults.cardColors(containerColor = Panel)
        ) {
            Text(a, Modifier.padding(14.dp), color = Color.White)
        }
        Card(
            Modifier.weight(1f),
            colors = CardDefaults.cardColors(containerColor = Panel)
        ) {
            Text(b, Modifier.padding(14.dp), color = Color.White)
        }
    }
}

@Composable
fun Home(vm: Servers, go: (String) -> Unit) {
    val context = LocalContext.current
    val server = vm.selected
    val state = Vpn.state

    fun start() {
        vm.selected?.let { Vpn.connect(context, it) }
    }

    val permission = rememberLauncherForActivityResult(StartActivityForResult()) {
        if (it.resultCode == android.app.Activity.RESULT_OK) {
            start()
        } else {
            Vpn.report(State.DISCONNECTED, "VPN permission was not granted")
        }
    }

    val ring by animateColorAsState(
        when (state) {
            State.CONNECTED -> Neon
            State.FAILED -> Color.Red
            State.IDLE, State.DISCONNECTED -> Color.DarkGray
            else -> Color.Yellow
        },
        label = "connection"
    )

    Column(
        Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(16.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Card(
            colors = CardDefaults.cardColors(containerColor = Panel),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(Modifier.padding(16.dp)) {
                Text("CONNECTION STATUS", color = Muted)
                Text(
                    state.name,
                    color = ring,
                    fontSize = 22.sp,
                    fontWeight = FontWeight.Bold
                )
                if (!state.stopped) Text(Vpn.current, color = Muted)
            }
        }

        Button(
            onClick = {
                if (state == State.CONNECTED || state == State.CONNECTING) {
                    Vpn.disconnect()
                } else if (server == null) {
                    go("servers")
                } else {
                    VpnService.prepare(context)?.let {
                        Vpn.permission()
                        permission.launch(it)
                    } ?: start()
                }
            },
            enabled = state != State.DISCONNECTING,
            shape = CircleShape,
            border = BorderStroke(7.dp, ring),
            colors = ButtonDefaults.buttonColors(
                containerColor = Panel,
                contentColor = Neon
            ),
            modifier = Modifier.size(190.dp)
        ) {
            Text(
                if (state == State.CONNECTED || state == State.CONNECTING)
                    "DISCONNECT" else "CONNECT",
                fontSize = 20.sp,
                fontWeight = FontWeight.Bold
            )
        }

        if (state == State.FAILED) {
            Text(Vpn.logs.firstOrNull() ?: "Connection failed", color = Color.Red)
        }

        val t = Vpn.seconds
        Text(
            "%02d:%02d:%02d".format(t / 3600, t / 60 % 60, t % 60),
            fontSize = 28.sp,
            color = Color.White,
            fontWeight = FontWeight.Bold
        )

        Stats("↓ ${size(Vpn.down)}/s", "↑ ${size(Vpn.up)}/s")
        Stats("Downloaded ${size(Vpn.rx)}", "Uploaded ${size(Vpn.tx)}")
        Stats(
            server?.tunnelType ?: "No server",
            "Ping: ${Vpn.latency?.let { "$it ms" } ?: "—"}"
        )

        OutlinedButton(
            onClick = { go("servers") },
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(server?.name ?: "SELECT SERVER", color = Neon)
        }

        Row(
            Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceEvenly
        ) {
            TextButton(onClick = { go("servers") }) {
                Text("SERVERS", color = Neon)
            }
            TextButton(onClick = {
                context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
            }) {
                Text("SETTINGS", color = Neon)
            }
            TextButton(onClick = { go("logs") }) {
                Text("LOGS", color = Neon)
            }
        }
    }
}

@Composable
fun Manager(vm: Servers) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var query by remember { mutableStateOf("") }
    var filter by remember { mutableStateOf("All") }
    var editing by remember { mutableStateOf<Server?>(null) }

    fun toast(message: String) {
        Toast.makeText(context, message, Toast.LENGTH_LONG).show()
    }

    val open = rememberLauncherForActivityResult(OpenDocument()) { uri ->
        if (uri != null) {
            try {
                val content = context.contentResolver
                    .openInputStream(uri)!!
                    .bufferedReader()
                    .use { it.readText() }
                toast(vm.import(content))
            } catch (e: Exception) {
                toast("Import failed: ${e.message}")
            }
        }
    }

    val export = rememberLauncherForActivityResult(
        CreateDocument("application/json")
    ) { uri ->
        if (uri != null) {
            try {
                context.contentResolver.openOutputStream(uri)!!.use {
                    it.write(vm.export().toByteArray())
                }
                toast("Export completed")
            } catch (e: Exception) {
                toast("Export failed")
            }
        }
    }

    val qr = rememberLauncherForActivityResult(ScanContract()) { result ->
        result.contents?.let { toast(vm.import(it)) }
    }

    Column(
        Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Row(
            Modifier.horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Button(onClick = { editing = Server() }) {
                Text("+ ADD")
            }
            OutlinedButton(onClick = { open.launch(arrayOf("*/*")) }) {
                Text("IMPORT")
            }
            OutlinedButton(onClick = {
                qr.launch(ScanOptions().setBeepEnabled(false))
            }) {
                Text("QR SCAN")
            }
            OutlinedButton(onClick = {
                export.launch("mh-servers.json")
            }) {
                Text("EXPORT")
            }
        }

        OutlinedTextField(
            value = query,
            onValueChange = { query = it },
            modifier = Modifier.fillMaxWidth(),
            label = { Text("Search servers") },
            singleLine = true
        )

        Row(Modifier.horizontalScroll(rememberScrollState())) {
            (listOf("All") + PROTOCOLS).forEach {
                FilterChip(
                    selected = filter == it,
                    onClick = { filter = it },
                    label = { Text(it) }
                )
            }
        }

        val shown = vm.list.filter {
            (filter == "All" || it.protocol == filter) &&
                (it.name + it.host).contains(query, true)
        }

        if (shown.isEmpty()) {
            Text("No servers found", color = Muted)
        }

        LazyColumn(
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            items(shown, key = { it.id }) { server ->
                val active = server.id == vm.selectedId

                Card(
                    onClick = {
                        if (Vpn.state.stopped) vm.select(server)
                        else toast("Disconnect before changing server")
                    },
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = Panel),
                    border = if (active) BorderStroke(2.dp, Neon) else null
                ) {
                    Column(Modifier.padding(12.dp)) {
                        Text(
                            server.name,
                            color = Color.White,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            "${server.tunnelType} • ${server.host}:${server.port}",
                            color = Muted
                        )

                        Row {
                            TextButton(onClick = { editing = server }) {
                                Text("EDIT", color = Neon)
                            }

                            TextButton(
                                onClick = { vm.delete(server) },
                                enabled = !active || Vpn.state.stopped
                            ) {
                                Text("DELETE", color = Color.Red)
                            }

                            TextButton(onClick = {
                                if (server.protocol == "WireGuard") {
                                    toast("Connect to test WireGuard")
                                } else {
                                    scope.launch {
                                        val ms = withContext(Dispatchers.IO) {
                                            ping(
                                                server.host,
                                                server.port.toIntOrNull() ?: 0
                                            )
                                        }
                                        toast(
                                            ms?.let {
                                                "Port reachable: $it ms (not a protocol test)"
                                            } ?: "Server unreachable"
                                        )
                                    }
                                }
                            }) {
                                Text("TEST", color = Neon)
                            }
                        }
                    }
                }
            }
        }
    }

    editing?.let { first ->
        Editor(
            first,
            close = { editing = null },
            save = { server ->
                val error = server.error()
                if (error != null) {
                    toast(error)
                } else {
                    vm.save(server)
                    editing = null
                }
            }
        )
    }
}

private fun protocolFor(type: String): String {
    return when (type) {
        "SSH + SSL",
        "SSH + HTTP Proxy",
        "SSH + SlowDNS" -> "SSH"
        "SlowDNS" -> "SlowDNS"
        "SSL/TLS" -> "SSL/TLS"
        "HTTP Proxy" -> "HTTP Proxy"
        "SOCKS Proxy" -> "SOCKS Proxy"
        else -> type
    }
}

@Composable
private fun ConfigField(
    label: String,
    value: String,
    secret: Boolean = false,
    lines: Int = 1,
    onValueChange: (String) -> Unit
) {
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        modifier = Modifier.fillMaxWidth(),
        label = { Text(label) },
        singleLine = lines == 1,
        maxLines = lines,
        visualTransformation = if (secret) {
            PasswordVisualTransformation()
        } else {
            VisualTransformation.None
        }
    )
}

@Composable
private fun ConfigChoice(
    label: String,
    value: String,
    options: List<String>,
    onChange: (String) -> Unit
) {
    var expanded by remember(label) { mutableStateOf(false) }

    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(label, color = Muted, fontSize = 12.sp)
        Box {
            OutlinedButton(
                onClick = { expanded = true },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(value.ifBlank { options.firstOrNull() ?: "Select" })
            }
            DropdownMenu(
                expanded = expanded,
                onDismissRequest = { expanded = false }
            ) {
                options.forEach { option ->
                    DropdownMenuItem(
                        text = { Text(option) },
                        onClick = {
                            onChange(option)
                            expanded = false
                        }
                    )
                }
            }
        }
    }
}

@Composable
private fun ConfigToggle(
    label: String,
    checked: Boolean,
    onChange: (Boolean) -> Unit
) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(label, color = Muted, fontSize = 12.sp)
        Switch(checked = checked, onCheckedChange = onChange)
    }
}

@Composable
fun Editor(
    first: Server,
    close: () -> Unit,
    save: (Server) -> Unit
) {
    var server by remember(first.id) { mutableStateOf(first) }
    var expanded by remember { mutableStateOf(false) }

    val sshTypes = setOf(
        "SSH", "SSH + SSL", "SSH + HTTP Proxy", "SSH + SlowDNS"
    )
    val v2rayTypes = setOf(
        "VMess", "VLESS", "Trojan", "Shadowsocks", "Xray"
    )
    val isSsh = server.tunnelType in sshTypes
    val isV2Ray = server.tunnelType in v2rayTypes ||
        server.protocol == "V2Ray"

    AlertDialog(
        onDismissRequest = close,
        title = {
            Text(
                if (first.name.isBlank()) "ADD CONFIGURATION"
                else "EDIT CONFIGURATION",
                color = Neon,
                fontWeight = FontWeight.Bold
            )
        },
        confirmButton = {
            TextButton(onClick = { save(server) }) {
                Text("SAVE", color = Neon)
            }
        },
        dismissButton = {
            TextButton(onClick = close) {
                Text("CANCEL")
            }
        },
        text = {
            Column(
                Modifier
                    .fillMaxWidth()
                    .heightIn(max = 520.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text("TUNNEL TYPE", color = Neon)
                Box {
                    OutlinedButton(
                        onClick = { expanded = true },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(server.tunnelType)
                    }
                    DropdownMenu(
                        expanded = expanded,
                        onDismissRequest = { expanded = false }
                    ) {
                        TUNNEL_TYPES.forEach { type ->
                            DropdownMenuItem(
                                text = { Text(type) },
                                onClick = {
                                    server = server.copy(
                                        tunnelType = type,
                                        protocol = protocolFor(type)
                                    )
                                    expanded = false
                                }
                            )
                        }
                    }
                }

                HorizontalDivider(color = Neon.copy(alpha = 0.3f))
                ConfigField("Config Name", server.name) {
                    server = server.copy(name = it)
                }

                if (isSsh) {
                    Text("SSH MODE", color = Neon)
                    ConfigChoice(
                        "Mode", server.sshMode,
                        listOf("Standard", "HCR")
                    ) { server = server.copy(sshMode = it) }

                    ConfigChoice(
                        "Method", server.sshMethod,
                        listOf("Payload", "Enhanced", "TLS", "SlowDNS")
                    ) { server = server.copy(sshMethod = it) }

                    HorizontalDivider(color = Neon.copy(alpha = 0.3f))
                    Text("ACCOUNT", color = Neon)

                    ConfigField("SSH Host", server.host) {
                        server = server.copy(host = it.trim())
                    }
                    ConfigField("SSH Port", server.port) {
                        server = server.copy(port = it.trim())
                    }
                    ConfigField("SSH Username", server.user) {
                        server = server.copy(user = it)
                    }
                    ConfigField("SSH Password", server.pass, secret = true) {
                        server = server.copy(pass = it)
                    }
                    ConfigField("SSH Host Key SHA-256", server.hostKeySha256) {
                        server = server.copy(hostKeySha256 = it.trim())
                    }

                    when (server.sshMethod) {
                        "Payload" -> {
                            HorizontalDivider(color = Neon.copy(alpha = 0.3f))
                            Text("PAYLOAD SETTINGS", color = Neon)
                            ConfigField(
                                "Custom Payload", server.customPayload, lines = 4
                            ) { server = server.copy(customPayload = it) }
                            ConfigField("SNI", server.sni) {
                                server = server.copy(sni = it)
                            }
                            ConfigChoice(
                                "SNI version", server.sniVersion,
                                listOf("Default")
                            ) { server = server.copy(sniVersion = it) }
                            ConfigToggle(
                                "Allow insecure",
                                server.allowInsecure
                            ) { server = server.copy(allowInsecure = it) }
                        }
                        "TLS" -> {
                            HorizontalDivider(color = Neon.copy(alpha = 0.3f))
                            Text("TLS SETTINGS", color = Neon)
                            ConfigField("SNI", server.sni) {
                                server = server.copy(sni = it)
                            }
                            ConfigChoice(
                                "SNI version", server.sniVersion,
                                listOf("Default")
                            ) { server = server.copy(sniVersion = it) }
                            ConfigToggle(
                                "Allow insecure",
                                server.allowInsecure
                            ) { server = server.copy(allowInsecure = it) }
                        }
                        "SlowDNS" -> {
                            HorizontalDivider(color = Neon.copy(alpha = 0.3f))
                            Text("SLOWDNS SETTINGS", color = Neon)
                            ConfigChoice(
                                "Type", server.slowDnsType,
                                listOf("Automatic")
                            ) { server = server.copy(slowDnsType = it) }
                            ConfigField("DNS", server.dnsServer) {
                                server = server.copy(dnsServer = it)
                            }
                            ConfigField("NS (Nameserver)", server.nameserver) {
                                server = server.copy(nameserver = it)
                            }
                            ConfigField("Public key", server.publicKey) {
                                server = server.copy(publicKey = it)
                            }
                        }
                        "Enhanced" -> {
                            Text(
                                "Enhanced method fields are not defined yet.",
                                color = Muted,
                                fontSize = 11.sp
                            )
                        }
                    }
                } else if (isV2Ray) {
                    Text("V2RAY SETTINGS", color = Neon)
                    ConfigChoice(
                        "Method", server.v2rayMethod,
                        listOf("Payload", "TLS", "SlowDNS")
                    ) { server = server.copy(v2rayMethod = it) }

                    ConfigChoice(
                        "Server Type", server.v2rayServerType,
                        listOf(
                            "VMess", "VLESS", "Trojan", "Shadowsocks",
                            "SOCKS5", "HTTP Proxy", "WireGuard", "Hysteria2"
                        )
                    ) {
                        server = server.copy(v2rayServerType = it)
                    }

                    HorizontalDivider(color = Neon.copy(alpha = 0.3f))
                    Text("SERVER", color = Neon)
                    ConfigField("Server Host", server.host) {
                        server = server.copy(host = it.trim())
                    }
                    ConfigField("Server Port", server.port) {
                        server = server.copy(port = it.trim())
                    }

                    when (server.v2rayServerType) {
                        "VMess" -> {
                            Text("ACCOUNT", color = Neon)
                            ConfigField("UUID", server.user) {
                                server = server.copy(user = it)
                            }
                            ConfigChoice(
                                "Security", server.vmessSecurity,
                                listOf("auto")
                            ) { server = server.copy(vmessSecurity = it) }
                        }
                        "VLESS" -> {
                            Text("ACCOUNT", color = Neon)
                            ConfigField("UUID", server.user) {
                                server = server.copy(user = it)
                            }
                            ConfigChoice(
                                "Flow", server.vlessFlow,
                                listOf("Default")
                            ) { server = server.copy(vlessFlow = it) }
                        }
                        "Trojan", "Shadowsocks", "SOCKS5", "HTTP Proxy",
                        "WireGuard", "Hysteria2" -> {
                            Text("ACCOUNT", color = Neon)
                            ConfigField("Username / ID", server.user) {
                                server = server.copy(user = it)
                            }
                            ConfigField("Password", server.pass, secret = true) {
                                server = server.copy(pass = it)
                            }
                        }
                    }

                    if (server.v2rayServerType == "VMess" ||
                        server.v2rayServerType == "VLESS"
                    ) {
                        ConfigChoice(
                            "Transport", server.transport,
                            listOf(
                                "RAW", "WebSocket", "gRPC", "mKCP",
                                "HTTP Upgrade", "XHTTP"
                            )
                        ) { server = server.copy(transport = it) }
                    }

                    when (server.v2rayMethod) {
                        "Payload" -> {
                            HorizontalDivider(color = Neon.copy(alpha = 0.3f))
                            Text("PAYLOAD SETTINGS", color = Neon)
                            ConfigField(
                                "Custom Payload", server.customPayload, lines = 4
                            ) { server = server.copy(customPayload = it) }
                            ConfigField("SNI", server.sni) {
                                server = server.copy(sni = it)
                            }
                            ConfigChoice(
                                "SNI version", server.sniVersion,
                                listOf("Default")
                            ) { server = server.copy(sniVersion = it) }
                            ConfigToggle(
                                "Allow insecure",
                                server.allowInsecure
                            ) { server = server.copy(allowInsecure = it) }
                        }
                        "TLS" -> {
                            HorizontalDivider(color = Neon.copy(alpha = 0.3f))
                            Text("TLS SETTINGS", color = Neon)
                            ConfigField("SNI", server.sni) {
                                server = server.copy(sni = it)
                            }
                            ConfigChoice(
                                "SNI version", server.sniVersion,
                                listOf("Default")
                            ) { server = server.copy(sniVersion = it) }
                            ConfigToggle(
                                "Allow insecure",
                                server.allowInsecure
                            ) { server = server.copy(allowInsecure = it) }
                        }
                        "SlowDNS" -> {
                            HorizontalDivider(color = Neon.copy(alpha = 0.3f))
                            Text("SLOWDNS SETTINGS", color = Neon)
                            ConfigChoice(
                                "Type", server.slowDnsType,
                                listOf("Automatic")
                            ) { server = server.copy(slowDnsType = it) }
                            ConfigField("DNS", server.dnsServer) {
                                server = server.copy(dnsServer = it)
                            }
                            ConfigField("NS (Nameserver)", server.nameserver) {
                                server = server.copy(nameserver = it)
                            }
                            ConfigField("Public key", server.publicKey) {
                                server = server.copy(publicKey = it)
                            }
                        }
                    }

                    ConfigField("Config / Share Link / JSON", server.config, lines = 5) {
                        server = server.copy(config = it)
                    }
                } else {
                    Text("GENERAL", color = Neon)
                    ConfigField("Server Host / IP", server.host) {
                        server = server.copy(host = it)
                    }
                    ConfigField("Server Port", server.port) {
                        server = server.copy(port = it)
                    }
                    ConfigField("Username / UUID", server.user) {
                        server = server.copy(user = it)
                    }
                    ConfigField("Password", server.pass, secret = true) {
                        server = server.copy(pass = it)
                    }
                    ConfigField("SSH Host Key SHA-256", server.hostKeySha256) {
                        server = server.copy(hostKeySha256 = it.trim())
                    }
                    Text("SSL / TLS", color = Neon)
                    ConfigField("SSL Host", server.sslHost) {
                        server = server.copy(sslHost = it)
                    }
                    ConfigField("SNI", server.sni) {
                        server = server.copy(sni = it)
                    }
                    Text("PROXY SETTINGS", color = Neon)
                    ConfigField("Proxy Host", server.proxyHost) {
                        server = server.copy(proxyHost = it)
                    }
                    ConfigField("Proxy Port", server.proxyPort) {
                        server = server.copy(proxyPort = it)
                    }
                    Text("DNS SETTINGS", color = Neon)
                    ConfigField("DNS Server", server.dnsServer) {
                        server = server.copy(dnsServer = it)
                    }
                    ConfigField("Nameserver", server.nameserver) {
                        server = server.copy(nameserver = it)
                    }
                    ConfigField("Tunnel ID", server.tunnelId) {
                        server = server.copy(tunnelId = it)
                    }
                    Text("CUSTOM PAYLOAD", color = Neon)
                    ConfigField("Custom Payload", server.customPayload, lines = 4) {
                        server = server.copy(customPayload = it)
                    }
                    Text("PROTOCOL CONFIGURATION", color = Neon)
                    ConfigField("Config / Share Link / JSON", server.config, lines = 6) {
                        server = server.copy(config = it)
                    }
                }

                Text(
                    "Only integrated protocol engines can connect.",
                    color = Muted,
                    fontSize = 11.sp
                )
            }
        },
        containerColor = Panel
    )
}

@Composable
fun LogsPage() {
    LazyColumn(
        Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        items(Vpn.logs) { line ->
            Text(
                line,
                color = Color.White,
                modifier = Modifier.padding(6.dp)
            )
        }
    }
}
