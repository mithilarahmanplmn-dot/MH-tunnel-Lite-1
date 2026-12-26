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
import androidx.compose.foundation.shape.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.*
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.*
import androidx.lifecycle.viewmodel.compose.viewModel
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.*

val Cyan = Color(0xFF22D3EE)
val Navy = Color(0xFF0B1630)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (android.os.Build.VERSION.SDK_INT >= 33) requestPermissions(arrayOf("android.permission.POST_NOTIFICATIONS"), 2)
        setContent {
            MaterialTheme(darkColorScheme(primary = Cyan, onPrimary = Color.Black,
                background = Color(0xFF030712), surface = Navy, surfaceVariant = Navy,
                secondaryContainer = Color(0xFF1D4ED8))) { Surface(Modifier.fillMaxSize()) { App() } }
        }
    }
}

@Composable
fun App(vm: Servers = viewModel()) {
    var page by remember { mutableStateOf("home") }
    BackHandler(page != "home") { page = "home" }
    Column(Modifier.systemBarsPadding().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Ⓜ MH TUNNEL LITE", color = Cyan, fontSize = 22.sp, fontWeight = FontWeight.Bold)
        if (page != "home") TextButton({ page = "home" }) { Text("← হোম") }
        when (page) {
            "home" -> Home(vm) { page = it }
            "servers" -> Manager(vm)
            else -> LazyColumn { items(Vpn.logs) { Text(it, Modifier.padding(4.dp)) } }
        }
    }
}

fun size(b: Long) = if (b < 1_048_576) "${b / 1024} KB" else "%.1f MB".format(b / 1_048_576.0)

@Composable
fun Home(vm: Servers, go: (String) -> Unit) {
    val context = LocalContext.current
    val s = vm.selected
    val state = Vpn.state
    fun start() { vm.selected?.let { Vpn.connect(context, it) } }
    val permission = rememberLauncherForActivityResult(StartActivityForResult()) {
        if (it.resultCode == android.app.Activity.RESULT_OK) start() else Vpn.report(State.DISCONNECTED, "VPN অনুমতি দেওয়া হয়নি")
    }
    val ring by animateColorAsState(when (state) {
        State.CONNECTED -> Cyan; State.FAILED -> Color.Red; State.IDLE, State.DISCONNECTED -> Color(0xFF1D4ED8); else -> Color.Yellow }, label = "ring")

    Column(Modifier.verticalScroll(rememberScrollState()), Arrangement.spacedBy(12.dp), Alignment.CenterHorizontally) {
        Button(onClick = {
            if (state == State.CONNECTED || state == State.CONNECTING) Vpn.disconnect()
            else if (s == null) go("servers")
            else VpnService.prepare(context)?.let { Vpn.permission(); permission.launch(it) } ?: start()
        }, enabled = state != State.DISCONNECTING, shape = CircleShape, border = BorderStroke(10.dp, ring),
            colors = ButtonDefaults.buttonColors(containerColor = Navy, contentColor = Color.White),
            modifier = Modifier.size(200.dp)) {
            Text(if (state == State.CONNECTED || state == State.CONNECTING) "Disconnect" else "Connect", fontSize = 22.sp)
        }
        Text(state.name, color = ring, fontWeight = FontWeight.Bold)
        if (!state.stopped) Text(Vpn.current)
        if (state == State.FAILED) Text(Vpn.logs.firstOrNull() ?: "", color = Color.Red)
        val t = Vpn.seconds
        Text("%02d:%02d:%02d".format(t / 3600, t / 60 % 60, t % 60), fontSize = 28.sp)
        Stats("↓ ${size(Vpn.down)}/s", "↑ ${size(Vpn.up)}/s")
        Stats("মোট ↓ ${size(Vpn.rx)}", "মোট ↑ ${size(Vpn.tx)}")
        Stats(s?.protocol ?: "—", "Ping: ${Vpn.latency?.let { "$it ms" } ?: "—"}")
        OutlinedButton({ go("servers") }, Modifier.fillMaxWidth()) { Text(s?.name ?: "সার্ভার বাছাই করুন") }
        Row {
            TextButton({ go("servers") }) { Text("Import") }
            TextButton({ context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS)) }) { Text("Settings") }
            TextButton({ go("logs") }) { Text("Logs") }
        }
    }
}

@Composable
fun Stats(a: String, b: String) = Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
    listOf(a, b).forEach { Card(Modifier.weight(1f), RoundedCornerShape(16.dp)) { Text(it, Modifier.padding(14.dp)) } }
}

@Composable
fun Manager(vm: Servers) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var query by remember { mutableStateOf("") }
    var filter by remember { mutableStateOf("All") }
    var editing by remember { mutableStateOf<Server?>(null) }
    fun toast(m: String) = Toast.makeText(context, m, Toast.LENGTH_LONG).show()

    val open = rememberLauncherForActivityResult(OpenDocument()) { uri ->
        if (uri != null) toast(vm.import(context.contentResolver.openInputStream(uri)!!.bufferedReader().use { it.readText() }))
    }
    val export = rememberLauncherForActivityResult(CreateDocument("application/json")) { uri ->
        if (uri != null) context.contentResolver.openOutputStream(uri)!!.use { it.write(vm.export().toByteArray()) }
    }
    val qr = rememberLauncherForActivityResult(ScanContract()) { r -> r.contents?.let { toast(vm.import(it)) } }

    Row(Modifier.horizontalScroll(rememberScrollState())) {
        TextButton({ editing = Server() }) { Text("+ যোগ") }
        TextButton({ open.launch(arrayOf("*/*")) }) { Text("Import") }
        TextButton({ qr.launch(ScanOptions().setBeepEnabled(false)) }) { Text("QR") }
        TextButton({ export.launch("mh-servers.json") }) { Text("Export (পাসওয়ার্ডসহ)") }
    }
    OutlinedTextField(query, { query = it }, Modifier.fillMaxWidth(), label = { Text("খুঁজুন") })
    Row(Modifier.horizontalScroll(rememberScrollState()), Arrangement.spacedBy(8.dp)) {
        (listOf("All") + PROTOCOLS).forEach { FilterChip(filter == it, { filter = it }, { Text(it) }) }
    }
    val shown = vm.list.filter { (filter == "All" || it.protocol == filter) && (it.name + it.host).contains(query, true) }
    if (shown.isEmpty()) Text("কোনো সার্ভার নেই। যোগ বা ইমপোর্ট করুন।")
    LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        items(shown, key = { it.id }) { s ->
            val active = s.id == vm.selectedId
            Card(onClick = { if (Vpn.state.stopped) vm.select(s) else toast("আগে Disconnect করুন") },
                modifier = Modifier.fillMaxWidth(), border = if (active) BorderStroke(2.dp, Cyan) else null) {
                Column(Modifier.padding(12.dp)) {
                    Text(s.name, fontWeight = FontWeight.Bold)
                    Text("${s.protocol}  ${s.host}:${s.port}" + if (active) "  • ${Vpn.state}" else "")
                    Row {
                        TextButton({ editing = s }) { Text("Edit") }
                        TextButton({ vm.delete(s) }, enabled = !active || Vpn.state.stopped) { Text("Delete") }
                        TextButton({
                            if (s.protocol == "WireGuard") toast("WireGuard UDP: Connect করে পরীক্ষা করুন")
                            else scope.launch {
                                val ms = withContext(Dispatchers.IO) { ping(s.host, s.port.toIntOrNull() ?: 0) }
                                toast(ms?.let { "পোর্ট খোলা: $it ms (প্রোটোকল পরীক্ষা নয়)" } ?: "সার্ভারে পৌঁছানো যায়নি")
                            }
                        }) { Text("Test") }
                    }
                }
            }
        }
    }
    editing?.let { first -> Editor(first, { editing = null }) { s ->
        val e = s.error()
        if (e != null) toast(e) else { vm.save(s); editing = null }
    } }
}

@Composable
fun Editor(first: Server, close: () -> Unit, save: (Server) -> Unit) {
    var s by remember { mutableStateOf(first) }
    @Composable fun field(label: String, v: String, secret: Boolean = false, set: (String) -> Unit) =
        OutlinedTextField(v, set, label = { Text(label) }, maxLines = if (secret) 1 else 6,
            singleLine = secret,
            visualTransformation = if (secret) PasswordVisualTransformation() else androidx.compose.ui.text.input.VisualTransformation.None)
    AlertDialog(onDismissRequest = close,
        confirmButton = { TextButton({ save(s) }) { Text("সেভ") } },
        dismissButton = { TextButton(close) { Text("বাতিল") } },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Row(Modifier.horizontalScroll(rememberScrollState())) {
                    PROTOCOLS.forEach { FilterChip(s.protocol == it, { s = s.copy(protocol = it) }, { Text(it) }) }
                }
                field("নাম", s.name) { s = s.copy(name = it) }
                field("ঠিকানা", s.host) { s = s.copy(host = it) }
                field("পোর্ট", s.port) { s = s.copy(port = it) }
                if (s.protocol != "WireGuard") {
                    field("Username / UUID", s.user) { s = s.copy(user = it) }
                    field("Password", s.pass, true) { s = s.copy(pass = it) }
                }
                field("কনফিগ", s.config) { s = s.copy(config = it) }
            }
        })
}
