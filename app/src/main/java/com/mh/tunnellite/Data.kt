package com.mh.tunnellite

import android.app.Application
import android.net.Uri
import android.util.Base64
import androidx.compose.runtime.*
import androidx.lifecycle.AndroidViewModel
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.wireguard.config.Config
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID
import java.net.InetAddress
import java.net.Inet6Address

val TUNNEL_TYPES = listOf(
    "SSH",
    "SSH + SSL",
    "SSH + HTTP Proxy",
    "SSH + SlowDNS",
    "SlowDNS",
    "SSL/TLS",
    "HTTP Proxy",
    "SOCKS Proxy",
    "WireGuard",
    "OpenVPN",
    "VMess",
    "VLESS",
    "Trojan",
    "Shadowsocks",
    "Xray"
)

val PROTOCOLS = listOf(
    "WireGuard",
    "OpenVPN",
    "V2Ray",
    "Xray",
    "VMess",
    "VLESS",
    "Trojan",
    "Shadowsocks",
    "SSH"
)

data class Server(
    val id: String = UUID.randomUUID().toString(),
    val name: String = "",
    val protocol: String = "WireGuard",
    val host: String = "",
    val port: String = "",
    val user: String = "",
    val pass: String = "",
    val config: String = "",
    val tunnelType: String = "WireGuard",
    val sslHost: String = "",
    val sni: String = "",
    val dnsServer: String = "",
    val nameserver: String = "",
    val tunnelId: String = "",
    val proxyHost: String = "",
    val proxyPort: String = "",
    val customPayload: String = "",
    val hostKeySha256: String = "",

    // SSH form settings
    val sshMode: String = "Standard",
    val sshMethod: String = "Payload",

    // TLS and Payload settings
    val sniVersion: String = "Default",
    val allowInsecure: Boolean = false,

    // SlowDNS settings
    val slowDnsType: String = "Automatic",
    val publicKey: String = "",

    // V2Ray server settings
    val v2rayServerType: String = "VMess",
    val v2rayMethod: String = "Payload",
    val transport: String = "RAW",
    val vmessSecurity: String = "auto",
    val vlessFlow: String = "Default"
) {
    fun json() = JSONObject()
        .put("id", id)
        .put("name", name)
        .put("protocol", protocol)
        .put("host", host)
        .put("port", port)
        .put("user", user)
        .put("pass", pass)
        .put("config", config)
        .put("tunnelType", tunnelType)
        .put("sslHost", sslHost)
        .put("sni", sni)
        .put("dnsServer", dnsServer)
        .put("nameserver", nameserver)
        .put("tunnelId", tunnelId)
        .put("proxyHost", proxyHost)
        .put("proxyPort", proxyPort)
        .put("customPayload", customPayload)
        .put("hostKeySha256", hostKeySha256)
        .put("sshMode", sshMode)
        .put("sshMethod", sshMethod)
        .put("sniVersion", sniVersion)
        .put("allowInsecure", allowInsecure)
        .put("slowDnsType", slowDnsType)
        .put("publicKey", publicKey)
        .put("v2rayServerType", v2rayServerType)
        .put("v2rayMethod", v2rayMethod)
        .put("transport", transport)
        .put("vmessSecurity", vmessSecurity)
        .put("vlessFlow", vlessFlow)

    fun error(): String? {
        if (name.isBlank()) return "Enter a configuration name"
        if (name.length > 80) return "Name must be 80 characters or fewer"

        // Backward compatibility for older Server constructors.
        val type = if (tunnelType == "WireGuard" && protocol != "WireGuard") {
            protocol
        } else {
            tunnelType
        }

        if (type !in TUNNEL_TYPES && type !in XRAY) {
            return "Unknown tunnel type: $type"
        }

        if (type == "WireGuard") {
            return try {
                Config.parse(config.byteInputStream())
                null
            } catch (e: Exception) {
                "Invalid WireGuard configuration: ${e.message}"
            }
        }

        if (type in XRAY) {
            return try {
                validateXrayProfile(config)
                null
            } catch (e: Exception) {
                "Invalid Xray configuration: ${e.message}"
            }
        }

        if (proxyPort.isNotBlank() && !validPort(proxyPort)) {
            return "Proxy port must be between 1 and 65535"
        }

        val optionalHosts = listOf(
            "Proxy host" to proxyHost,
            "SNI" to sni,
            "SSL host" to sslHost,
            "Nameserver" to nameserver,
            "DNS server" to dnsServer
        )

        for ((label, value) in optionalHosts) {
            if (value.isNotBlank() && !validHost(value)) {
                return "$label is not a valid host name or IP address"
            }
        }

        if (type == "OpenVPN" && config.isNotBlank()) {
            ProtocolConfig.openVpnError(config)?.let { return it }
        }

        val slowDns = type == "SlowDNS" || type == "SSH + SlowDNS"

        if (slowDns) {
            ProtocolConfig.slowDnsError(nameserver, dnsServer, port)?.let { return it }

            if (host.isNotBlank() && !validHost(host)) {
                return "Server host is not valid"
            }
        } else {
            if (host.isBlank()) return "Enter the server host"
            if (!validHost(host)) return "Server host is not valid"
            if (!validPort(port)) return "Port must be between 1 and 65535"
        }

        if (type.startsWith("SSH") && user.isBlank()) {
            return "Enter the SSH username"
        }

        if (type == "SSH + HTTP Proxy") {
            if (proxyHost.isBlank() || proxyPort.isBlank()) {
                return "Enter the proxy host and port"
            }
        }

        if ((type == "SOCKS Proxy" || type == "HTTP Proxy") &&
            pass.isNotEmpty() && user.isBlank()
        ) {
            return "Enter the proxy username for this password"
        }

        return null
    }
}


fun validPort(port: String): Boolean {
    val number = port.toIntOrNull() ?: return false
    return number in 1..65535
}

fun validHost(raw: String): Boolean {
    val value = raw.trim()
    if (value.isEmpty() || value.length > 253) return false

    val bracketed = value.startsWith("[") || value.endsWith("]")
    if (bracketed &&
        !(value.startsWith("[") && value.endsWith("]"))
    ) return false

    val host = if (bracketed) {
        value.substring(1, value.length - 1)
    } else {
        value
    }

    if (host.isEmpty()) return false

    if (':' in host) {
        if ('%' in host) return false
        return try {
            InetAddress.getByName(host) is Inet6Address
        } catch (_: Exception) {
            false
        }
    }

    if (bracketed) return false

    if (host.all { it.isDigit() || it == '.' }) {
        val parts = host.split('.')
        if (parts.size != 4) return false

        return parts.all { part ->
            if (part.isEmpty()) {
                false
            } else {
                val number = part.toIntOrNull()
                number != null && number in 0..255
            }
        }
    }

    val domain = host.removeSuffix(".")
    if (domain.isEmpty()) return false

    return domain.split('.').all { label ->
        label.length in 1..63 &&
            label.first().isLetterOrDigit() &&
            label.last().isLetterOrDigit() &&
            label.all { it.isLetterOrDigit() || it == '-' }
    }
}

fun fromJson(o: JSONObject) = Server(
    id = o.optString("id", UUID.randomUUID().toString()),
    name = o.optString("name"),
    protocol = o.optString("protocol", "WireGuard"),
    host = o.optString("host"),
    port = o.optString("port"),
    user = o.optString("user"),
    pass = o.optString("pass"),
    config = o.optString("config"),
    tunnelType = o.optString("tunnelType", o.optString("protocol", "WireGuard")),
    sslHost = o.optString("sslHost"),
    sni = o.optString("sni"),
    dnsServer = o.optString("dnsServer"),
    nameserver = o.optString("nameserver"),
    tunnelId = o.optString("tunnelId"),
    proxyHost = o.optString("proxyHost"),
    proxyPort = o.optString("proxyPort"),
    customPayload = o.optString("customPayload"),
    hostKeySha256 = o.optString("hostKeySha256"),
    sshMode = o.optString("sshMode", "Standard"),
    sshMethod = o.optString("sshMethod", "Payload"),
    sniVersion = o.optString("sniVersion", "Default"),
    allowInsecure = o.optBoolean("allowInsecure", false),
    slowDnsType = o.optString("slowDnsType", "Automatic"),
    publicKey = o.optString("publicKey"),
    v2rayServerType = o.optString("v2rayServerType", "VMess"),
    v2rayMethod = o.optString("v2rayMethod", "Payload"),
    transport = o.optString("transport", "RAW"),
    vmessSecurity = o.optString("vmessSecurity", "auto"),
    vlessFlow = o.optString("vlessFlow", "Default")
)

private fun b64(s: String) =
    String(Base64.decode(s, Base64.URL_SAFE or Base64.NO_WRAP))

/** Reads an exported list, a WireGuard/OpenVPN file, or a share link. */
fun parseImport(raw: String): List<Server> {
    val t = raw.trim()
    require(t.isNotBlank()) { "Configuration খালি" }

    if (t.startsWith("[")) {
        return JSONArray(t).let { a ->
            List(a.length()) { fromJson(a.getJSONObject(it)) }
        }
    }

    if (t.contains("[Interface]")) {
        val end = Regex("(?m)^\\s*Endpoint\\s*=\\s*(.+):(\\d+)").find(t)
        require(end != null) { "WireGuard Endpoint নেই" }
        return listOf(
            Server(
                name = "WireGuard",
                protocol = "WireGuard",
                tunnelType = "WireGuard",
                host = end.groupValues[1],
                port = end.groupValues[2],
                config = t
            )
        )
    }

    Regex("(?m)^remote\\s+(\\S+)\\s+(\\d+)").find(t)?.let {
        return listOf(
            Server(
                name = "OpenVPN",
                protocol = "OpenVPN",
                tunnelType = "OpenVPN",
                host = it.groupValues[1],
                port = it.groupValues[2],
                config = t
            )
        )
    }

    val schemeText = t.substringBefore("://", "").lowercase()

    if (schemeText == "vmess") {
        val encoded = t.substringAfter("://").substringBefore("#")
        val o = JSONObject(decode(encoded))
        val host = o.optString("add").trim()
        val port = o.optString("port").trim()
        val userId = o.optString("id").trim()

        require(validHost(host)) { "VMess server address ভুল" }
        require(validPort(port)) { "VMess port ভুল" }
        require(userId.isNotBlank()) { "VMess user ID নেই" }

        return listOf(
            Server(
                name = o.optString("ps").ifBlank { "VMess" },
                protocol = "VMess",
                tunnelType = "VMess",
                host = host,
                port = port,
                user = userId,
                config = t
            )
        )
    }

    val u = Uri.parse(t)
    val scheme = u.scheme?.lowercase()
    val proto = mapOf(
        "vless" to "VLESS",
        "trojan" to "Trojan",
        "ss" to "Shadowsocks",
        "ssh" to "SSH"
    )[scheme]

    require(proto != null) { "Unsupported configuration format" }

    val host = u.host.orEmpty()
    val port = u.port

    require(validHost(host)) { "$proto server address ভুল" }
    require(port in 1..65535) { "$proto port ভুল" }

    if (proto == "VLESS" || proto == "Trojan") {
        require(u.userInfo.orEmpty().isNotBlank()) {
            "$proto user information নেই"
        }
    }

    return listOf(
        Server(
            name = u.fragment?.ifBlank { null } ?: proto,
            protocol = proto,
            tunnelType = proto,
            host = host,
            port = port.toString(),
            user = u.userInfo.orEmpty(),
            config = t
        )
    )
}

class Servers(app: Application) : AndroidViewModel(app) {

    private val prefs = EncryptedSharedPreferences.create(
        app,
        "servers",
        MasterKey.Builder(app)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build(),
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
    )

    var list by mutableStateOf(
        parseImport(prefs.getString("list", "[]")!!)
    )
        private set

    var selectedId by mutableStateOf(
        prefs.getString("selected", "")!!
    )
        private set

    val selected get() = list.find { it.id == selectedId }

    private fun store(new: List<Server>) {
        list = new
        prefs.edit().putString("list", export()).apply()
    }

    fun export() =
        JSONArray(list.map { it.json() }).toString()

    fun save(s: Server) =
        store(list.filter { it.id != s.id } + s)

    fun delete(s: Server) =
        store(list - s)

    fun select(s: Server) {
        selectedId = s.id
        prefs.edit().putString("selected", s.id).apply()
    }

    fun import(text: String): String = try {
        val items = parseImport(text)
        val bad = items.firstNotNullOfOrNull { it.error() }

        if (bad != null) {
            bad
        } else {
            items.forEach(::save)
            "${items.size} configuration(s) imported"
        }
    } catch (e: Exception) {
        "Import failed: ${e.message}"
    }
}
