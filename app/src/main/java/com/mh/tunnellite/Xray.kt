package com.mh.tunnellite

import android.net.Uri
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.nio.charset.StandardCharsets

val XRAY = setOf(
    "Xray",
    "V2Ray",
    "VMess",
    "VLESS",
    "Trojan",
    "Shadowsocks"
)

private val XRAY_PROTOCOLS = setOf(
    "vmess",
    "vless",
    "trojan",
    "shadowsocks"
)

private fun obj(vararg values: Pair<String, Any>): JSONObject {
    return JSONObject().apply {
        values.forEach { (key, value) ->
            put(key, value)
        }
    }
}

private fun arr(vararg values: Any): JSONArray {
    return JSONArray().apply {
        values.forEach { put(it) }
    }
}

fun decode(value: String): String {
    val input = value.trim()
        .replace('-', '+')
        .replace('_', '/')
        .filterNot { it.isWhitespace() }

    require(input.isNotBlank()) {
        "Base64 configuration খালি"
    }

    val padded = input + "=".repeat((4 - input.length % 4) % 4)

    val bytes = try {
        Base64.decode(padded, Base64.DEFAULT)
    } catch (e: Exception) {
        throw IllegalArgumentException("Base64 configuration সঠিক নয়")
    }

    return String(bytes, StandardCharsets.UTF_8)
}

private fun decodeUrlSafe(value: String): String {
    return decode(value)
}

private fun query(
    uri: Uri,
    key: String,
    fallback: String? = null
): String? {
    return uri.getQueryParameter(key)
        ?.takeIf { it.isNotBlank() }
        ?: fallback
}

private fun validPortNumber(port: Int): Boolean {
    return port in 1..65535
}

private fun requireServer(host: String, port: Int) {
    require(validHost(host)) {
        "Server address সঠিক নয়"
    }

    require(validPortNumber(port)) {
        "Server port 1 থেকে 65535 হতে হবে"
    }
}

private fun stream(
    parameter: (String) -> String?
): JSONObject {

    val requestedNetwork = parameter("type") ?: "tcp"
    val network = if (requestedNetwork == "raw") {
        "tcp"
    } else {
        requestedNetwork
    }

    val security = parameter("security") ?: "none"
    val path = parameter("path") ?: "/"
    val host = parameter("host") ?: ""

    require(network in setOf(
        "tcp",
        "ws",
        "grpc",
        "httpupgrade",
        "xhttp",
        "http",
        "h2"
    )) {
        "Transport সমর্থিত নয়: $network"
    }

    require(security in setOf(
        "none",
        "tls",
        "reality"
    )) {
        "Security mode সমর্থিত নয়: $security"
    }

    val result = obj(
        "network" to network,
        "security" to security
    )

    when (network) {
        "ws" -> {
            result.put(
                "wsSettings",
                obj(
                    "path" to path,
                    "headers" to obj(
                        "Host" to host
                    )
                )
            )
        }

        "grpc" -> {
            result.put(
                "grpcSettings",
                obj(
                    "serviceName" to (
                        parameter("serviceName") ?: path.removePrefix("/")
                    ),
                    "multiMode" to (
                        parameter("mode") == "multi"
                    )
                )
            )
        }

        "httpupgrade" -> {
            result.put(
                "httpupgradeSettings",
                obj(
                    "path" to path,
                    "host" to host
                )
            )
        }

        "xhttp" -> {
            result.put(
                "xhttpSettings",
                obj(
                    "path" to path,
                    "host" to host,
                    "mode" to (parameter("mode") ?: "auto")
                )
            )
        }

        "http", "h2" -> {
            val hosts = JSONArray()

            host.split(",")
                .map { it.trim() }
                .filter { it.isNotBlank() }
                .forEach { hosts.put(it) }

            result.put(
                "httpSettings",
                obj(
                    "path" to path,
                    "host" to hosts
                )
            )
        }

        "tcp" -> {
            require(parameter("headerType") != "http") {
                "TCP HTTP header obfuscation সমর্থিত নয়"
            }
        }
    }

    if (security == "tls" || security == "reality") {
        val serverName = parameter("sni")
            ?: parameter("serverName")
            ?: host.substringBefore(",")

        require(serverName.isNotBlank()) {
            "TLS/REALITY serverName নেই"
        }

        val tls = obj(
            "serverName" to serverName,
            "fingerprint" to (parameter("fp") ?: "chrome")
        )

        parameter("alpn")
            ?.takeIf { it.isNotBlank() }
            ?.let { value ->
                tls.put(
                    "alpn",
                    JSONArray(
                        value.split(",")
                            .map { it.trim() }
                            .filter { it.isNotBlank() }
                    )
                )
            }

        if (security == "reality") {
            val publicKey = parameter("pbk")
                ?: parameter("publicKey")
                ?: error("REALITY public key নেই")

            tls.put("publicKey", publicKey)
            tls.put("shortId", parameter("sid") ?: "")
            tls.put("spiderX", parameter("spx") ?: "")
        }

        result.put("${security}Settings", tls)
    }

    return result
}

private fun parseVmess(link: String): JSONObject {
    val encoded = link.removePrefix("vmess://")
        .substringBefore("#")
        .trim()

    val value = JSONObject(decodeUrlSafe(encoded))

    val address = value.optString("add")
    val port = value.optInt("port", -1)
    val id = value.optString("id")

    requireServer(address, port)

    require(id.isNotBlank()) {
        "VMess UUID নেই"
    }

    val network = value.optString("net", "tcp")
    val security = value.optString("tls", "none")
        .ifBlank { "none" }

    val streamSettings = stream { key ->
        when (key) {
            "type" -> network
            "security" -> security
            "path" -> value.optString("path", "/")
            "host" -> value.optString("host", "")
            "serviceName" -> value.optString("path", "")
            "headerType" -> value.optString("type", "none")
            "sni" -> value.optString(
                "sni",
                value.optString("host", "")
            )
            "fp" -> value.optString("fp", "chrome")
            "alpn" -> value.optString("alpn", "")
            "pbk" -> value.optString("pbk", "")
            "sid" -> value.optString("sid", "")
            "spx" -> value.optString("spx", "")
            "mode" -> value.optString("mode", "auto")
            else -> null
        }
    }

    val user = obj(
        "id" to id,
        "alterId" to value.optInt("aid", 0),
        "security" to value.optString("scy", "auto")
    )

    return obj(
        "protocol" to "vmess",
        "tag" to "proxy",
        "streamSettings" to streamSettings,
        "settings" to obj(
            "vnext" to arr(
                obj(
                    "address" to address,
                    "port" to port,
                    "users" to arr(user)
                )
            )
        )
    )
}

private fun parseVless(uri: Uri): JSONObject {
    val host = uri.host ?: error("VLESS server address নেই")
    val port = uri.port
    val id = uri.userInfo
        ?.takeIf { it.isNotBlank() }
        ?: error("VLESS UUID নেই")

    requireServer(host, port)

    val streamSettings = stream { key ->
        query(uri, key)
    }

    val user = obj(
        "id" to id,
        "encryption" to (query(uri, "encryption") ?: "none"),
        "flow" to (query(uri, "flow") ?: "")
    )

    return obj(
        "protocol" to "vless",
        "tag" to "proxy",
        "streamSettings" to streamSettings,
        "settings" to obj(
            "vnext" to arr(
                obj(
                    "address" to host,
                    "port" to port,
                    "users" to arr(user)
                )
            )
        )
    )
}

private fun parseTrojan(uri: Uri): JSONObject {
    val host = uri.host ?: error("Trojan server address নেই")
    val port = uri.port
    val password = uri.userInfo
        ?.takeIf { it.isNotBlank() }
        ?: error("Trojan password নেই")

    requireServer(host, port)

    val streamSettings = stream { key ->
        query(
            uri,
            key,
            if (key == "security") "tls" else null
        )
    }

    return obj(
        "protocol" to "trojan",
        "tag" to "proxy",
        "streamSettings" to streamSettings,
        "settings" to obj(
            "servers" to arr(
                obj(
                    "address" to host,
                    "port" to port,
                    "password" to password
                )
            )
        )
    )
}

private fun parseShadowsocks(uri: Uri): JSONObject {
    var source = uri

    // Legacy format: the complete method:password@host:port is Base64.
    val rawLink = source.toString()
        .substringAfter("://", "")
        .substringBefore("#")
        .trim()

    if (!rawLink.contains("@")) {
        val encoded = rawLink

        require(encoded.isNotBlank()) {
            "Shadowsocks link খালি"
        }

        val decoded = try {
            decodeUrlSafe(encoded)
        } catch (_: Exception) {
            error("Shadowsocks Base64 link সঠিক নয়")
        }

        val normalized = decoded.removePrefix("ss://")
        source = Uri.parse("ss://$normalized")
    }

    require(source.getQueryParameter("plugin") == null) {
        "Shadowsocks plugin এই parser-এ সমর্থিত নয়"
    }

    val host = source.host
        ?: error("Shadowsocks server address নেই")

    val port = source.port
    requireServer(host, port)

    val rawUserInfo = source.encodedUserInfo
        ?: error("Shadowsocks method/password নেই")

    // SIP002 user-info may be Base64 or percent-encoded plaintext.
    val decodedUserInfo = try {
        decodeUrlSafe(rawUserInfo)
            .takeIf { it.contains(':') }
            ?: source.userInfo
            ?: rawUserInfo
    } catch (_: Exception) {
        source.userInfo ?: rawUserInfo
    }

    val separator = decodedUserInfo.indexOf(':')

    require(separator > 0 && separator < decodedUserInfo.lastIndex) {
        "Shadowsocks method/password সঠিক নয়"
    }

    val method = decodedUserInfo.substring(0, separator).trim()
    val password = decodedUserInfo.substring(separator + 1)

    require(method.isNotBlank() && password.isNotBlank()) {
        "Shadowsocks method/password খালি"
    }

    return obj(
        "protocol" to "shadowsocks",
        "tag" to "proxy",
        "settings" to obj(
            "servers" to arr(
                obj(
                    "address" to host,
                    "port" to port,
                    "method" to method,
                    "password" to password
                )
            )
        )
    )
}

private fun outbound(configuration: String): JSONObject {
    val input = configuration.trim()

    require(input.isNotBlank()) {
        "Protocol configuration খালি"
    }

    if (input.startsWith("{")) {
        val root = JSONObject(input)

        if (root.has("protocol")) {
            return root
        }

        val outbounds = root.optJSONArray("outbounds")
            ?: error("Xray JSON-এ outbounds নেই")

        for (index in 0 until outbounds.length()) {
            val item = outbounds.optJSONObject(index)
                ?: continue

            if (item.optString("protocol") in XRAY_PROTOCOLS) {
                return item
            }
        }

        error("Xray JSON-এ supported proxy outbound পাওয়া যায়নি")
    }

    if (input.startsWith("vmess://")) {
        return parseVmess(input)
    }

    val uri = try {
        Uri.parse(input)
    } catch (_: Exception) {
        error("Share link সঠিক নয়")
    }

    return when (uri.scheme?.lowercase()) {
        "vless" -> parseVless(uri)
        "trojan" -> parseTrojan(uri)
        "ss" -> parseShadowsocks(uri)
        else -> error(
            "VMess, VLESS, Trojan, Shadowsocks link অথবা Xray JSON দিন"
        )
    }
}

fun xrayConfig(
    configuration: String,
    outboundInterface: String
): String {
    require(outboundInterface.isNotBlank()) {
        "Physical network interface পাওয়া যায়নি"
    }

    val proxy = outbound(configuration)
    proxy.put("tag", "proxy")

    val direct = obj(
        "tag" to "direct",
        "protocol" to "freedom",
        "settings" to JSONObject()
    )

    val block = obj(
        "tag" to "block",
        "protocol" to "blackhole",
        "settings" to JSONObject()
    )

    val tunInbound = obj(
        "tag" to "tun",
        "protocol" to "tun",
        "settings" to obj(
            "name" to "xray0",
            "MTU" to 1500,
            "autoOutboundsInterface" to outboundInterface
        )
    )

    val root = obj(
        "log" to obj(
            "loglevel" to "warning"
        ),
        "stats" to JSONObject(),
        "policy" to obj(
            "system" to obj(
                "statsOutboundUplink" to true,
                "statsOutboundDownlink" to true
            )
        ),
        "inbounds" to arr(tunInbound),
        "outbounds" to arr(
            proxy,
            direct,
            block
        ),
        "routing" to obj(
            "domainStrategy" to "AsIs",
            "rules" to arr(
                obj(
                    "type" to "field",
                    "inboundTag" to arr("tun"),
                    "outboundTag" to "proxy"
                )
            )
        )
    )

    return root.toString()
}

fun validateXrayProfile(configuration: String) {
    require(configuration.isNotBlank()) {
        "Xray configuration খালি"
    }

    val item = outbound(configuration)
    val protocol = item.optString("protocol")
    val settings = item.optJSONObject("settings")
        ?: error("Xray settings নেই")

    fun checkServer(server: JSONObject) {
        val address = server.optString("address")
        val port = server.optInt("port", -1)

        require(validHost(address)) {
            "Xray server address সঠিক নয়"
        }

        require(port in 1..65535) {
            "Xray server port সঠিক নয়"
        }
    }

    val streamSettings = item.optJSONObject("streamSettings")
    if (streamSettings != null) {
        val network = streamSettings.optString("network", "tcp")
        val security = streamSettings.optString("security", "none")

        require(network in setOf(
            "tcp",
            "raw",
            "ws",
            "grpc",
            "httpupgrade",
            "xhttp",
            "http",
            "h2"
        )) {
            "Xray transport সমর্থিত নয়: $network"
        }

        require(security in setOf("none", "tls", "reality")) {
            "Xray security mode সমর্থিত নয়: $security"
        }

        if (security == "tls") {
            val tls = streamSettings.optJSONObject("tlsSettings")
                ?: error("TLS settings নেই")
            require(tls.optString("serverName").isNotBlank()) {
                "TLS serverName নেই"
            }
        }

        if (security == "reality") {
            require(protocol == "vless") {
                "REALITY শুধু VLESS-এর জন্য সমর্থিত"
            }

            val reality = streamSettings.optJSONObject("realitySettings")
                ?: error("REALITY settings নেই")

            require(reality.optString("serverName").isNotBlank()) {
                "REALITY serverName নেই"
            }

            require(reality.optString("publicKey").isNotBlank()) {
                "REALITY public key নেই"
            }
        }
    }

    when (protocol) {
        "vmess", "vless" -> {
            val servers = settings.optJSONArray("vnext")
                ?: error("Xray vnext server নেই")

            require(servers.length() > 0) {
                "Xray server তালিকা খালি"
            }

            for (i in 0 until servers.length()) {
                val server = servers.optJSONObject(i)
                    ?: error("ভুল Xray server entry")

                checkServer(server)

                val users = server.optJSONArray("users")
                    ?: error("Xray user তালিকা নেই")

                require(users.length() > 0) {
                    "Xray user তালিকা খালি"
                }

                for (j in 0 until users.length()) {
                    val user = users.optJSONObject(j)
                        ?: error("ভুল Xray user entry")

                    require(user.optString("id").isNotBlank()) {
                        "Xray user ID নেই"
                    }

                    if (protocol == "vless") {
                        require(
                            user.optString("encryption", "none").isNotBlank()
                        ) {
                            "VLESS encryption নেই"
                        }
                    }
                }
            }
        }

        "trojan", "shadowsocks" -> {
            val servers = settings.optJSONArray("servers")
                ?: error("Xray server তালিকা নেই")

            require(servers.length() > 0) {
                "Xray server তালিকা খালি"
            }

            for (i in 0 until servers.length()) {
                val server = servers.optJSONObject(i)
                    ?: error("ভুল Xray server entry")

                checkServer(server)

                if (protocol == "trojan") {
                    require(server.optString("password").isNotBlank()) {
                        "Trojan password নেই"
                    }
                } else {
                    require(server.optString("method").isNotBlank()) {
                        "Shadowsocks method নেই"
                    }

                    require(server.optString("password").isNotBlank()) {
                        "Shadowsocks password নেই"
                    }
                }
            }
        }

        else -> error("অসমর্থিত Xray outbound: $protocol")
    }
}
