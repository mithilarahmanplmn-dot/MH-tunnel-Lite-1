package com.mh.tunnellite

import android.net.Uri
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject

val XRAY = setOf("Xray", "V2Ray", "VMess", "VLESS", "Trojan", "Shadowsocks")

fun decode(s: String): String =
    String(Base64.decode(s.replace('-', '+').replace('_', '/'), Base64.DEFAULT))

private fun obj(vararg p: Pair<String, Any>) =
    JSONObject().apply { p.forEach { put(it.first, it.second) } }

private fun arr(vararg v: Any) =
    JSONArray().apply { v.forEach { put(it) } }

private fun stream(q: (String) -> String?): JSONObject {
    val net = q("type") ?: "tcp"
    val sec = q("security") ?: "none"
    val path = q("path") ?: "/"
    val host = q("host") ?: ""

    val o = obj("network" to net, "security" to sec)

    when (net) {
        "ws" -> o.put("wsSettings", obj("path" to path, "host" to host))
        "grpc" -> o.put(
            "grpcSettings",
            obj("serviceName" to (q("serviceName") ?: ""))
        )
        "httpupgrade" -> o.put(
            "httpupgradeSettings",
            obj("path" to path, "host" to host)
        )
        "xhttp" -> o.put(
            "xhttpSettings",
            obj(
                "path" to path,
                "host" to host,
                "mode" to (q("mode") ?: "auto")
            )
        )
        "tcp", "raw" -> require(q("headerType") != "http") {
            "HTTP header obfuscation সমর্থিত নয়"
        }
        else -> error("Transport সমর্থিত নয়: $net")
    }

    require(sec in setOf("none", "tls", "reality")) {
        "Security mode সমর্থিত নয়: $sec"
    }

    if (sec == "tls" || sec == "reality") {
        val t = obj(
            "serverName" to (q("sni") ?: host),
            "fingerprint" to (q("fp") ?: "chrome")
        )

        q("alpn")?.takeIf { it.isNotBlank() }?.let {
            t.put("alpn", JSONArray(it.split(",")))
        }

        if (sec == "reality") {
            t.put("publicKey", q("pbk") ?: error("REALITY public key নেই"))
                .put("shortId", q("sid") ?: "")
                .put("spiderX", q("spx") ?: "")
        }

        o.put(sec + "Settings", t)
    }

    return o
}

private fun outbound(c: String): JSONObject {
    if (c.startsWith("{")) {
        val root = JSONObject(c)

        // Accept a single outbound object or a full Xray configuration.
        if (root.has("protocol")) {
            return root
        }

        val outbounds = root.optJSONArray("outbounds")
            ?: error("Xray outbounds তালিকা নেই")

        require(outbounds.length() > 0) {
            "Xray outbounds তালিকা খালি"
        }

        for (i in 0 until outbounds.length()) {
            val item = outbounds.optJSONObject(i)
                ?: continue
            val protocol = item.optString("protocol")
            if (protocol in setOf("vmess", "vless", "trojan", "shadowsocks")) {
                return item
            }
        }

        error("সমর্থিত proxy outbound পাওয়া যায়নি")
    }

    if (c.startsWith("vmess://")) {
        val v = JSONObject(decode(c.removePrefix("vmess://")))

        val s = stream { key ->
            val value = when (key) {
                "type" -> v.optString("net", "tcp")
                "security" -> v.optString("tls", "none")
                "path" -> v.optString("path", "/")
                "host" -> v.optString("host", "")
                "serviceName" -> v.optString("serviceName", "")
                "headerType" -> v.optString("type", "none")
                "sni" -> v.optString("sni", v.optString("host", ""))
                "fp" -> v.optString("fp", "chrome")
                "alpn" -> v.optString("alpn", "")
                "pbk" -> v.optString("pbk", "")
                "sid" -> v.optString("sid", "")
                "spx" -> v.optString("spx", "")
                "mode" -> v.optString("mode", "auto")
                else -> ""
            }
            value.takeIf { it.isNotEmpty() }
        }

        val user = obj(
            "id" to v.getString("id"),
            "alterId" to v.optInt("aid"),
            "security" to v.optString("scy", "auto")
        )

        return obj(
            "protocol" to "vmess",
            "streamSettings" to s,
            "settings" to obj(
                "vnext" to arr(
                    obj(
                        "address" to v.getString("add"),
                        "port" to v.getInt("port"),
                        "users" to arr(user)
                    )
                )
            )
        )
    }

    val u = Uri.parse(c)
    val host = u.host ?: error("লিংকে ঠিকানা নেই")

    require(u.port in 1..65535) {
        "লিংকে পোর্ট নেই"
    }

    val id = u.userInfo?.takeIf { it.isNotEmpty() }
        ?: error("লিংকে UUID/পাসওয়ার্ড নেই")

    val server = obj("address" to host, "port" to u.port)

    return when (u.scheme) {
        "vless" -> obj(
            "protocol" to "vless",
            "streamSettings" to stream { u.getQueryParameter(it) },
            "settings" to obj(
                "vnext" to arr(
                    server.put(
                        "users",
                        arr(
                            obj(
                                "id" to id,
                                "encryption" to (
                                    u.getQueryParameter("encryption") ?: "none"
                                ),
                                "flow" to (u.getQueryParameter("flow") ?: "")
                            )
                        )
                    )
                )
            )
        )

        "trojan" -> obj(
            "protocol" to "trojan",
            "streamSettings" to stream {
                u.getQueryParameter(it)
                    ?: if (it == "security") "tls" else null
            },
            "settings" to obj(
                "servers" to arr(server.put("password", id))
            )
        )

        "ss" -> {
            require(u.getQueryParameter("plugin") == null) {
                "Shadowsocks plugin সমর্থিত নয়"
            }

            val pair = if (':' in id) id else decode(id)
            val method = pair.substringBefore(':')
            val password = pair.substringAfter(':', "")

            require(method.isNotBlank() && password.isNotBlank()) {
                "Shadowsocks method/password সঠিক নয়"
            }

            obj(
                "protocol" to "shadowsocks",
                "settings" to obj(
                    "servers" to arr(
                        server.put("method", method).put("password", password)
                    )
                )
            )
        }

        else -> error("vmess, vless, trojan, ss লিংক অথবা Xray JSON দিন")
    }
}

fun xrayConfig(c: String, outboundInterface: String): String = obj(
    "log" to obj("loglevel" to "warning"),
    "stats" to JSONObject(),
    "policy" to obj(
        "system" to obj(
            "statsOutboundUplink" to true,
            "statsOutboundDownlink" to true
        )
    ),
    "inbounds" to arr(
        obj(
            "tag" to "tun",
            "protocol" to "tun",
            "settings" to obj(
                "name" to "xray0",
                "MTU" to 1500,
                "autoOutboundsInterface" to outboundInterface
            )
        )
    ),
    "outbounds" to arr(outbound(c.trim()).put("tag", "proxy"))
).toString()

fun validateXrayProfile(c: String) {
    require(c.isNotBlank()) {
        "Xray configuration খালি"
    }

    val item = outbound(c.trim())
    val protocol = item.optString("protocol")

    val settings = item.optJSONObject("settings")
        ?: error("Xray settings নেই")

    fun checkServer(server: JSONObject) {
        require(validHost(server.optString("address"))) {
            "Xray server address সঠিক নয়"
        }

        val port = server.optInt("port", -1)
        require(port in 1..65535) {
            "Xray server port সঠিক নয়"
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
