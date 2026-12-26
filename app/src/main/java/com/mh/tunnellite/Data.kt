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

val PROTOCOLS = listOf("WireGuard","OpenVPN","V2Ray","Xray","VMess","VLESS","Trojan","Shadowsocks","SSH")

data class Server(
    val id: String = UUID.randomUUID().toString(), val name: String = "",
    val protocol: String = "WireGuard", val host: String = "", val port: String = "",
    val user: String = "", val pass: String = "", val config: String = ""
) {
    fun json() = JSONObject().put("id", id).put("name", name).put("protocol", protocol)
        .put("host", host).put("port", port).put("user", user).put("pass", pass).put("config", config)

    fun error(): String? {
        if (name.isBlank()) return "সার্ভারের নাম দিন"
        if (protocol == "WireGuard") return try { Config.parse(config.byteInputStream()); null }
            catch (e: Exception) { "WireGuard কনফিগ সঠিক নয়: $e" }
        if (protocol in XRAY) return try { xrayConfig(config); null }
            catch (e: Exception) { "কনফিগ সঠিক নয়: ${e.message}" }
        if (host.isBlank()) return "সার্ভার ঠিকানা দিন"
        if (port.toIntOrNull() !in 1..65535) return "পোর্ট ১ থেকে ৬৫৫৩৫ হতে হবে"
        return null
    }
}

fun fromJson(o: JSONObject) = Server(o.getString("id"), o.getString("name"), o.getString("protocol"),
    o.optString("host"), o.optString("port"), o.optString("user"), o.optString("pass"), o.optString("config"))

private fun b64(s: String) = String(Base64.decode(s, Base64.URL_SAFE or Base64.NO_WRAP))

/** Reads an exported list, a WireGuard/OpenVPN file, or a share link. */
fun parseImport(raw: String): List<Server> {
    val t = raw.trim()
    if (t.startsWith("[")) return JSONArray(t).let { a -> List(a.length()) { fromJson(a.getJSONObject(it)) } }
    if (t.contains("[Interface]")) {
        val end = Regex("(?m)^\\s*Endpoint\\s*=\\s*(.+):(\\d+)").find(t)
        return listOf(Server(name = "WireGuard", host = end?.groupValues?.get(1) ?: "",
            port = end?.groupValues?.get(2) ?: "", config = t))
    }
    Regex("(?m)^remote\\s+(\\S+)\\s+(\\d+)").find(t)?.let {
        return listOf(Server(name = "OpenVPN", protocol = "OpenVPN", host = it.groupValues[1], port = it.groupValues[2], config = t))
    }
    if (t.startsWith("vmess://")) {
        val o = JSONObject(b64(t.removePrefix("vmess://")))
        return listOf(Server(name = o.optString("ps", "VMess"), protocol = "VMess", host = o.getString("add"),
            port = o.getString("port"), user = o.getString("id"), config = t))
    }
    val u = Uri.parse(t)
    val proto = mapOf("vless" to "VLESS", "trojan" to "Trojan", "ss" to "Shadowsocks", "ssh" to "SSH")[u.scheme]
    require(proto != null && u.host != null && u.port > 0) { "এই ফরম্যাট সমর্থিত নয়" }
    return listOf(Server(name = u.fragment ?: proto, protocol = proto, host = u.host!!,
        port = u.port.toString(), user = u.userInfo ?: "", config = t))
}

class Servers(app: Application) : AndroidViewModel(app) {
    private val prefs = EncryptedSharedPreferences.create(app, "servers",
        MasterKey.Builder(app).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build(),
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM)
    var list by mutableStateOf(parseImport(prefs.getString("list", "[]")!!)); private set
    var selectedId by mutableStateOf(prefs.getString("selected", "")!!); private set
    val selected get() = list.find { it.id == selectedId }

    private fun store(new: List<Server>) {
        list = new
        prefs.edit().putString("list", export()).apply()
    }
    fun export() = JSONArray(list.map { it.json() }).toString()
    fun save(s: Server) = store(list.filter { it.id != s.id } + s)
    fun delete(s: Server) = store(list - s)
    fun select(s: Server) { selectedId = s.id; prefs.edit().putString("selected", s.id).apply() }
    fun import(text: String): String = try {
        val items = parseImport(text)
        val bad = items.firstNotNullOfOrNull { it.error() }
        if (bad != null) bad else { items.forEach(::save); "${items.size}টি সার্ভার যোগ হয়েছে" }
    } catch (e: Exception) { "ইমপোর্ট হয়নি: ${e.message}" }
}
