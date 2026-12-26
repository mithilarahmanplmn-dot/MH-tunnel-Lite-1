package com.mh.tunnellite

data class OpenVpnRemote(val host: String, val port: Int, val protocol: String)

object ProtocolConfig {
    fun effectiveSni(server: Server): String =
        server.sni.ifBlank { server.sslHost.ifBlank { server.host } }

    fun usesTls(server: Server): Boolean =
        server.tunnelType == "SSH + SSL" || server.tunnelType == "SSL/TLS" ||
            server.sni.isNotBlank() || server.sslHost.isNotBlank()

    fun httpPayload(server: Server): String {
        val source = server.customPayload.ifBlank {
            "CONNECT %host%:%port% HTTP/1.1\\r\\nHost: %host%\\r\\n\\r\\n"
        }
        return source.replace("%method%", "CONNECT")
            .replace("%host%", server.host)
            .replace("%port%", server.port)
            .replace("%sni%", effectiveSni(server))
            .replace("\\r\\n", "\r\n")
            .replace("\\n", "\n")
    }

    fun openVpnRemotes(config: String): List<OpenVpnRemote> {
        val defaultProtocol = Regex("(?mi)^[ \\t]*proto[ \\t]+(\\S+)")
            .find(config)?.groupValues?.get(1)?.lowercase() ?: "udp"
        return Regex("(?mi)^[ \\t]*remote[ \\t]+(\\S+)(?:[ \\t]+(\\d+))?(?:[ \\t]+(\\S+))?")
            .findAll(config).mapNotNull { match ->
                val host = match.groupValues[1]
                val port = match.groupValues[2].ifBlank { "1194" }.toIntOrNull()
                    ?: return@mapNotNull null
                val protocol = match.groupValues[3].ifBlank { defaultProtocol }.lowercase()
                if (!validHost(host) || !validPort(port.toString())) null
                else OpenVpnRemote(host, port, protocol)
            }.toList()
    }

    fun openVpnError(config: String): String? {
        val remotes = openVpnRemotes(config)
        if (remotes.isEmpty()) return "OpenVPN profile has no valid remote line"
        val allowed = setOf("udp", "udp4", "udp6", "tcp", "tcp-client", "tcp4-client", "tcp6-client")
        if (remotes.any { it.protocol !in allowed }) return "OpenVPN protocol must be UDP or TCP"
        return null
    }

    fun slowDnsError(nameserver: String, dnsServer: String, port: String): String? {
        if (nameserver.isBlank()) return "Enter the SlowDNS nameserver"
        if (dnsServer.isBlank()) return "Enter the DNS server"
        if (!validHost(nameserver)) return "Nameserver is not valid"
        if (!validHost(dnsServer)) return "DNS server is not valid"
        if (port.isNotBlank() && !validPort(port)) return "Port must be between 1 and 65535"
        return null
    }
}
