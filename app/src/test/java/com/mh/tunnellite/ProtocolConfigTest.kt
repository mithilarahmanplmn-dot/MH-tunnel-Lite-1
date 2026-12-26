package com.mh.tunnellite

import org.junit.Assert.*
import org.junit.Test

class ProtocolConfigTest {
    @Test fun parsesMultipleOpenVpnRemotes() {
        val remotes = ProtocolConfig.openVpnRemotes(
            "client\nproto tcp-client\nremote one.example 443\nremote two.example\n"
        )
        assertEquals(2, remotes.size)
        assertEquals(443, remotes[0].port)
        assertEquals(1194, remotes[1].port)
        assertEquals("tcp-client", remotes[1].protocol)
    }

    @Test fun rejectsOpenVpnWithoutRemote() {
        assertNotNull(ProtocolConfig.openVpnError("client\ndev tun\n"))
    }

    @Test fun resolvesSniPriority() {
        val server = Server(name = "x", host = "host.example", sni = "sni.example", sslHost = "ssl.example")
        assertEquals("sni.example", ProtocolConfig.effectiveSni(server))
        assertEquals("ssl.example", ProtocolConfig.effectiveSni(server.copy(sni = "")))
        assertEquals("host.example", ProtocolConfig.effectiveSni(server.copy(sni = "", sslHost = "")))
    }

    @Test fun expandsPayloadPlaceholders() {
        val server = Server(name = "x", host = "vpn.example", port = "443",
            sni = "front.example",
            customPayload = "%method% %host%:%port% HTTP/1.1\\r\\nHost: %sni%\\r\\n\\r\\n")
        val payload = ProtocolConfig.httpPayload(server)
        assertTrue(payload.startsWith("CONNECT vpn.example:443"))
        assertTrue(payload.contains("Host: front.example"))
    }

    @Test fun createsDefaultConnectPayload() {
        val payload = ProtocolConfig.httpPayload(Server(name = "x", host = "vpn.example", port = "80"))
        assertTrue(payload.startsWith("CONNECT vpn.example:80"))
    }

    @Test fun validatesSlowDnsFields() {
        assertNull(ProtocolConfig.slowDnsError("ns.example", "8.8.8.8", "22"))
        assertNotNull(ProtocolConfig.slowDnsError("", "8.8.8.8", "22"))
        assertNotNull(ProtocolConfig.slowDnsError("ns.example", "8.8.8.8", "70000"))
    }
}
