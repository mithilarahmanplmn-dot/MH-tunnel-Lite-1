package com.mh.tunnellite

import org.junit.Assert.*
import org.junit.Test

class ValidationTest {

    private val ssh = Server(
        name = "a",
        protocol = "SSH",
        host = "example.com",
        port = "22",
        user = "test"
    )

    @Test
    fun validServer() {
        assertNull(ssh.error())
    }

    @Test
    fun invalidFields() {
        assertNotNull(ssh.copy(name = "").error())
        assertNotNull(ssh.copy(host = "").error())
        assertNotNull(ssh.copy(host = "bad host").error())
        assertNotNull(ssh.copy(port = "70000").error())
        assertNotNull(ssh.copy(user = "").error())
    }

    @Test
    fun validHosts() {
        listOf(
            "a.example.com",
            "vpn.example.com.",
            "10.0.0.1",
            "[2001:db8::1]",
            "::1"
        ).forEach {
            assertTrue("$it should be valid", validHost(it))
        }
    }

    @Test
    fun invalidHosts() {
        listOf(
            "",
            "a..b",
            "http://x.com",
            "1.2.3",
            "999.1.1.1",
            "::::",
            "-bad.example",
            "bad-.example",
            "a_b.example",
            "[::1"
        ).forEach {
            assertFalse("$it should be invalid", validHost(it))
        }
    }

    @Test
    fun portValidation() {
        assertTrue(validPort("22"))
        assertTrue(validPort("65535"))
        assertFalse(validPort("0"))
        assertFalse(validPort("65536"))
        assertFalse(validPort("abc"))
    }

    @Test
    fun validOpenVpnProfile() {
        val server = Server(
            name = "OpenVPN",
            protocol = "OpenVPN",
            tunnelType = "OpenVPN",
            host = "vpn.example.com",
            port = "1194",
            config = "client\nremote vpn.example.com 1194\n"
        )
        assertNull(server.error())
    }

    @Test
    fun openVpnProfileMustContainRemote() {
        val server = Server(
            name = "OpenVPN",
            protocol = "OpenVPN",
            tunnelType = "OpenVPN",
            host = "vpn.example.com",
            port = "1194",
            config = "client\ndev tun\n"
        )
        assertNotNull(server.error())
    }

    @Test
    fun stoppedStates() {
        assertTrue(State.FAILED.stopped)
        assertFalse(State.CONNECTING.stopped)
    }
}
