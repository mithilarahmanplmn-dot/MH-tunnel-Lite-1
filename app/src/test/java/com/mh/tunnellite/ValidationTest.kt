package com.mh.tunnellite

import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], manifest = Config.NONE)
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


    private fun assertInvalidXray(config: String) {
        assertFalse(
            "Configuration should be rejected",
            runCatching { validateXrayProfile(config) }.isSuccess
        )
    }

    @Test
    fun validVmessXrayProfile() {
        validateXrayProfile(
            """{"protocol":"vmess","streamSettings":{"network":"tcp","security":"none"},"settings":{"vnext":[{"address":"vpn.example.com","port":443,"users":[{"id":"test-user"}]}]}}"""
        )
    }

    @Test
    fun validVlessXrayProfile() {
        validateXrayProfile(
            """{"protocol":"vless","streamSettings":{"network":"tcp","security":"none"},"settings":{"vnext":[{"address":"vpn.example.com","port":443,"users":[{"id":"test-user"}]}]}}"""
        )
    }

    @Test
    fun validTrojanXrayProfile() {
        validateXrayProfile(
            """{"protocol":"trojan","streamSettings":{"network":"tcp","security":"none"},"settings":{"servers":[{"address":"vpn.example.com","port":443,"password":"test-password"}]}}"""
        )
    }

    @Test
    fun validShadowsocksXrayProfile() {
        validateXrayProfile(
            """{"protocol":"shadowsocks","streamSettings":{"network":"tcp","security":"none"},"settings":{"servers":[{"address":"vpn.example.com","port":8388,"method":"aes-128-gcm","password":"test-password"}]}}"""
        )
    }

    @Test
    fun rejectEmptyXrayProfile() {
        assertInvalidXray("")
        assertInvalidXray("   ")
    }

    @Test
    fun rejectInvalidXrayHost() {
        assertInvalidXray(
            """{"protocol":"trojan","streamSettings":{"network":"tcp","security":"none"},"settings":{"servers":[{"address":"bad host","port":443,"password":"test"}]}}"""
        )
    }

    @Test
    fun rejectInvalidXrayPort() {
        assertInvalidXray(
            """{"protocol":"trojan","streamSettings":{"network":"tcp","security":"none"},"settings":{"servers":[{"address":"vpn.example.com","port":70000,"password":"test"}]}}"""
        )
    }

    @Test
    fun rejectMissingTrojanPassword() {
        assertInvalidXray(
            """{"protocol":"trojan","streamSettings":{"network":"tcp","security":"none"},"settings":{"servers":[{"address":"vpn.example.com","port":443,"password":""}]}}"""
        )
    }

    @Test
    fun rejectMissingVlessUserId() {
        assertInvalidXray(
            """{"protocol":"vless","streamSettings":{"network":"tcp","security":"none"},"settings":{"vnext":[{"address":"vpn.example.com","port":443,"users":[{"id":""}]}]}}"""
        )
    }

    @Test
    fun rejectUnsupportedXrayProtocol() {
        assertInvalidXray(
            """{"protocol":"unknown","settings":{}}"""
        )
    }



    @Test
    fun validVlessTlsWebSocketProfile() {
        validateXrayProfile(
            """{
                "protocol":"vless",
                "streamSettings":{
                    "network":"ws",
                    "security":"tls",
                    "tlsSettings":{
                        "serverName":"vpn.example.com",
                        "alpn":["h2","http/1.1"]
                    },
                    "wsSettings":{
                        "path":"/tunnel",
                        "headers":{"Host":"vpn.example.com"}
                    }
                },
                "settings":{
                    "vnext":[{
                        "address":"vpn.example.com",
                        "port":443,
                        "users":[{
                            "id":"test-user",
                            "encryption":"none"
                        }]
                    }]
                }
            }"""
        )
    }

    @Test
    fun validVlessRealityGrpcProfile() {
        validateXrayProfile(
            """{
                "protocol":"vless",
                "streamSettings":{
                    "network":"grpc",
                    "security":"reality",
                    "realitySettings":{
                        "serverName":"vpn.example.com",
                        "publicKey":"test-public-key",
                        "shortId":"12345678",
                        "fingerprint":"chrome",
                        "spiderX":"/"
                    },
                    "grpcSettings":{
                        "serviceName":"tunnel"
                    }
                },
                "settings":{
                    "vnext":[{
                        "address":"vpn.example.com",
                        "port":443,
                        "users":[{
                            "id":"test-user",
                            "encryption":"none"
                        }]
                    }]
                }
            }"""
        )
    }

    @Test
    fun validVmessTlsTcpProfile() {
        validateXrayProfile(
            """{
                "protocol":"vmess",
                "streamSettings":{
                    "network":"tcp",
                    "security":"tls",
                    "tlsSettings":{
                        "serverName":"vpn.example.com"
                    }
                },
                "settings":{
                    "vnext":[{
                        "address":"vpn.example.com",
                        "port":443,
                        "users":[{
                            "id":"test-user",
                            "alterId":0,
                            "security":"auto"
                        }]
                    }]
                }
            }"""
        )
    }

    @Test
    fun validTrojanGrpcTlsProfile() {
        validateXrayProfile(
            """{
                "protocol":"trojan",
                "streamSettings":{
                    "network":"grpc",
                    "security":"tls",
                    "tlsSettings":{
                        "serverName":"vpn.example.com"
                    },
                    "grpcSettings":{
                        "serviceName":"secure-tunnel"
                    }
                },
                "settings":{
                    "servers":[{
                        "address":"vpn.example.com",
                        "port":443,
                        "password":"test-password"
                    }]
                }
            }"""
        )
    }

    @Test
    fun validShadowsocksProfileWithTcp() {
        validateXrayProfile(
            """{
                "protocol":"shadowsocks",
                "streamSettings":{
                    "network":"tcp",
                    "security":"none"
                },
                "settings":{
                    "servers":[{
                        "address":"vpn.example.com",
                        "port":8388,
                        "method":"aes-128-gcm",
                        "password":"test-password"
                    }]
                }
            }"""
        )
    }

    @Test
    fun rejectMissingRealitySettings() {
        assertInvalidXray(
            """{
                "protocol":"vless",
                "streamSettings":{
                    "network":"tcp",
                    "security":"reality"
                },
                "settings":{
                    "vnext":[{
                        "address":"vpn.example.com",
                        "port":443,
                        "users":[{
                            "id":"test-user",
                            "encryption":"none"
                        }]
                    }]
                }
            }"""
        )
    }

    @Test
    fun rejectMissingRealityPublicKey() {
        assertInvalidXray(
            """{
                "protocol":"vless",
                "streamSettings":{
                    "network":"tcp",
                    "security":"reality",
                    "realitySettings":{
                        "serverName":"vpn.example.com"
                    }
                },
                "settings":{
                    "vnext":[{
                        "address":"vpn.example.com",
                        "port":443,
                        "users":[{
                            "id":"test-user",
                            "encryption":"none"
                        }]
                    }]
                }
            }"""
        )
    }

    @Test
    fun rejectUnsupportedTransport() {
        assertInvalidXray(
            """{
                "protocol":"vless",
                "streamSettings":{
                    "network":"unsupported-network",
                    "security":"none"
                },
                "settings":{
                    "vnext":[{
                        "address":"vpn.example.com",
                        "port":443,
                        "users":[{
                            "id":"test-user",
                            "encryption":"none"
                        }]
                    }]
                }
            }"""
        )
    }

    @Test
    fun rejectUnsupportedSecurityMode() {
        assertInvalidXray(
            """{
                "protocol":"vless",
                "streamSettings":{
                    "network":"tcp",
                    "security":"unknown-security"
                },
                "settings":{
                    "vnext":[{
                        "address":"vpn.example.com",
                        "port":443,
                        "users":[{
                            "id":"test-user",
                            "encryption":"none"
                        }]
                    }]
                }
            }"""
        )
    }

    @Test
    fun rejectEmptyVlessServerList() {
        assertInvalidXray(
            """{
                "protocol":"vless",
                "streamSettings":{
                    "network":"tcp",
                    "security":"none"
                },
                "settings":{
                    "vnext":[]
                }
            }"""
        )
    }

    @Test
    fun rejectEmptyTrojanServerList() {
        assertInvalidXray(
            """{
                "protocol":"trojan",
                "streamSettings":{
                    "network":"tcp",
                    "security":"none"
                },
                "settings":{
                    "servers":[]
                }
            }"""
        )
    }

    @Test
    fun rejectMissingVmessUserList() {
        assertInvalidXray(
            """{
                "protocol":"vmess",
                "streamSettings":{
                    "network":"tcp",
                    "security":"none"
                },
                "settings":{
                    "vnext":[{
                        "address":"vpn.example.com",
                        "port":443,
                        "users":[]
                    }]
                }
            }"""
        )
    }

    @Test
    fun rejectMissingVlessEncryptionValue() {
        assertInvalidXray(
            """{
                "protocol":"vless",
                "streamSettings":{
                    "network":"tcp",
                    "security":"none"
                },
                "settings":{
                    "vnext":[{
                        "address":"vpn.example.com",
                        "port":443,
                        "users":[{
                            "id":"test-user",
                            "encryption":""
                        }]
                    }]
                }
            }"""
        )
    }


    @Test
    fun rejectMissingVmessUserId() {
        assertInvalidXray(
            """{
                "protocol":"vmess",
                "streamSettings":{"network":"tcp","security":"none"},
                "settings":{"vnext":[{
                    "address":"vpn.example.com",
                    "port":443,
                    "users":[{"id":""}]
                }]}
            }"""
        )
    }

    @Test
    fun rejectMissingVlessServerAddress() {
        assertInvalidXray(
            """{
                "protocol":"vless",
                "streamSettings":{"network":"tcp","security":"none"},
                "settings":{"vnext":[{
                    "address":"",
                    "port":443,
                    "users":[{"id":"test-user","encryption":"none"}]
                }]}
            }"""
        )
    }

    @Test
    fun rejectMissingTrojanServerAddress() {
        assertInvalidXray(
            """{
                "protocol":"trojan",
                "streamSettings":{"network":"tcp","security":"tls"},
                "settings":{"servers":[{
                    "address":"",
                    "port":443,
                    "password":"test-password"
                }]}
            }"""
        )
    }

    @Test
    fun rejectMissingShadowsocksMethod() {
        assertInvalidXray(
            """{
                "protocol":"shadowsocks",
                "streamSettings":{"network":"tcp","security":"none"},
                "settings":{"servers":[{
                    "address":"vpn.example.com",
                    "port":8388,
                    "method":"",
                    "password":"test-password"
                }]}
            }"""
        )
    }

    @Test
    fun rejectMissingShadowsocksPassword() {
        assertInvalidXray(
            """{
                "protocol":"shadowsocks",
                "streamSettings":{"network":"tcp","security":"none"},
                "settings":{"servers":[{
                    "address":"vpn.example.com",
                    "port":8388,
                    "method":"aes-128-gcm",
                    "password":""
                }]}
            }"""
        )
    }

    @Test
    fun rejectRealityWithoutServerName() {
        assertInvalidXray(
            """{
                "protocol":"vless",
                "streamSettings":{
                    "network":"tcp",
                    "security":"reality",
                    "realitySettings":{"publicKey":"test-public-key"}
                },
                "settings":{"vnext":[{
                    "address":"vpn.example.com",
                    "port":443,
                    "users":[{"id":"test-user","encryption":"none"}]
                }]}
            }"""
        )
    }

    @Test
    fun rejectRealityForVmess() {
        assertInvalidXray(
            """{
                "protocol":"vmess",
                "streamSettings":{
                    "network":"tcp",
                    "security":"reality",
                    "realitySettings":{
                        "serverName":"vpn.example.com",
                        "publicKey":"test-public-key"
                    }
                },
                "settings":{"vnext":[{
                    "address":"vpn.example.com",
                    "port":443,
                    "users":[{"id":"test-user"}]
                }]}
            }"""
        )
    }

    @Test
    fun rejectTlsWithoutServerName() {
        assertInvalidXray(
            """{
                "protocol":"vless",
                "streamSettings":{
                    "network":"tcp",
                    "security":"tls",
                    "tlsSettings":{"serverName":""}
                },
                "settings":{"vnext":[{
                    "address":"vpn.example.com",
                    "port":443,
                    "users":[{"id":"test-user","encryption":"none"}]
                }]}
            }"""
        )
    }

    @Test
    fun validShadowsocksSip002ShareLink() {
        validateXrayProfile(
            "ss://YWVzLTEyOC1nY206dGVzdC1wYXNzd29yZA@test.example.com:8388"
        )
    }

    @Test
    fun validShadowsocksLegacyBase64ShareLink() {
        validateXrayProfile(
            "ss://YWVzLTEyOC1nY206dGVzdC1wYXNzd29yZEB0ZXN0LmV4YW1wbGUuY29tOjgzODg"
        )
    }

    @Test
    fun rejectShadowsocksInvalidShareLink() {
        assertInvalidXray("ss://invalid-link")
    }

    @Test
    fun rejectShadowsocksMissingPort() {
        assertInvalidXray(
            "ss://YWVzLTEyOC1nY206dGVzdC1wYXNzd29yZA@test.example.com"
        )
    }

    @Test
    fun rejectShadowsocksUnsupportedPlugin() {
        assertInvalidXray(
            "ss://YWVzLTEyOC1nY206dGVzdC1wYXNzd29yZA@test.example.com:8388?plugin=test"
        )
    }

    @Test
    fun rejectTlsWithoutTlsSettingsObject() {
        assertInvalidXray(
            """{
                "protocol":"vless",
                "streamSettings":{
                    "network":"tcp",
                    "security":"tls"
                },
                "settings":{"vnext":[{
                    "address":"vpn.example.com",
                    "port":443,
                    "users":[{"id":"test-user","encryption":"none"}]
                }]}
            }"""
        )
    }

}
