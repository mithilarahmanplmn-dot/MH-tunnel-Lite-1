package com.mh.tunnellite

import org.junit.Assert.*
import org.junit.Test

class ValidationTest {
    private val ssh = Server(name = "a", protocol = "SSH", host = "example.com", port = "22")

    @Test fun validServer() = assertNull(ssh.error())

    @Test fun invalidFields() {
        assertNotNull(ssh.copy(name = "").error())
        assertNotNull(ssh.copy(host = "").error())
        assertNotNull(ssh.copy(port = "70000").error())
    }

    @Test fun stoppedStates() {
        assertTrue(State.FAILED.stopped)
        assertFalse(State.CONNECTING.stopped)
    }
}
