package works.usual.pulse

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ServerUrlPolicyTest {
    @Test
    fun httpsPublicHostIsAllowed() {
        val decision = ServerUrlPolicy.evaluate("https://analytics.example.com")
        assertEquals("https://analytics.example.com", decision.normalizedUrl)
        assertFalse(decision.cleartextLocal)
        assertNull(decision.warning)
    }

    @Test
    fun bareHostDefaultsToHttps() {
        val decision = ServerUrlPolicy.evaluate("analytics.example.com")
        assertEquals("https://analytics.example.com", decision.normalizedUrl)
    }

    @Test
    fun publicHttpIsRejected() {
        try {
            ServerUrlPolicy.evaluate("http://analytics.example.com")
            throw AssertionError("expected public HTTP to be rejected")
        } catch (e: PulseApiException) {
            assertEquals(ServerUrlPolicy.PUBLIC_HTTP_MESSAGE, e.message)
        }
    }

    @Test
    fun localhostHttpIsAllowedWithWarning() {
        val decision = ServerUrlPolicy.evaluate("http://localhost:3000")
        assertTrue(decision.cleartextLocal)
        assertNotNull(decision.warning)
    }

    @Test
    fun lanHttpIsAllowed() {
        assertTrue(ServerUrlPolicy.evaluate("http://192.168.1.20:3000").cleartextLocal)
        assertTrue(ServerUrlPolicy.evaluate("http://10.0.0.8:3000").cleartextLocal)
        assertTrue(ServerUrlPolicy.evaluate("http://172.16.4.2:3000").cleartextLocal)
        assertTrue(ServerUrlPolicy.evaluate("http://pulse.local:3000").cleartextLocal)
        assertTrue(ServerUrlPolicy.evaluate("http://100.64.1.9:3000").cleartextLocal)
    }

    @Test
    fun publicIpHttpIsRejected() {
        try {
            ServerUrlPolicy.evaluate("http://8.8.8.8")
            throw AssertionError("expected public IP HTTP to be rejected")
        } catch (e: PulseApiException) {
            assertEquals(ServerUrlPolicy.PUBLIC_HTTP_MESSAGE, e.message)
        }
    }

    @Test
    fun publicIpv4AliasesAreRejected() {
        for (alias in listOf("http://134744072", "http://0x08080808", "http://8.8.2056")) {
            try {
                ServerUrlPolicy.evaluate(alias)
                throw AssertionError("expected $alias to be rejected")
            } catch (e: PulseApiException) {
                assertEquals(ServerUrlPolicy.PUBLIC_HTTP_MESSAGE, e.message)
            }
        }
    }

    @Test
    fun privateIpv4AliasesAreAllowed() {
        assertTrue(ServerUrlPolicy.evaluate("http://2130706433").cleartextLocal) // 127.0.0.1
        assertTrue(ServerUrlPolicy.evaluate("http://127.1").cleartextLocal)
    }

    @Test
    fun navigationIsLockedToConfiguredOrigin() {
        assertTrue(
            ServerUrlPolicy.isAllowedNavigation(
                "https://analytics.example.com",
                "https://analytics.example.com/websites/abc",
            )
        )
        assertFalse(
            ServerUrlPolicy.isAllowedNavigation(
                "https://analytics.example.com",
                "https://evil.example/phish",
            )
        )
        assertFalse(
            ServerUrlPolicy.isAllowedNavigation(
                "https://analytics.example.com",
                "http://analytics.example.com/websites/abc",
            )
        )
    }
}
