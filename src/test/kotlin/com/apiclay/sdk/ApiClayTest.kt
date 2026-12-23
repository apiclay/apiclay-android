package com.apiclay.sdk

import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.test.runTest
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.concurrent.atomic.AtomicInteger

class ApiClayTest {
    private class FakeTransport(
        private val handler: (String, String, Map<String, String>, String?) -> HttpResponseData,
    ) : ApiClayHttpTransport {
        override fun execute(
            method: String,
            url: String,
            headers: Map<String, String>,
            body: ByteArray?,
            connectTimeoutMs: Int,
            readTimeoutMs: Int,
        ): HttpResponseData = handler(method, url, headers, body?.toString(Charsets.UTF_8))
    }

    @Test
    fun validationRejectsBadAppIdHttpBaseUrlAndTraversalRoutes() = runTest {
        val client = ApiClayClient(FakeTransport { _, _, _, _ -> HttpResponseData(200, "{}", emptyMap()) })
        assertThrows<IllegalArgumentException> { client.start(appId = "bad_123") }
        assertThrows<IllegalArgumentException> { client.start(appId = "app_\"injected") }
        assertThrows<IllegalArgumentException> { client.start(appId = "app_ok1", baseUrl = "http://api.apiclay.com") }
        assertThrows<IllegalArgumentException> { client.start(appId = "app_ok1", baseUrl = "https://u:p@api.apiclay.com") }

        client.start(appId = "app_ok1", baseUrl = "https://api.apiclay.com")
        assertThrowsSuspend<IllegalArgumentException> { client.call("../v1/client-apps/swap") }
        assertThrowsSuspend<IllegalArgumentException> { client.call("vendor/%2e%2e/secret") }
        assertThrowsSuspend<IllegalArgumentException> { client.call("vendor/route?x=1") }
    }

    @Test
    fun singleflightAndAttestationFlowAndErrorStreamHandling() = runTest {
        val nowSec = 1_800_000_000L
        val regCount = AtomicInteger(0)
        val swapCount = AtomicInteger(0)

        val transport = FakeTransport { method, url, headers, body ->
            when {
                url.endsWith("/v1/client-apps/nonce") ->
                    HttpResponseData(200, """{"nonce":"n_123","expires_in":300}""", emptyMap())
                url.endsWith("/v1/client-apps/device") -> {
                    val count = regCount.incrementAndGet()
                    val obj = JSONObject(body ?: "{}")
                    assertEquals("app_and_1", obj.getString("app_id"))
                    assertEquals("n_123", obj.getString("nonce"))
                    assertEquals("tok_n_123", obj.getJSONObject("attestation").getString("integrity_token"))
                    val exp = if (count == 1) nowSec + 3600 else nowSec + 7 * 86400
                    HttpResponseData(
                        200,
                        """{"pass":"pass_$count","device_id":"dev_1","expires_at":$exp,"per_second_limit":50}""",
                        emptyMap(),
                    )
                }
                url.endsWith("/v1/client-apps/swap") -> {
                    swapCount.incrementAndGet()
                    HttpResponseData(
                        200,
                        """{"pass":"swapped_1","device_id":"dev_1","expires_at":${nowSec + 7 * 86400},"per_second_limit":50}""",
                        emptyMap(),
                    )
                }
                headers["Authorization"] == "Bearer swapped_1" ->
                    HttpResponseData(403, """{"code":"AUTH_FAILED","message":"Key rotated"}""", emptyMap())
                method == "POST" ->
                    HttpResponseData(200, """{"echo":$body,"ver":"${headers["X-ApiClay-App-Version"]}"}""", emptyMap())
                else ->
                    HttpResponseData(200, """{"auth":"${headers["Authorization"]}"}""", emptyMap())
            }
        }

        val client = ApiClayClient(transport = transport, clockMs = { nowSec * 1000L }).start(
            appId = "app_and_1",
            appVersion = "2.1.0",
            attestationProvider = PlayIntegrityAttestationProvider { challenge -> "tok_$challenge" },
        )

        val parallel = (1..5).map { async { client.call("vendor/items", mapOf("i" to it)) } }.awaitAll()
        assertEquals(5, parallel.size)
        assertEquals(1, regCount.get())

        // Trigger proactive swap (expires in 1h < 24h) -> swapped_1 hits 403 AUTH_FAILED -> re-registers pass_2!
        val recovered = client.call("vendor/items", mapOf("q" to "ok"), method = "POST")
        assertTrue(swapCount.get() >= 1)
        assertEquals(2, regCount.get())
        assertTrue(recovered.contains("2.1.0"))
    }

    @Test
    fun retryAfterAnd402MaskingAndBodyLimit() = runTest {
        val nowMs = 1_800_000_000_000L
        assertEquals(15, ApiClayClient.parseRetryAfter("15", nowMs))
        assertEquals(0, ApiClayClient.parseRetryAfter("invalid", nowMs))

        val client = ApiClayClient(
            transport = FakeTransport { _, url, _, _ ->
                if (url.endsWith("/device")) {
                    HttpResponseData(200, """{"pass":"p1","device_id":"d","expires_at":1900000000,"per_second_limit":50}""", emptyMap())
                } else {
                    HttpResponseData(402, """{"code":"INSUFFICIENT_BALANCE","message":"owner broke"}""", emptyMap())
                }
            },
            clockMs = { nowMs },
        ).start(appId = "app_402")

        try {
            client.call("vendor/x")
            fail("expected 402 exception")
        } catch (e: ApiClayException) {
            assertEquals("INSUFFICIENT_BALANCE", e.code)
            assertEquals("Service temporarily unavailable", e.message)
            assertEquals(402, e.status)
        }

        try {
            client.call("vendor/big", body = "a".repeat(260 * 1024), method = "POST")
            fail("expected BODY_TOO_LARGE")
        } catch (e: ApiClayException) {
            assertEquals("BODY_TOO_LARGE", e.code)
            assertEquals(413, e.status)
        }
    }

    @Test
    fun swapTransientErrorsKeepPassWithGrowingBackoffAndOnlyDeadPassOrExpiryReregisters() = runTest {
        var nowMs = 1_800_000_000_000L
        val regCount = AtomicInteger(0)
        val swapCount = AtomicInteger(0)
        var swapMode = "429"

        val transport = FakeTransport { _, url, headers, _ ->
            val nowSec = nowMs / 1000L
            when {
                url.endsWith("/v1/client-apps/device") -> {
                    val n = regCount.incrementAndGet()
                    HttpResponseData(
                        200,
                        """{"pass":"and_keep_$n","device_id":"dev_and_$n","expires_at":${nowSec + 12 * 3600},"per_second_limit":50}""",
                        emptyMap(),
                    )
                }
                url.endsWith("/v1/client-apps/swap") -> {
                    swapCount.incrementAndGet()
                    when (swapMode) {
                        "429" -> HttpResponseData(
                            429,
                            """{"code":"TRY_LATER","action":"keep_pass","keep_pass":true,"retry_after":60}""",
                            mapOf("retry-after" to "60"),
                        )
                        "503" -> HttpResponseData(
                            503,
                            """{"code":"TRY_LATER","action":"keep_pass","keep_pass":true,"retry_after":10}""",
                            mapOf("retry-after" to "10"),
                        )
                        "network" -> throw ApiClayException("NETWORK_ERROR", "offline", 0)
                        "blocked" -> HttpResponseData(403, """{"code":"BLOCKED","message":"Blocked"}""", emptyMap())
                        "dead" -> HttpResponseData(403, """{"code":"PASS_INVALID","message":"Invalid or expired pass"}""", emptyMap())
                        else -> HttpResponseData(
                            200,
                            """{"pass":"and_swapped_ok","device_id":"dev_and_1","expires_at":${nowSec + 12 * 3600},"per_second_limit":50}""",
                            emptyMap(),
                        )
                    }
                }
                else -> HttpResponseData(200, """{"auth":"${headers["Authorization"]}"}""", emptyMap())
            }
        }

        val client = ApiClayClient(
            transport = transport,
            clockMs = { nowMs },
            randomUnit = { 0.0 },
        ).start(appId = "app_and_swap_keep", attestationMode = AttestationMode.OFF)

        assertTrue(client.call("vendor/items").contains("Bearer and_keep_1"))
        assertEquals(1, regCount.get())

        // 1. 429 TRY_LATER + Retry-After: 60 -> keeps pass, zero re-registrations.
        assertTrue(client.call("vendor/items").contains("Bearer and_keep_1"))
        assertEquals(1, swapCount.get())
        assertEquals(1, regCount.get())

        // Inside 60s cooldown -> does not hit /swap.
        nowMs += 59_000L
        assertTrue(client.call("vendor/items").contains("Bearer and_keep_1"))
        assertEquals(1, swapCount.get())

        // At 60s -> hits 429 again -> backoff grows to 120s.
        nowMs += 1_000L
        assertTrue(client.call("vendor/items").contains("Bearer and_keep_1"))
        assertEquals(2, swapCount.get())
        assertEquals(1, regCount.get())

        nowMs += 119_000L
        assertTrue(client.call("vendor/items").contains("Bearer and_keep_1"))
        assertEquals(2, swapCount.get())

        // At +120s -> 503 TRY_LATER -> keeps pass (failure #3 -> 40s backoff).
        swapMode = "503"
        nowMs += 1_000L
        assertTrue(client.call("vendor/items").contains("Bearer and_keep_1"))
        assertEquals(3, swapCount.get())
        assertEquals(1, regCount.get())

        // At +40s -> network error -> keeps pass (failure #4 -> 80s backoff).
        swapMode = "network"
        nowMs += 40_000L
        assertTrue(client.call("vendor/items").contains("Bearer and_keep_1"))
        assertEquals(4, swapCount.get())
        assertEquals(1, regCount.get())

        // At +80s -> swap recovers -> 200 OK swapped pass with same device.
        swapMode = "ok"
        nowMs += 80_000L
        assertTrue(client.call("vendor/items").contains("Bearer and_swapped_ok"))
        assertEquals(5, swapCount.get())
        assertEquals(1, regCount.get())

        // 2. Fatal 403 BLOCKED throws without clearing pass or re-registering.
        swapMode = "blocked"
        try {
            client.call("vendor/items")
            fail("expected BLOCKED")
        } catch (e: ApiClayException) {
            assertEquals("BLOCKED", e.code)
            assertEquals(403, e.status)
        }
        assertEquals(1, regCount.get())

        // 3. Explicit 403 PASS_INVALID clears pass and re-registers.
        swapMode = "dead"
        assertTrue(client.call("vendor/items").contains("Bearer and_keep_2"))
        assertEquals(2, regCount.get())

        // 4. Once kept pass really expires past 12h, re-registers cleanly.
        swapMode = "503"
        assertTrue(client.call("vendor/items").contains("Bearer and_keep_2"))
        assertEquals(2, regCount.get())
        nowMs += 13L * 3600L * 1000L
        assertTrue(client.call("vendor/items").contains("Bearer and_keep_3"))
        assertEquals(3, regCount.get())
    }

    private inline fun <reified T : Throwable> assertThrows(block: () -> Unit) {
        try {
            block()
            fail("Expected ${T::class.java.simpleName}")
        } catch (e: Throwable) {
            if (e !is T) throw e
        }
    }

    private suspend inline fun <reified T : Throwable> assertThrowsSuspend(block: suspend () -> Unit) {
        try {
            block()
            fail("Expected ${T::class.java.simpleName}")
        } catch (e: Throwable) {
            if (e !is T) throw e
        }
    }
}
