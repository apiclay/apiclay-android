package com.apiclay.sdk

import android.content.Context
import android.os.Looper
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.net.URLEncoder
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.TimeZone
import kotlin.math.ceil
import kotlin.math.max
import kotlin.math.min
import kotlin.random.Random

/**
 * ApiClay Android SDK.
 *
 * Production hardening:
 *   - Instantiable [ApiClayClient] + singleton [ApiClay] facade.
 *   - Strict validation of public `appId`, HTTPS-only `baseUrl`, HTTP methods, headers, and anti-traversal `route`.
 *   - Proper JSON serialization/parsing via `org.json` (zero string interpolation or regex parsing).
 *   - Explicit connect/read timeouts, safe `errorStream` handling, and guaranteed stream/connection cleanup.
 *   - Suspend `Dispatchers.IO` execution (and main-thread guard on `callBlocking`) avoiding `NetworkOnMainThreadException`.
 *   - EncryptedSharedPreferences (Android Keystore AES-256-GCM) pass storage + thread-safe in-memory cache.
 *   - Singleflight auth coalescing, 24h pre-expiry `/v1/client-apps/swap` with server `Date` clock-skew adjustment.
 *   - Full `/v1/client-apps/nonce` + Google Play Integrity attestation hook + transparent `ATTESTATION_REQUIRED` / `AUTH_FAILED` recovery.
 *   - Non-blocking per-second departure pacing + 256 KiB request body guard.
 */
class ApiClayException(
    val code: String,
    override val message: String,
    val status: Int,
    val retryAfter: Int = 0,
) : RuntimeException(message)

data class PassRecord(
    val pass: String,
    val deviceId: String,
    val expiresAt: Long,
    val perSecondLimit: Int,
    val attested: Boolean,
)

interface ApiClayPassStore {
    fun load(key: String): PassRecord?
    fun save(key: String, record: PassRecord)
    fun clear(key: String)
}

class InMemoryPassStore : ApiClayPassStore {
    private val map = mutableMapOf<String, PassRecord>()

    @Synchronized
    override fun load(key: String): PassRecord? = map[key]

    @Synchronized
    override fun save(key: String, record: PassRecord) {
        map[key] = record
    }

    @Synchronized
    override fun clear(key: String) {
        map.remove(key)
    }
}

class EncryptedPrefsPassStore(context: Context, fileName: String = "apiclay_sdk_secure_prefs") : ApiClayPassStore {
    private val prefs by lazy {
        val appCtx = context.applicationContext
        val masterKey = MasterKey.Builder(appCtx)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
        EncryptedSharedPreferences.create(
            appCtx,
            fileName,
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
        )
    }

    override fun load(key: String): PassRecord? {
        val raw = runCatching { prefs.getString(key, null) }.getOrNull() ?: return null
        return runCatching {
            val obj = JSONObject(raw)
            val pass = obj.optString("pass", "")
            val expiresAt = obj.optLong("expires_at", 0L)
            if (pass.isEmpty() || expiresAt <= 0L) return null
            PassRecord(
                pass = pass,
                deviceId = obj.optString("device_id", ""),
                expiresAt = expiresAt,
                perSecondLimit = max(1, obj.optInt("per_second_limit", 2)),
                attested = obj.optBoolean("attested", false),
            )
        }.getOrNull()
    }

    override fun save(key: String, record: PassRecord) {
        val obj = JSONObject()
            .put("pass", record.pass)
            .put("device_id", record.deviceId)
            .put("expires_at", record.expiresAt)
            .put("per_second_limit", record.perSecondLimit)
            .put("attested", record.attested)
        prefs.edit().putString(key, obj.toString()).apply()
    }

    override fun clear(key: String) {
        prefs.edit().remove(key).apply()
    }
}

interface ApiClayAttestationProvider {
    suspend fun attestRegistration(nonce: String, appId: String): Map<String, Any>
    suspend fun attestSwap(nonce: String, appId: String, deviceId: String): Map<String, Any> =
        attestRegistration(nonce, appId)
    suspend fun resetKey() {}
}

/**
 * Helper binding Android Play Integrity (Classic `nonce` or Standard `requestHash`) to ApiClay's
 * `/v1/client-apps/device` & `/v1/client-apps/swap` contract (`{"integrity_token": "..."}`).
 *
 * Pass a [tokenSupplier] that invokes Play Integrity's `IntegrityManager` / `StandardIntegrityManager`
 * with the provided challenge (either raw `nonce` or `sha256Base64Url(nonce)`).
 */
class PlayIntegrityAttestationProvider(
    private val hashNonceForStandardApi: Boolean = false,
    private val tokenSupplier: suspend (challenge: String) -> String,
) : ApiClayAttestationProvider {
    override suspend fun attestRegistration(nonce: String, appId: String): Map<String, Any> {
        val challenge = if (hashNonceForStandardApi) sha256Base64Url(nonce) else nonce
        val token = tokenSupplier(challenge).trim()
        if (token.isEmpty()) {
            throw ApiClayException("ATTESTATION_FAILED", "Play Integrity returned an empty integrity token", 403)
        }
        return mapOf("integrity_token" to token)
    }

    companion object {
        fun sha256Base64Url(input: String): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
            return encodeBase64UrlNoPad(digest)
        }

        private fun encodeBase64UrlNoPad(bytes: ByteArray): String {
            val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
            val out = StringBuilder((bytes.size * 4 + 2) / 3)
            var i = 0
            while (i < bytes.size) {
                val b0 = bytes[i].toInt() and 0xFF
                val b1 = if (i + 1 < bytes.size) bytes[i + 1].toInt() and 0xFF else 0
                val b2 = if (i + 2 < bytes.size) bytes[i + 2].toInt() and 0xFF else 0
                out.append(alphabet[(b0 ushr 2) and 0x3F])
                out.append(alphabet[((b0 shl 4) or (b1 ushr 4)) and 0x3F])
                if (i + 1 < bytes.size) out.append(alphabet[((b1 shl 2) or (b2 ushr 6)) and 0x3F])
                if (i + 2 < bytes.size) out.append(alphabet[b2 and 0x3F])
                i += 3
            }
            return out.toString()
        }
    }
}

data class HttpResponseData(
    val status: Int,
    val body: String,
    val headers: Map<String, String>,
)

interface ApiClayHttpTransport {
    fun execute(
        method: String,
        url: String,
        headers: Map<String, String>,
        body: ByteArray?,
        connectTimeoutMs: Int,
        readTimeoutMs: Int,
    ): HttpResponseData
}

internal object UrlConnectionTransport : ApiClayHttpTransport {
    override fun execute(
        method: String,
        url: String,
        headers: Map<String, String>,
        body: ByteArray?,
        connectTimeoutMs: Int,
        readTimeoutMs: Int,
    ): HttpResponseData {
        val conn = (URL(url).openConnection() as? HttpURLConnection)
            ?: throw ApiClayException("INVALID_CONFIG", "Only HTTP(S) connections are supported", 0)
        try {
            conn.requestMethod = method
            conn.connectTimeout = connectTimeoutMs
            conn.readTimeout = readTimeoutMs
            conn.useCaches = false
            conn.instanceFollowRedirects = false
            for ((k, v) in headers) {
                conn.setRequestProperty(k, v)
            }
            if (body != null) {
                conn.doOutput = true
                conn.outputStream.use { it.write(body) }
            }
            val status = conn.responseCode
            val stream = if (status in 200..299) conn.inputStream else conn.errorStream
            val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: ""
            val respHeaders = mutableMapOf<String, String>()
            for ((k, values) in conn.headerFields) {
                if (k != null && !values.isNullOrEmpty()) {
                    respHeaders[k.lowercase(Locale.US)] = values.first()
                }
            }
            return HttpResponseData(status = status, body = text, headers = respHeaders)
        } catch (e: ApiClayException) {
            throw e
        } catch (e: IOException) {
            throw ApiClayException("NETWORK_ERROR", e.message ?: "Network request failed", 0)
        } finally {
            conn.disconnect()
        }
    }
}

enum class AttestationMode { AUTO, REQUIRED, OFF }

class ApiClayClient(
    private val transport: ApiClayHttpTransport = UrlConnectionTransport,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val randomUnit: () -> Double = { Random.nextDouble() },
) {
    @Volatile private var appId: String = ""
    @Volatile private var baseUrl: String = DEFAULT_BASE_URL
    @Volatile private var appVersion: String = ""
    @Volatile private var connectTimeoutMs: Int = DEFAULT_CONNECT_TIMEOUT_MS
    @Volatile private var readTimeoutMs: Int = DEFAULT_READ_TIMEOUT_MS
    @Volatile private var maxRetries: Int = 1
    @Volatile private var passStore: ApiClayPassStore = InMemoryPassStore()
    @Volatile private var attestationProvider: ApiClayAttestationProvider? = null
    @Volatile private var attestationMode: AttestationMode = AttestationMode.AUTO
    @Volatile private var memPass: PassRecord? = null
    @Volatile private var perSecondLimit: Int = 2
    @Volatile private var serverClockOffsetSec: Long = 0L
    @Volatile private var swapFailureCount: Int = 0
    @Volatile private var swapNextRetryAtMs: Long = 0L

    private val authMutex = Mutex()
    private val paceMutex = Mutex()
    private var nextSlotAtMs: Long = 0L

    fun start(
        appId: String,
        baseUrl: String = DEFAULT_BASE_URL,
        appVersion: String = "",
        context: Context? = null,
        passStore: ApiClayPassStore? = null,
        attestationProvider: ApiClayAttestationProvider? = null,
        attestationMode: AttestationMode = AttestationMode.AUTO,
        connectTimeoutMs: Int = DEFAULT_CONNECT_TIMEOUT_MS,
        readTimeoutMs: Int = DEFAULT_READ_TIMEOUT_MS,
        maxRetries: Int = 1,
        allowInsecureHttp: Boolean = false,
    ): ApiClayClient {
        val cleanAppId = validateAppId(appId)
        val cleanBaseUrl = validateBaseUrl(baseUrl, allowInsecureHttp)
        val cleanVersion = validateAppVersion(appVersion)
        require(connectTimeoutMs > 0) { "connectTimeoutMs must be positive" }
        require(readTimeoutMs > 0) { "readTimeoutMs must be positive" }
        require(maxRetries in 0..5) { "maxRetries must be between 0 and 5" }

        val identityChanged = this.appId != cleanAppId || this.baseUrl != cleanBaseUrl
        this.appId = cleanAppId
        this.baseUrl = cleanBaseUrl
        this.appVersion = cleanVersion
        this.connectTimeoutMs = connectTimeoutMs
        this.readTimeoutMs = readTimeoutMs
        this.maxRetries = maxRetries
        this.attestationProvider = attestationProvider
        this.attestationMode = attestationMode
        this.passStore = when {
            passStore != null -> passStore
            context != null -> EncryptedPrefsPassStore(context)
            else -> InMemoryPassStore()
        }
        if (identityChanged) {
            this.memPass = null
            this.perSecondLimit = 2
            this.serverClockOffsetSec = 0L
            this.swapFailureCount = 0
            this.swapNextRetryAtMs = 0L
            this.nextSlotAtMs = 0L
        }
        return this
    }

    private fun storageKey(): String = "apiclay_pass_v1:$appId@$baseUrl"
    private fun nowServerSec(): Long = (clockMs() / 1000L) + serverClockOffsetSec

    private fun updateClockOffset(headers: Map<String, String>) {
        val rawDate = headers["date"] ?: return
        val parsedMs = parseHttpDateMs(rawDate) ?: return
        serverClockOffsetSec = (parsedMs / 1000L) - (clockMs() / 1000L)
    }

    private fun loadCachedPass(): PassRecord? {
        memPass?.let { return it }
        val loaded = passStore.load(storageKey())
        if (loaded != null) {
            memPass = loaded
            perSecondLimit = max(1, loaded.perSecondLimit)
        }
        return loaded
    }

    private fun saveCachedPass(record: PassRecord) {
        memPass = record
        swapFailureCount = 0
        swapNextRetryAtMs = 0L
        perSecondLimit = max(1, record.perSecondLimit)
        passStore.save(storageKey(), record)
    }

    private fun clearCachedPass() {
        memPass = null
        swapFailureCount = 0
        swapNextRetryAtMs = 0L
        passStore.clear(storageKey())
    }

    private fun recordSwapBackoffLocked(retryAfterSec: Int) {
        swapFailureCount += 1
        val serverWait = max(0, retryAfterSec).toLong()
        val baseSec = max(SWAP_BACKOFF_BASE_SEC, serverWait)
        val shift = min(swapFailureCount - 1, 10)
        val mult = 1L shl shift
        val expSec = if (baseSec > SWAP_BACKOFF_MAX_SEC / mult) SWAP_BACKOFF_MAX_SEC else min(SWAP_BACKOFF_MAX_SEC, baseSec * mult)
        val backoffSec = max(serverWait, expSec)
        val jitterCapMs = min(SWAP_BACKOFF_JITTER_CAP_MS, backoffSec * 250L)
        val jitterMs = if (jitterCapMs > 0L) (randomUnit().coerceIn(0.0, 1.0) * jitterCapMs).toLong() else 0L
        val nextRetry = clockMs() + backoffSec * 1000L + jitterMs
        if (nextRetry > swapNextRetryAtMs) {
            swapNextRetryAtMs = nextRetry
        }
    }

    private data class SwapOutcome(
        val record: PassRecord?,
        val requireAttestation: Boolean = false,
    )

    private suspend fun ensurePass(
        forceRegister: Boolean = false,
        requireAttestation: Boolean = false,
    ): PassRecord {
        val currentAppId = appId
        if (currentAppId.isEmpty()) {
            throw ApiClayException("NOT_CONFIGURED", "Call ApiClay.start(appId = ...) before ApiClay.call(...)", 0)
        }
        if (!forceRegister && !requireAttestation) {
            val cached = loadCachedPass()
            if (cached != null) {
                val now = nowServerSec()
                if (cached.expiresAt - now > SWAP_BEFORE_EXPIRY_SEC || (cached.expiresAt > now && clockMs() < swapNextRetryAtMs)) {
                    return cached
                }
            }
        }
        return authMutex.withLock {
            var needAttestation = requireAttestation
            if (!forceRegister) {
                val cached = loadCachedPass()
                if (cached != null) {
                    val now = nowServerSec()
                    val attOk = !needAttestation || cached.attested
                    if (attOk && cached.expiresAt - now > SWAP_BEFORE_EXPIRY_SEC) {
                        return@withLock cached
                    }
                    if (attOk && cached.expiresAt > now) {
                        if (clockMs() < swapNextRetryAtMs) {
                            return@withLock cached
                        }
                        val outcome = swapPassLocked(cached)
                        if (outcome.record != null) return@withLock outcome.record
                        if (outcome.requireAttestation) {
                            needAttestation = true
                        }
                    }
                }
            }
            registerDeviceLocked(needAttestation)
        }
    }

    private fun fetchNonceSync(): String {
        val payload = JSONObject().put("app_id", appId).toString().toByteArray(Charsets.UTF_8)
        val resp = transport.execute(
            method = "POST",
            url = "$baseUrl/v1/client-apps/nonce",
            headers = mapOf(
                "Content-Type" to "application/json",
                "X-ApiClay-App-Id" to appId,
            ),
            body = payload,
            connectTimeoutMs = connectTimeoutMs,
            readTimeoutMs = readTimeoutMs,
        )
        updateClockOffset(resp.headers)
        val json = parseJsonObjectOrNull(resp.body)
        if (resp.status !in 200..299) {
            throw buildApiError(resp, json, defaultCode = "AUTH_FAILED", defaultMessage = "Failed to issue nonce")
        }
        val nonce = json?.optString("nonce", "") ?: ""
        if (nonce.isEmpty()) {
            throw ApiClayException("AUTH_FAILED", "Server returned an invalid nonce", 502)
        }
        return nonce
    }

    private suspend fun attemptRegisterLocked(useAttest: Boolean): PassRecord {
        val provider = attestationProvider
        val payload = JSONObject().put("app_id", appId)
        if (useAttest) {
            val nonce = fetchNonceSync()
            val att = provider!!.attestRegistration(nonce, appId)
            payload.put("nonce", nonce)
            payload.put("attestation", mapToJsonObject(att))
        }
        val resp = transport.execute(
            method = "POST",
            url = "$baseUrl/v1/client-apps/device",
            headers = mapOf(
                "Content-Type" to "application/json",
                "X-ApiClay-App-Id" to appId,
            ),
            body = payload.toString().toByteArray(Charsets.UTF_8),
            connectTimeoutMs = connectTimeoutMs,
            readTimeoutMs = readTimeoutMs,
        )
        updateClockOffset(resp.headers)
        val json = parseJsonObjectOrNull(resp.body)
        if (resp.status !in 200..299) {
            throw buildApiError(resp, json, defaultCode = "AUTH_FAILED", defaultMessage = "Failed to register Android device")
        }
        val pass = json?.optString("pass", "") ?: ""
        if (pass.isEmpty()) {
            throw ApiClayException("AUTH_FAILED", "Server returned an invalid device pass", 502)
        }
        val expiresAt = json?.optLong("expires_at", 0L)?.takeIf { it > 0L }
            ?: (nowServerSec() + FALLBACK_PASS_TTL_SEC)
        val limit = max(1, json?.optInt("per_second_limit", 2) ?: 2)
        val record = PassRecord(
            pass = pass,
            deviceId = json?.optString("device_id", "") ?: "",
            expiresAt = expiresAt,
            perSecondLimit = limit,
            attested = useAttest,
        )
        saveCachedPass(record)
        return record
    }

    private suspend fun registerDeviceLocked(requireAttestation: Boolean): PassRecord {
        val provider = attestationProvider
        val wantAttest = attestationMode == AttestationMode.REQUIRED ||
            requireAttestation ||
            (attestationMode == AttestationMode.AUTO && provider != null)

        if (wantAttest && provider == null) {
            throw ApiClayException(
                "ATTESTATION_REQUIRED",
                "Phone check is enabled; configure attestationProvider in ApiClay.start(...)",
                403,
            )
        }

        return try {
            attemptRegisterLocked(wantAttest)
        } catch (err: ApiClayException) {
            if (err.status == 403 && (err.code == "ATTESTATION_REQUIRED" || err.code == "ATTESTATION_FAILED") && provider != null) {
                if (!wantAttest && attestationMode != AttestationMode.OFF) {
                    return attemptRegisterLocked(true)
                }
                if (wantAttest) {
                    provider.resetKey()
                    return attemptRegisterLocked(true)
                }
            }
            throw err
        }
    }

    private suspend fun swapPassLocked(current: PassRecord): SwapOutcome {
        val provider = attestationProvider
        val payload = JSONObject()
        val useAttest = current.attested && provider != null
        val resp = try {
            if (useAttest) {
                val nonce = fetchNonceSync()
                val att = provider!!.attestSwap(nonce, appId, current.deviceId)
                payload.put("nonce", nonce)
                payload.put("attestation", mapToJsonObject(att))
            }
            transport.execute(
                method = "POST",
                url = "$baseUrl/v1/client-apps/swap",
                headers = mapOf(
                    "Content-Type" to "application/json",
                    "Authorization" to "Bearer ${current.pass}",
                    "X-ApiClay-App-Id" to appId,
                ),
                body = payload.toString().toByteArray(Charsets.UTF_8),
                connectTimeoutMs = connectTimeoutMs,
                readTimeoutMs = readTimeoutMs,
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: ApiClayException) {
            if (isFatalSwapError(e.status, e.code)) {
                throw e
            }
            recordSwapBackoffLocked(e.retryAfter)
            return SwapOutcome(record = current)
        } catch (_: Exception) {
            recordSwapBackoffLocked(0)
            return SwapOutcome(record = current)
        }
        updateClockOffset(resp.headers)
        val json = parseJsonObjectOrNull(resp.body)
        if (resp.status !in 200..299) {
            val code = json?.optString("code", "") ?: ""
            if (isFatalSwapError(resp.status, code)) {
                throw buildApiError(resp, json, defaultCode = code, defaultMessage = "Client App access denied")
            }
            if (isDeadPassResponse(resp.status, code)) {
                clearCachedPass()
                return SwapOutcome(record = null, requireAttestation = code == "ATTESTATION_REQUIRED")
            }
            val retryAfter = max(
                parseRetryAfter(resp.headers["retry-after"], clockMs()),
                parseBodyRetryAfter(json),
            )
            recordSwapBackoffLocked(retryAfter)
            return SwapOutcome(record = current)
        }
        val pass = json?.optString("pass", "") ?: ""
        if (pass.isEmpty()) {
            recordSwapBackoffLocked(parseBodyRetryAfter(json))
            return SwapOutcome(record = current)
        }
        val expiresAt = json?.optLong("expires_at", 0L)?.takeIf { it > 0L }
            ?: (nowServerSec() + FALLBACK_PASS_TTL_SEC)
        val limit = max(1, json?.optInt("per_second_limit", perSecondLimit) ?: perSecondLimit)
        val record = PassRecord(
            pass = pass,
            deviceId = json?.optString("device_id", current.deviceId)?.ifEmpty { current.deviceId } ?: current.deviceId,
            expiresAt = expiresAt,
            perSecondLimit = limit,
            attested = useAttest || current.attested,
        )
        saveCachedPass(record)
        return SwapOutcome(record = record)
    }

    private suspend fun acquireSlot(cost: Int = 1) {
        val units = max(1, cost)
        val waitMs = paceMutex.withLock {
            val intervalMs = ceil((1000.0 * units) / max(1, perSecondLimit)).toLong()
            val now = clockMs()
            val wait = max(0L, nextSlotAtMs - now)
            nextSlotAtMs = max(now, nextSlotAtMs) + intervalMs
            wait
        }
        if (waitMs > 0L) delay(waitMs)
    }

    /**
     * Executes an authenticated Client App API request on [Dispatchers.IO].
     */
    suspend fun call(
        route: String,
        params: Map<String, Any?> = emptyMap(),
        method: String = "GET",
        headers: Map<String, String> = emptyMap(),
        body: String? = null,
        requestId: String? = null,
        readTimeoutMs: Int? = null,
        maxRetriesOverride: Int? = null,
    ): String = withContext(Dispatchers.IO) {
        val cleanRoute = validateRoute(route)
        val cleanMethod = validateMethod(method)
        val cleanHeaders = validateCustomHeaders(headers)
        if (!requestId.isNullOrBlank()) {
            val trimmedReqId = requestId.trim()
            require(REQUEST_ID_RE.matches(trimmedReqId)) { "Invalid X-Request-ID format" }
            cleanHeaders["X-Request-ID"] = trimmedReqId
        }

        val fullUrl: String
        val bodyBytes: ByteArray?
        if (cleanMethod == "GET" || cleanMethod == "HEAD") {
            val qs = buildQueryString(params)
            fullUrl = if (qs.isEmpty()) "$baseUrl/v1/api/$cleanRoute" else "$baseUrl/v1/api/$cleanRoute?$qs"
            bodyBytes = null
        } else {
            fullUrl = "$baseUrl/v1/api/$cleanRoute"
            val payloadStr = when {
                body != null -> body
                cleanMethod == "DELETE" && params.isEmpty() -> null
                else -> mapToJsonObject(params).toString()
            }
            if (payloadStr != null) {
                val encoded = payloadStr.toByteArray(Charsets.UTF_8)
                if (encoded.size > MAX_BODY_BYTES) {
                    throw ApiClayException("BODY_TOO_LARGE", "Request body exceeds $MAX_BODY_BYTES byte limit", 413)
                }
                if (cleanHeaders.keys.none { it.equals("Content-Type", ignoreCase = true) }) {
                    cleanHeaders["Content-Type"] = "application/json"
                }
                bodyBytes = encoded
            } else {
                bodyBytes = null
            }
        }

        val effectiveReadTimeout = readTimeoutMs ?: this@ApiClayClient.readTimeoutMs
        val isIdempotent = cleanMethod == "GET" || cleanMethod == "HEAD"
        val allowedRetries = maxRetriesOverride?.coerceIn(0, 5) ?: if (isIdempotent) maxRetries else 0

        var attempt = 0
        while (true) {
            var passRecord = ensurePass()
            acquireSlot(1)

            fun runOnce(tok: String): HttpResponseData {
                val reqHeaders = LinkedHashMap<String, String>(cleanHeaders.size + 2)
                reqHeaders.putAll(cleanHeaders)
                reqHeaders["Authorization"] = "Bearer $tok"
                if (appVersion.isNotEmpty()) {
                    reqHeaders["X-ApiClay-App-Version"] = appVersion
                }
                return transport.execute(
                    method = cleanMethod,
                    url = fullUrl,
                    headers = reqHeaders,
                    body = bodyBytes,
                    connectTimeoutMs = connectTimeoutMs,
                    readTimeoutMs = effectiveReadTimeout,
                )
            }

            var resp = try {
                runOnce(passRecord.pass)
            } catch (e: ApiClayException) {
                if (attempt < allowedRetries && e.code == "NETWORK_ERROR") {
                    attempt++
                    delay(100L + Random.nextLong(200L) * attempt)
                    continue
                }
                throw e
            }
            updateClockOffset(resp.headers)

            if (resp.status in 200..299) {
                return@withContext resp.body
            }

            var errJson = parseJsonObjectOrNull(resp.body)
            val errCode = errJson?.optString("code", "") ?: ""
            if (isDeadPassResponse(resp.status, errCode)) {
                clearCachedPass()
                passRecord = ensurePass(
                    forceRegister = true,
                    requireAttestation = errCode == "ATTESTATION_REQUIRED",
                )
                resp = runOnce(passRecord.pass)
                updateClockOffset(resp.headers)
                if (resp.status in 200..299) {
                    return@withContext resp.body
                }
                errJson = parseJsonObjectOrNull(resp.body)
            }

            val retryAfter = parseRetryAfter(resp.headers["retry-after"], clockMs())
            if (attempt < allowedRetries && resp.status == 503) {
                attempt++
                val waitMs = if (retryAfter in 1..5) retryAfter * 1000L else (150L * attempt + Random.nextLong(150L))
                delay(waitMs)
                continue
            }
            throw buildApiError(resp, errJson, defaultCode = "API_ERROR", defaultMessage = "HTTP ${resp.status}")
        }
        // Never reached: the loop only ends by returning or throwing. Kotlin 1.9 needs a final value here.
        @Suppress("UNREACHABLE_CODE")
        throw IllegalStateException("unreachable")
    }

    /**
     * Synchronous wrapper for Java / non-coroutine callers. Refuses to run on Android's main UI thread.
     */
    fun callBlocking(
        route: String,
        params: Map<String, Any?> = emptyMap(),
        method: String = "GET",
        headers: Map<String, String> = emptyMap(),
        body: String? = null,
        requestId: String? = null,
    ): String {
        val isMainThread = runCatching {
            Looper.getMainLooper()?.thread === Thread.currentThread()
        }.getOrDefault(false)
        if (isMainThread) {
            throw IllegalStateException(
                "ApiClay.callBlocking cannot be called on Android's main thread; use `suspend fun call(...)` inside a coroutine."
            )
        }
        return runBlocking {
            call(route = route, params = params, method = method, headers = headers, body = body, requestId = requestId)
        }
    }

    private fun buildApiError(
        resp: HttpResponseData,
        json: JSONObject?,
        defaultCode: String,
        defaultMessage: String,
    ): ApiClayException {
        val retryAfter = max(parseRetryAfter(resp.headers["retry-after"], clockMs()), parseBodyRetryAfter(json))
        val parsedCode = json?.optString("code", "")?.takeIf { it.isNotEmpty() }
        val parsedMsg = json?.optString("message", "")?.takeIf { it.isNotEmpty() }
        if (resp.status == 402 || parsedCode == "INSUFFICIENT_BALANCE") {
            return ApiClayException("INSUFFICIENT_BALANCE", "Service temporarily unavailable", 402)
        }
        if (resp.status == 429) {
            return ApiClayException("RATE_LIMIT_REACHED", parsedMsg ?: "RATE LIMIT reached", 429, retryAfter)
        }
        return ApiClayException(parsedCode ?: defaultCode, parsedMsg ?: defaultMessage, resp.status, retryAfter)
    }

    companion object {
        const val DEFAULT_BASE_URL = "https://api.apiclay.com"
        const val MAX_BODY_BYTES = 256 * 1024
        const val DEFAULT_CONNECT_TIMEOUT_MS = 15_000
        const val DEFAULT_READ_TIMEOUT_MS = 30_000
        private const val SWAP_BEFORE_EXPIRY_SEC = 86_400L
        private const val FALLBACK_PASS_TTL_SEC = 7L * 86_400L
        private const val SWAP_BACKOFF_BASE_SEC = 10L
        private const val SWAP_BACKOFF_MAX_SEC = 1800L
        private const val SWAP_BACKOFF_JITTER_CAP_MS = 30_000L

        private val DEAD_PASS_ERROR_CODES = setOf(
            "PASS_INVALID",
            "PASS_EXPIRED",
            "DEVICE_UNKNOWN",
            "AUTH_FAILED",
            "ATTESTATION_REQUIRED",
        )
        private val FATAL_SWAP_ERROR_CODES = setOf(
            "APP_PAUSED",
            "BLOCKED",
            "ORIGIN_NOT_ALLOWED",
            "ACCOUNT_INACTIVE",
        )

        private fun isDeadPassResponse(status: Int, code: String): Boolean =
            (status == 401 || status == 403) && code in DEAD_PASS_ERROR_CODES

        private fun isFatalSwapError(status: Int, code: String): Boolean =
            status == 403 && code in FATAL_SWAP_ERROR_CODES

        private fun parseBodyRetryAfter(json: JSONObject?): Int {
            if (json == null || !json.has("retry_after")) return 0
            val raw = json.optDouble("retry_after", Double.NaN)
            return if (!raw.isNaN() && !raw.isInfinite() && raw > 0.0) ceil(raw).toInt() else 0
        }

        private val APP_ID_RE = Regex("^app_[A-Za-z0-9_-]{1,60}$")
        private val REQUEST_ID_RE = Regex("^[A-Za-z0-9._-]{1,128}$")
        private val HEADER_NAME_RE = Regex("^[!#$%&'*+\\-.^_`|~0-9A-Za-z]+$")
        private val FORBIDDEN_PCT_RE = Regex("%(?:2e|2f|5c|25|00|3f|23|3b)", RegexOption.IGNORE_CASE)
        private val ALLOWED_METHODS = setOf("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE")
        private val FORBIDDEN_HEADERS = setOf(
            "authorization",
            "x-apiclay-app-id",
            "host",
            "content-length",
            "connection",
            "transfer-encoding",
        )

        fun validateAppId(raw: String): String {
            val trimmed = raw.trim()
            require(APP_ID_RE.matches(trimmed)) {
                "ApiClay.start requires a valid public appId matching ^app_[A-Za-z0-9_-]{1,60}$"
            }
            return trimmed
        }

        fun validateBaseUrl(raw: String, allowInsecureHttp: Boolean = false): String {
            val trimmed = raw.trim()
            val uri = try {
                URI(trimmed)
            } catch (e: Exception) {
                throw IllegalArgumentException("Invalid ApiClay baseUrl: $trimmed", e)
            }
            val scheme = (uri.scheme ?: "").lowercase(Locale.US)
            require(scheme == "https" || (allowInsecureHttp && scheme == "http")) {
                "ApiClay baseUrl must use https:// (got \"$scheme\"). Pass allowInsecureHttp = true only for local development."
            }
            require(!uri.host.isNullOrBlank()) { "ApiClay baseUrl must include a valid host" }
            require(uri.rawUserInfo == null) { "ApiClay baseUrl must not include embedded credentials" }
            require(uri.rawQuery == null && uri.rawFragment == null) {
                "ApiClay baseUrl must not include query parameters or fragments"
            }
            return trimmed.trimEnd('/')
        }

        fun validateAppVersion(raw: String): String {
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) return ""
            require(trimmed.all { it.code in 0x20..0x7E || it.code in 0xA0..0xFF }) {
                "ApiClay appVersion contains invalid header characters"
            }
            return trimmed.take(64)
        }

        fun validateRoute(raw: String): String {
            val trimmed = raw.trim().trim('/')
            require(trimmed.isNotEmpty()) { "ApiClay.call requires a non-empty route" }
            require(trimmed.none { it.code <= 0x20 || it.code == 0x7F }) {
                "ApiClay route must not contain whitespace or control characters"
            }
            require(!trimmed.contains('?') && !trimmed.contains('#') && !trimmed.contains('\\')) {
                "ApiClay route must not contain '?', '#', or '\\'"
            }
            require(!trimmed.contains("//") && !FORBIDDEN_PCT_RE.containsMatchIn(trimmed)) {
                "ApiClay route contains disallowed path or percent-encoded traversal sequences"
            }
            for (seg in trimmed.split('/')) {
                require(seg.isNotEmpty() && seg != "." && seg != "..") {
                    "ApiClay route must not contain '.' or '..' traversal segments"
                }
            }
            return trimmed
        }

        fun validateMethod(raw: String): String {
            val m = raw.trim().uppercase(Locale.US)
            require(m in ALLOWED_METHODS) { "Unsupported HTTP method \"$m\"" }
            return m
        }

        fun validateCustomHeaders(raw: Map<String, String>): LinkedHashMap<String, String> {
            val out = LinkedHashMap<String, String>()
            for ((k, v) in raw) {
                val name = k.trim()
                require(HEADER_NAME_RE.matches(name)) { "Invalid HTTP header name \"$name\"" }
                require(name.lowercase(Locale.US) !in FORBIDDEN_HEADERS) {
                    "Header \"$name\" cannot be overridden"
                }
                require(v.all { it.code in 0x20..0x7E || it.code in 0xA0..0xFF }) {
                    "Invalid characters in HTTP header \"$name\""
                }
                out[name] = v
            }
            return out
        }

        fun parseRetryAfter(raw: String?, nowMs: Long = System.currentTimeMillis()): Int {
            val s = raw?.trim() ?: return 0
            if (s.isEmpty()) return 0
            s.toDoubleOrNull()?.let { n ->
                return if (n.isFinite() && n > 0.0) ceil(n).toInt() else 0
            }
            val targetMs = parseHttpDateMs(s) ?: return 0
            val delta = ceil((targetMs - nowMs) / 1000.0).toInt()
            return max(0, delta)
        }

        private fun parseHttpDateMs(raw: String): Long? {
            val formats = arrayOf(
                "EEE, dd MMM yyyy HH:mm:ss zzz",
                "EEEE, dd-MMM-yy HH:mm:ss zzz",
                "EEE MMM d HH:mm:ss yyyy",
            )
            for (pattern in formats) {
                try {
                    val sdf = SimpleDateFormat(pattern, Locale.US).apply {
                        timeZone = TimeZone.getTimeZone("GMT")
                    }
                    val dt = sdf.parse(raw)
                    if (dt != null) return dt.time
                } catch (_: Exception) {
                }
            }
            return null
        }

        private fun parseJsonObjectOrNull(raw: String): JSONObject? {
            val trimmed = raw.trim()
            if (!trimmed.startsWith("{")) return null
            return runCatching { JSONObject(trimmed) }.getOrNull()
        }

        private fun buildQueryString(params: Map<String, Any?>): String {
            val parts = mutableListOf<String>()
            for ((k, v) in params) {
                if (v == null) continue
                val encKey = URLEncoder.encode(k, "UTF-8")
                when (v) {
                    is Collection<*> -> {
                        for (item in v) {
                            if (item != null) {
                                parts.add("$encKey=${URLEncoder.encode(stringifyValue(item), "UTF-8")}")
                            }
                        }
                    }
                    else -> parts.add("$encKey=${URLEncoder.encode(stringifyValue(v), "UTF-8")}")
                }
            }
            return parts.joinToString("&")
        }

        private fun stringifyValue(value: Any): String = when (value) {
            is Map<*, *> -> mapToJsonObject(value).toString()
            is Collection<*> -> collectionToJsonArray(value).toString()
            else -> value.toString()
        }

        private fun mapToJsonObject(map: Map<*, *>): JSONObject {
            val obj = JSONObject()
            for ((k, v) in map) {
                if (k == null) continue
                obj.put(k.toString(), toJsonValue(v))
            }
            return obj
        }

        private fun collectionToJsonArray(col: Collection<*>): JSONArray {
            val arr = JSONArray()
            for (item in col) {
                arr.put(toJsonValue(item))
            }
            return arr
        }

        private fun toJsonValue(v: Any?): Any = when (v) {
            null -> JSONObject.NULL
            is Map<*, *> -> mapToJsonObject(v)
            is Collection<*> -> collectionToJsonArray(v)
            is Boolean, is Int, is Long, is Double, is Float, is String -> v
            else -> v.toString()
        }
    }
}

/**
 * Default singleton facade preserving `ApiClay.start(...)` and `ApiClay.call(...)` ergonomics.
 */
object ApiClay {
    private val defaultClient = ApiClayClient()

    fun start(
        appId: String,
        baseUrl: String = ApiClayClient.DEFAULT_BASE_URL,
        appVersion: String = "",
        context: Context? = null,
        passStore: ApiClayPassStore? = null,
        attestationProvider: ApiClayAttestationProvider? = null,
        attestationMode: AttestationMode = AttestationMode.AUTO,
        connectTimeoutMs: Int = ApiClayClient.DEFAULT_CONNECT_TIMEOUT_MS,
        readTimeoutMs: Int = ApiClayClient.DEFAULT_READ_TIMEOUT_MS,
        maxRetries: Int = 1,
        allowInsecureHttp: Boolean = false,
    ) {
        defaultClient.start(
            appId = appId,
            baseUrl = baseUrl,
            appVersion = appVersion,
            context = context,
            passStore = passStore,
            attestationProvider = attestationProvider,
            attestationMode = attestationMode,
            connectTimeoutMs = connectTimeoutMs,
            readTimeoutMs = readTimeoutMs,
            maxRetries = maxRetries,
            allowInsecureHttp = allowInsecureHttp,
        )
    }

    suspend fun call(
        route: String,
        params: Map<String, Any?> = emptyMap(),
        method: String = "GET",
        headers: Map<String, String> = emptyMap(),
        body: String? = null,
        requestId: String? = null,
        readTimeoutMs: Int? = null,
        maxRetriesOverride: Int? = null,
    ): String = defaultClient.call(
        route = route,
        params = params,
        method = method,
        headers = headers,
        body = body,
        requestId = requestId,
        readTimeoutMs = readTimeoutMs,
        maxRetriesOverride = maxRetriesOverride,
    )

    fun callBlocking(
        route: String,
        params: Map<String, Any?> = emptyMap(),
        method: String = "GET",
        headers: Map<String, String> = emptyMap(),
        body: String? = null,
        requestId: String? = null,
    ): String = defaultClient.callBlocking(
        route = route,
        params = params,
        method = method,
        headers = headers,
        body = body,
        requestId = requestId,
    )
}
