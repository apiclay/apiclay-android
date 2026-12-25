# ApiClay for Android

Call [ApiClay](https://apiclay.com) APIs directly from an Android app, without a secret API key in the app and without your own server.

The app carries a public **App ID**. The SDK registers the device, keeps its pass fresh and sends your calls. Calls are billed to the ApiClay account that owns the App ID.

Needs Android 6.0 (API level 23) and later.

## Install

In `settings.gradle.kts`, add JitPack:

```kotlin
dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
        maven { url = uri("https://jitpack.io") }
    }
}
```

In your app's `build.gradle.kts`:

```kotlin
implementation("com.github.apiclay:apiclay-android:1.0.1")
```

## Before you start

You need an App ID. There are two ways to get one.

**With your AI tool.** Connect the ApiClay MCP server `https://api.apiclay.com/v1/mcp` once, then ask, for example, "Build a recipe search app with ApiClay". The AI finds the APIs, creates the App ID and writes the start code. Claude Code, Cursor and Lovable connect with an ApiClay API key; ChatGPT connects with sign-in, no key. Steps: [apiclay.com/docs/apiclay-client-apps.md](https://apiclay.com/docs/apiclay-client-apps.md)

For a phone app made this way, the phone check is off at the start. You can turn it on in the dashboard.

**By hand in the dashboard.**

1. Open [Client Apps](https://apiclay.com/dashboard/client-apps) in your ApiClay dashboard.
2. Create a permission group with the API routes your app may call.
3. Create an App ID for Android.

Never put an ApiClay API key in an app. Only the App ID (`app_...`) belongs there.

## Use

```kotlin
import com.apiclay.sdk.ApiClay

// once, for example in Application.onCreate
ApiClay.start(appId = "app_YOUR_ANDROID_ID", context = applicationContext)

// in a coroutine
val json: String = ApiClay.call("vendor/route", mapOf("q" to "paneer"))
```

`call` returns the reply as text. Replace `vendor/route` with an API username and one of its routes, as shown on the API's page at [apiclay.com](https://apiclay.com). The route must be in the app's permission group.

Pass `context` so the device pass is kept in encrypted storage. Without it, the device registers again each time the app starts.

For other methods, the parameters are sent as the JSON body:

```kotlin
ApiClay.call("vendor/route", mapOf("name" to "Ravi"), method = "POST")
```

Outside coroutines, use `ApiClay.callBlocking(...)` on a background thread.

## Phone check

When the phone check is on for an App ID, you supply a Google Play Integrity token. Without it, calls fail with `ATTESTATION_REQUIRED`. You can turn the check off for the app in the dashboard.

```kotlin
import com.apiclay.sdk.PlayIntegrityAttestationProvider

ApiClay.start(
    appId = "app_YOUR_ANDROID_ID",
    context = applicationContext,
    attestationProvider = PlayIntegrityAttestationProvider { challenge ->
        requestPlayIntegrityToken(challenge)
    },
)
```

`requestPlayIntegrityToken` is your own code: it asks Play Integrity for a token with `challenge` as the nonce. For Play Integrity's Standard API, set `hashNonceForStandardApi = true` and use `challenge` as the request hash.

## Errors

Failed calls throw an `ApiClayException` with `code`, `message`, `status` and `retryAfter`.

```kotlin
import com.apiclay.sdk.ApiClayException

try {
    ApiClay.call("vendor/route", mapOf("q" to "paneer"))
} catch (e: ApiClayException) {
    if (e.code == "RATE_LIMIT_REACHED") println("Try again in ${e.retryAfter} seconds")
}
```

| Code | Meaning | What to do |
|---|---|---|
| `INSUFFICIENT_BALANCE` | The app owner's account is out of credits | Show "service temporarily unavailable"; the owner adds credits |
| `RATE_LIMIT_REACHED` | Too many calls | Wait `retryAfter` seconds, then try again |
| `APP_PAUSED` | The owner paused this app | Resume it in the dashboard |
| `BLOCKED` | This device or address is blocked | Check the app in the dashboard |
| `ATTESTATION_REQUIRED`, `ATTESTATION_FAILED` | The phone check is on and did not pass | See the phone check section |
| `BODY_TOO_LARGE` | The request body is over 256 KB | Send less data |
| `NETWORK_ERROR` | No answer from the network | Try again |
| `NOT_CONFIGURED` | `call` ran before `start` | Call `ApiClay.start` first |

## Licence

MIT. See [LICENSE](LICENSE).
