---
id: "mobile-android"
domain: "mobile"
title: "Android IPC and sandbox: exported components, intents, deep links, WebView, Keystore and storage"
source_url: "https://mas.owasp.org/MASVS/"
source_version: "OWASP MASVS v2 (STORAGE, NETWORK, PLATFORM) / OWASP Mobile Top 10 2024 / Android Developers security risk guides"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-926", "CWE-927", "CWE-939", "CWE-749", "CWE-295", "CWE-922"]
owasp_ids: ["A01:2025", "A02:2025", "A04:2025"]
asvs_chapters: ["V12", "V13", "V14"]
attack_ids: []
related_ids: ["mobile-ios", "data-secrets-management", "networking-tls-quic", "web-sessions-and-origins"]
---
# Android IPC and sandbox: exported components, intents, deep links, WebView, Keystore and storage

## Control objective

The Android sandbox gives each app its own UID and SELinux domain, so most findings sit where the app opens that boundary: IPC components, links, WebViews, backups and the network. These map to MASVS-PLATFORM, MASVS-STORAGE and MASVS-NETWORK and to Mobile Top 10 2024 M8 Security Misconfiguration, M9 Insecure Data Storage, M5 Insecure Communication and M4 Insufficient Input/Output Validation. Review the merged manifest of the release variant, because libraries and build flavors add components and flags. Inventory every activity, service, receiver and provider, every intent filter, every WebView and every place tokens are written.

## Architecture and review signals

- Components with `android:exported="true"`, or with an intent filter, that have no `android:permission` and act on intent extras without checking the caller.
- Content providers with `android:grantUriPermissions="true"` and broad `FileProvider` paths such as `<root-path>`, or `openFile` implementations that do not canonicalize the path.
- Intent redirection: an exported component reads a nested `Intent` from extras and passes it to `startActivity` or `sendBroadcast`. Also `PendingIntent` objects created without `FLAG_IMMUTABLE`.
- Deep links with custom schemes (any app can register the same scheme) or `https` filters without `android:autoVerify="true"` and a matching `/.well-known/assetlinks.json`.
- WebViews with `setJavaScriptEnabled(true)` plus `addJavascriptInterface`, `setAllowFileAccess(true)`, or that load URLs taken from intents without a host allowlist.
- Secrets in `SharedPreferences`, SQLite or external storage in cleartext; keys generated outside Android Keystore; `android:allowBackup="true"` with no `android:dataExtractionRules` exclusions.
- `android:usesCleartextTraffic="true"`, a `network_security_config` with `<certificates src="user"/>` outside `<debug-overrides>`, or a custom `X509TrustManager` or `HostnameVerifier` that accepts everything.

## Defensive pattern

Set `android:exported="false"` unless another app must call the component, and protect the rest with a `signature`-level permission. Validate every extra and never forward a received intent. Use verified App Links for anything that carries authentication state. For WebView, load only allowlisted HTTPS origins, keep file access off, and expose native bridges only to first-party pages. Generate keys in Android Keystore with `KeyGenParameterSpec`, add `setUserAuthenticationRequired(true)` for high-value keys and `setIsStrongBoxBacked(true)` where hardware allows. Exclude token stores from backup with `dataExtractionRules`. Set `FLAG_SECURE` on windows that show credentials or payment data to block screenshots.

Certificate pinning through `<pin-set>` in the Network Security Configuration reduces exposure to a mis-issued certificate, but a failed rotation locks out every installed version. If you pin, include backup keys and an `expiration`. Without pinning, apps targeting API 24 or higher already distrust user-installed CAs.

## Verification

On an emulator with a test build, list the attack surface with `apkanalyzer manifest print`. Start each exported component from the shell (`adb shell am start -n <pkg>/<activity> --es <key> <value>`, `adb shell content query --uri content://<authority>/`) and confirm unauthenticated calls are refused. Check link verification with `adb shell pm get-app-links <pkg>`. Run a backup or device transfer in the lab and confirm tokens are absent. Proxy traffic through a user-installed CA and expect TLS failures.

## Primary references

- [OWASP MASVS](https://mas.owasp.org/MASVS/)
- [OWASP Mobile Top 10 2024](https://owasp.org/www-project-mobile-top-10/2023-risks/)
- [OWASP MASTG](https://mas.owasp.org/MASTG/)
- [android:exported, Android Developers security risks](https://developer.android.com/privacy-and-security/risks/android-exported)
- [Unsafe use of deep links, Android Developers](https://developer.android.com/privacy-and-security/risks/unsafe-use-of-deeplinks)
- [WebView native bridges, Android Developers](https://developer.android.com/privacy-and-security/risks/insecure-webview-native-bridges)
- [Network security configuration, Android Developers](https://developer.android.com/privacy-and-security/security-config)
- [Android Keystore system](https://developer.android.com/privacy-and-security/keystore)
- [Security recommendations for backups, Android Developers](https://developer.android.com/privacy-and-security/risks/backup-best-practices)
