---
id: "mobile-ios"
domain: "mobile"
title: "iOS: entitlements, Keychain, App Transport Security, universal links and WKWebView"
source_url: "https://mas.owasp.org/MASVS/"
source_version: "OWASP MASVS v2 (STORAGE, NETWORK, PLATFORM) / OWASP Mobile Top 10 2024 / Apple Developer Documentation / Apple Platform Security"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-922", "CWE-939", "CWE-295", "CWE-319", "CWE-749"]
owasp_ids: ["A02:2025", "A04:2025", "A01:2025"]
asvs_chapters: ["V12", "V13", "V14"]
attack_ids: []
related_ids: ["mobile-android", "data-secrets-management", "networking-tls-quic", "web-sessions-and-origins"]
---
# iOS: entitlements, Keychain, App Transport Security, universal links and WKWebView

## Control objective

On iOS, code signing, the sandbox and entitlements define what an app can reach, and Data Protection ties file and Keychain availability to the lock state. Findings concentrate where the app weakens a default or accepts outside input: Keychain accessibility classes, App Transport Security (ATS) exceptions, URL handlers, web views and backups. These map to MASVS-STORAGE, MASVS-NETWORK and MASVS-PLATFORM and to Mobile Top 10 2024 M9 Insecure Data Storage, M5 Insecure Communication, M8 Security Misconfiguration and M1 Improper Credential Usage. Review the signed release binary: entitlements and `Info.plist` can differ from the Xcode project.

## Architecture and review signals

- Credentials or tokens in `UserDefaults`, plist files, Core Data or the app container instead of the Keychain; Keychain items stored with `kSecAttrAccessibleAlways` (deprecated).
- `kSecAttrSynchronizable` set on secrets that must not leave the device, and Keychain access groups shared with extensions that do not need the item.
- `NSAppTransportSecurity` with `NSAllowsArbitraryLoads`, or `NSExceptionDomains` entries that set `NSExceptionAllowsInsecureHTTPLoads`.
- A `URLSessionDelegate` that answers `urlSession(_:didReceive:completionHandler:)` with `.useCredential` without evaluating the `SecTrust` object.
- Custom URL schemes in `CFBundleURLTypes` used for login callbacks or state-changing actions. Another app can claim the same scheme.
- `WKWebView` that loads remote content while exposing `WKScriptMessageHandler` bridges, and any remaining `UIWebView` use.
- `get-task-allow` set to true in a distribution build, and sensitive screens with no cover view when the app moves to the background (app switcher snapshot).

## Defensive pattern

Store secrets in the Keychain with the narrowest class that works: `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` for foreground use, `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` for background refresh. `ThisDeviceOnly` items are not restored to a different device. For high-value keys, generate them in the Secure Enclave and bind use to `SecAccessControl` with `.biometryCurrentSet` or `.userPresence`. Use `NSFileProtectionComplete` for files and mark caches `isExcludedFromBackup`.

Keep ATS defaults and scope any exception to a named domain with a written reason. Use universal links (the `com.apple.developer.associated-domains` entitlement with `applinks:` and an `apple-app-site-association` file) for authentication callbacks, and validate every parameter in the handler. Certificate pinning with `NSPinnedDomains` in `Info.plist` narrows trust to chosen CA or leaf keys, at the cost of an outage if a pinned key rotates without a shipped backup pin, so pin at least two keys. Hide sensitive views in `sceneWillResignActive`.

## Verification

On a test device or simulator with a release-configuration build, run `codesign -d --entitlements - <App>.app` and compare with the approved list. Print the ATS and URL scheme keys with `plutil -p <App>.app/Info.plist`. With a fixture account, inspect the app container for tokens in plist and SQLite files. Proxy the app through a CA that is not in the system trust store and expect every connection to fail. Open crafted test links with `xcrun simctl openurl booted "<url>"` and confirm that state-changing actions require an authenticated session. Keychain lock-state behaviour needs a physical device with a passcode.

## Primary references

- [OWASP MASVS](https://mas.owasp.org/MASVS/)
- [OWASP Mobile Top 10 2024](https://owasp.org/www-project-mobile-top-10/2023-risks/)
- [OWASP MASTG](https://mas.owasp.org/MASTG/)
- [Restricting keychain item accessibility, Apple Developer](https://developer.apple.com/documentation/security/restricting-keychain-item-accessibility)
- [NSAppTransportSecurity, Apple Developer](https://developer.apple.com/documentation/bundleresources/information-property-list/nsapptransportsecurity)
- [Identity Pinning: How to configure server certificates for your app, Apple Developer](https://developer.apple.com/news/?id=g9ejcf8y)
- [Supporting associated domains, Apple Developer](https://developer.apple.com/documentation/xcode/supporting-associated-domains)
- [Defining a custom URL scheme for your app, Apple Developer](https://developer.apple.com/documentation/xcode/defining-a-custom-url-scheme-for-your-app)
- [Apple Platform Security](https://support.apple.com/guide/security/welcome/web)
