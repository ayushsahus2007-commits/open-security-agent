# OWASP Juice Shop: cryptographic inventory

[OWASP Juice Shop](https://github.com/juice-shop/juice-shop) is a deliberately insecure web application used for training. This study runs `crypto-inventory` over the repository and then opens the reported lines to see how many candidates are real uses.

- Target commit: `bbcf269708853b5b0456566e66f812e9104117cc` (committed 2026-11-28), shallow clone, 1,500 tracked files
- Run date: 2026-12-06, toolkit revision `db45dbf`, Windows 11, Python 3.13.15
- Back to the [index](README.md)

On Windows the clone needed long path support because the scratch directory was deep: the first checkout stopped with `Filename too long`, and `git -c core.longpaths=true checkout HEAD -- .` completed it. This is a Git setting and not a toolkit issue.

## What was run

```sh
git clone --depth 1 https://github.com/juice-shop/juice-shop.git
git -C juice-shop rev-parse HEAD

# from the toolkit checkout
python -m open_security_agent crypto-inventory --scope /abs/path/juice-shop
python -m open_security_agent crypto-inventory --scope /abs/path/juice-shop/lib
python -m open_security_agent crypto-inventory --scope /abs/path/juice-shop/routes
python -m open_security_agent crypto-inventory lib/insecurity.ts --scope /abs/path/juice-shop
python -m open_security_agent crypto-inventory --scope /abs/path/juice-shop/lib --format cbom > lib.cbom.json
python -m open_security_agent cbom-triage lib.cbom.json --scope /abs/path/to/output
```

### The whole-repository run is truncated

The first command exits 0 and reports:

| Field | Value |
| --- | --- |
| `files_scanned` | 250 |
| `files_skipped` | `binary: 126`, `limit-reached: 1124` |
| `files_with_candidates` | 4 |
| `by_algorithm` | RSA 10, ECDSA 1 |

A directory scan stops reading after 250 files. The scan covered the root files, the dot-directories, `config` and part of `data`, and never read `lib`, `routes`, `models`, `frontend` or `test`. All 11 candidates in this run turned out to be non-uses (a dependency name in `package-lock.json`, a URL, a country code and three challenge descriptions). The truncation is visible in `files_skipped`, but the exit code is 0, and the `--format cbom` export of the same run lists two components with no property that says 1,124 files were not read.

### Full coverage with smaller scopes

To cover the repository, the scan was repeated per directory so that each scope held at most 250 files. Where a directory was larger, its direct files were scanned one at a time in single-file mode and its subdirectories recursively. This took 181 invocations: 107 directory scopes and 74 single files.

| Measure | Value |
| --- | --- |
| Files scanned | 1,202 |
| Skipped as binary | 280 |
| Skipped as too large (over 512 KiB) | 4 |
| Single-file runs rejected | 14 (`.png` and `.ico` files, see below) |
| Candidates | 188 in 63 files |

## Results by class and algorithm

| Class | Candidates |
| --- | --- |
| quantum-vulnerable | 177 |
| classically-weak | 10 |
| post-quantum | 1 |

| Algorithm label | Candidates |
| --- | --- |
| RSA | 161 |
| MD5 | 9 |
| ECDSA | 5 |
| Elliptic curve | 5 |
| ECDH | 4 |
| EdDSA | 2 |
| ML-DSA | 1 |
| SHA-1 | 1 |

No `runtime_signals` were reported. The repository is a Node.js project and the version floors cover Go, OpenSSL, OpenSSH and the JDK.

## Classification after opening the lines

All 55 candidates outside the translation files were opened one by one, plus the 10 candidates in three translation files (`en.json`, `de_DE.json`, `da_DK.json`). The remaining 123 translation rows were checked with a script that confirmed each one sits on a line whose key is one of the same three English challenge strings.

| Classification | Rows | Share |
| --- | --- | --- |
| Confirmed use | 13 | 6.9% |
| Test, fixture or documentation | 168 | 89.4% |
| False positive | 7 | 3.7% |
| Total | 188 | |

By location:

| Location | Rows | Confirmed | Test, fixture, documentation | False positive |
| --- | --- | --- | --- | --- |
| `data/static/i18n/*.json` (44 files) | 133 | 0 | 132 | 1 |
| `test/` (7 files) | 25 | 0 | 25 | 0 |
| `package-lock.json` | 6 | 0 | 6 | 0 |
| `data/static/challenges.yml` | 3 | 0 | 3 | 0 |
| `lib/insecurity.ts`, `lib/utils.ts` | 4 | 4 | 0 | 0 |
| `routes/passkey.ts`, `routes/verify.ts` | 7 | 4 | 1 | 2 |
| `encryptionkeys/jwt.pub` | 2 | 2 | 0 | 0 |
| `terraform/networking.tf`, `infrastructure/terraform/networking.tf` | 2 | 2 | 0 | 0 |
| `scripts/package.mjs` | 4 | 1 | 1 | 2 |
| `config/defcon33.yml`, `config/fbctf.yml` | 2 | 0 | 0 | 2 |

The 13 confirmed rows are 8 RSA, 2 MD5, 1 SHA-1, 1 ECDSA and 1 EdDSA. Outside translations and tests, 13 of 30 rows are confirmed uses.

## Confirmed examples

1. `lib/insecurity.ts` line 41 (MD5): `hash` is defined as `crypto.createHash('md5')` over the input. The unit test `test/server/insecurity.unit.test.ts` line 192 names it "returns MD5 hash for any input string". Confirmed use of MD5 as the application's hash helper.
2. `lib/insecurity.ts` line 21 (RSA): a PEM block `BEGIN RSA PRIVATE KEY` is embedded as a string constant. Its base64 body starts with `MIICXAIBAAKBgQ`, the DER prefix of a 1024-bit RSA private key. Line 54 (RSA) signs JWTs with it using `algorithm: 'RS256'`. Both rows are confirmed.
3. `lib/utils.ts` line 83 (SHA-1): `crypto.createHmac('sha1', getCtfKey())` builds CTF flag values. Confirmed use, with the caveat below about the class label.
4. `routes/passkey.ts` line 38 (ECDSA, EdDSA, RSA): `supportedAlgorithmIDs` is `[COSEALG.EdDSA, COSEALG.ES256, COSEALG.RS256]`. Three rows on one line, all confirmed as the WebAuthn algorithms the server accepts.
5. `terraform/networking.tf` line 171 (RSA): an `aws_iam_server_certificate` resource has the same RSA private key inline as `private_key`, marked in the file as the vulnerable line of a challenge. `infrastructure/terraform/networking.tf` is an identical copy, so the key is reported twice.
6. `scripts/package.mjs` line 122 (MD5): `crypto.createHash('md5')` produces checksum files for release archives. Confirmed use in a build script, not in the running application.

## False positives

| File and line | Label | What is there |
| --- | --- | --- |
| `config/fbctf.yml` line 301 | RSA | `code: RSA`, the country code of the Republic of South Africa in a CTF country mapping |
| `config/defcon33.yml` line 39 | ECDSA | A URL whose file name contains `ECDSA p521` |
| `routes/verify.ts` line 91 | RSA | The match is the `rsa` in a user name pattern (`rsa_lord`). The algorithm on that line is `'HS256'`, which is not inventoried. |
| `routes/verify.ts` line 281 | MD5 | `'%md5%'`, a SQL `LIKE` term that searches feedback comments for the word |
| `scripts/package.mjs` lines 118 and 123 | MD5 | The `.md5` file name suffix |
| `data/static/i18n/da_DK.json` line 198 | RSA | The Danish translation of an unrelated challenge contains the `rsa_lord` user name |

## What the tool got wrong or could not see

Noticed while reading the same files:

- **Algorithm confusion is invisible to a name scan.** `lib/insecurity.ts` line 52 passes the RSA public key as the `secret` of the JWT middleware without an `algorithms` list. The tests in `test/server/verify.unit.test.ts` (lines 307 to 315) describe a forged token "HMAC-signed with public RSA-key". The inventory reports RSA on lines 21 and 54 and says nothing about line 52.
- **Key size and key handling.** The RSA rows do not distinguish a 1024-bit private key embedded in source from any other mention of RSA. The CBOM export gives RSA a `classicalSecurityLevel` of 112 for this file.
- **Hard-coded and weak secrets.** `lib/insecurity.ts` line 42 uses `createHmac('sha256', ...)` with a string literal key, and line 53 uses `Math.random()` as a secret. Neither line has a weak algorithm name, so neither is a candidate. `encryptionkeys/premium.key` holds two hex strings that look like key material, with no algorithm name, and has zero candidates.
- **Encodings used as protection.** `z85` for coupons (`lib/insecurity.ts` line 99), `Hashids` with a fixed salt for continue codes (`routes/continueCode.ts` line 13) and `btoa` of a reversed string as a password (`frontend/src/app/oauth/oauth.component.ts` line 31) are not in the rule set.
- **Library defaults.** `routes/2fa.ts` line 13 imports TOTP functions from `otplib`. The hash algorithm is chosen by the library and does not appear in the source, so there is no candidate.
- **SHA-1 class label.** `lib/utils.ts` line 83 is HMAC-SHA1. The row is labeled `classically-weak` with the note "Replace regardless of quantum plans". The collision weakness of SHA-1 does not carry over to HMAC in the same way, so this row needs a reviewer before it becomes a finding.
- **A comment counted as post-quantum.** `routes/passkey.ts` line 36 is a comment that explains why the code does not use the library default that probes for ML-DSA-44. The report shows `post-quantum: 1`. Line 38 pins three classical algorithms. A before and after comparison based on class counts would read this comment as post-quantum presence.
- **CBOM primitive.** In the CBOM for `lib`, RSA has `primitive: pke`. Both occurrences in `lib/insecurity.ts` are signing uses.
- **Double counting.** `encryptionkeys/jwt.pub` yields two RSA rows, one for the `BEGIN` line and one for the `END` line of a single key.
- **Skipped large files.** `frontend/src/assets/private/three.js` (871 KiB) and `ftp/package-lock.json.bak` (754 KiB) were not scanned.
- **Single-file error message.** `python -m open_security_agent crypto-inventory frontend/src/assets/public/favicon_js.ico --scope /abs/path/juice-shop` exits 1 with `Cryptographic inventory accepts one text file of at most 512 KiB`. The file is 15 KiB. The rejection is for binary content, and the message points at size. For `three.js` the message is `Input must be a regular file of at most 524288 bytes`, which is accurate.

The tool's own output states that a match is not proof of use. The numbers above agree: 7% of rows were uses, and the truncated whole-repository run found none of them.

## CBOM export

`crypto-inventory --scope lib --format cbom` wrote a CycloneDX 1.7 document with three `cryptographic-asset` components (MD5, RSA, SHA-1), each with `evidence.occurrences` that carry the file and line, and a `review-state` property of `needs-review`. `cbom-triage` read it back and reported `asset_count: 3` with classes `classically-weak: 2` and `quantum-vulnerable: 1`. Occurrence paths are relative to the scope (`insecurity.ts`, not `lib/insecurity.ts`), so CBOMs from different scopes need the scope recorded next to them.

## Timing

| Command | Time |
| --- | --- |
| Whole repository, truncated at 250 files | 0.94 s |
| `data` (232 files, 136 candidates) | 3.05 s |
| `test` (152 files scanned) | 0.61 s |
| `routes` (63 files) | 0.25 s |
| `lib` (26 files) | 0.18 s |
| `lib` with `--format cbom` | 0.19 s |
| `cbom-triage` on that CBOM | 0.13 s |
| Full coverage, 181 invocations | 20.6 s |

Opening and classifying the 65 individually reviewed rows took far longer than the scans.

## Changes made after this study

The study ran against toolkit commit `db45dbf`. Its findings led to these changes in the next release:

- A directory `crypto-inventory` now reads up to 5,000 text files by default, with `--max-files` to change it. On the pinned Juice Shop commit it reads all 1,202 text files in one run of about 8 seconds and reports 188 candidates in 63 files, the same totals this study had to assemble from 181 scoped runs.
- A scan stopped by the file limit reports `complete: false`, prints a warning on standard error, and the CBOM export carries an `open-security-agent:complete` property.
- `review` and `retest-manifests` say that YAML must be converted to JSON and list the supported kinds.
- A binary input is reported as binary instead of as an oversized text file.

Still open: RBAC, Service and Secret objects are not reviewed, `observed` stays `null` for rules K07 to K16, a name in a comment still counts as a candidate, and the inventory does not see key sizes or algorithm-confusion bugs.

## Re-run with 0.7.0

The limits listed above were worked on in later releases. The numbers from the same commit with release 0.7.0 are in [the summary](README.md#re-run-with-070).
