# Static access-control and taint benchmark

This study measures `route-audit` (0.8.2) and `taint-slice` (0.9.0) on five public, intentionally vulnerable or demonstration applications. Each target was cloned with `git clone --depth 1` at the commit below and read as data. Nothing was built, installed or run. Every reported finding was opened at its source and sink line and classified by hand.

| Target | Commit | Stack |
|---|---|---|
| [juice-shop/juice-shop](https://github.com/juice-shop/juice-shop) | `bbcf26970885` | Express, TypeScript |
| [adeyosemanputra/pygoat](https://github.com/adeyosemanputra/pygoat) | `2aa4cc14f251` | Django, Flask labs |
| [anxolerd/dvpwa](https://github.com/anxolerd/dvpwa) | `4a8f4a43fafc` | aiohttp |
| [we45/Vulnerable-Flask-App](https://github.com/we45/Vulnerable-Flask-App) | `b6a4f97afd46` | Flask |
| [GoogleCloudPlatform/microservices-demo](https://github.com/GoogleCloudPlatform/microservices-demo) | pinned in [the retest study](microservices-demo-retest.md) | Go, Python, Java, Node.js |

## Taint slicing

```bash
python3 -m open_security_agent taint-slice --scope <target>
```

| Target | Findings | Unsanitized | Classification |
|---|---|---|---|
| dvpwa | 1 | 1 | The SQL injection in `sqli/dao/student.py:45`, reached from `sqli/views.py:55` through `Student.create`. The two other `create` methods use bound parameters and are not reported. 1 true positive, 0 false positives. |
| Vulnerable-Flask-App | 3 | 2 | SQL injection in `search_customer`; `yaml.load` of an uploaded file in `yaml_hammer`. The file path in the same handler passes `secure_filename` and is reported as `review`. 2 true positives, 1 correctly downgraded. |
| pygoat | 7 | 7 | One finding in each lab: SQL injection, command injection, `eval`, two unsafe deserializations, SSRF and a file read. All 7 are the intended lab weaknesses. |
| Juice Shop | 18 | 18 | SQL injection in `routes/login.ts` and `routes/search.ts`, SSRF and file write in the profile image routes, and file read plus `yaml.load` in the coding-challenge routes. 5 of the 18 are copies of the login query inside `data/static/codefixes/`, which are teaching snippets rather than served code. |
| microservices-demo | 0 | 0 | No request data reaches a listed sink in the Python and Node.js services. |

Known misses: Juice Shop's NoSQL `$where` injections and the `vm` sandbox escape in `b2bOrder` are not reported. The first has no NoSQL sink class yet; in the second the untrusted data enters through a sandbox object, not a call argument. JavaScript calls across files are not followed.

## Route auditing

```bash
python3 -m open_security_agent route-audit --scope <target>
```

On Juice Shop the route table has 560 routes, 167 of them with a guard. 19 routes are reported: mutating or object-scoped routes without a guard whose same-resource siblings have one. 12 conventionally public routes (login, registration, two-factor and passkey flows) are excluded. The reported routes include the product-review, order-history, user-data and recycle-item gaps that the application ships as challenges. 4 of the 19 come from `data/static/codefixes/` snippets.

## Limits

Both commands are static. They name candidates with a source and a sink or a guarded sibling; they do not prove that a request succeeds. Confirm a finding by reading the chain and with a regression test that feeds a fictional value through the same path. Runtime confirmation against a live system needs a separate, authorized test outside this toolkit.
