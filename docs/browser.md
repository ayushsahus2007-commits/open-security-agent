# Inspect a form in a browser

## Visual tool

From the checkout, serve just the public tool files on your own machine:

```bash
python3 -m http.server 8765 --bind 127.0.0.1 --directory tools
```

Open **http://127.0.0.1:8765/browser.html**. Click **Try an example**, or select `examples/before/sessions.html`. The result should show one named password control and a form that allows GET. Select the after file to review its POST declaration. The browser reads the selected file locally. It parses markup into a detached document and displays only the structural report. Stop the local server with Ctrl+C.

## CLI for a project-owned development page

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-browser.txt
.venv/bin/python -m playwright install chromium
.venv/bin/python tools/browser_review.py --html examples/before/sessions.html
```

Chromium is started with its sandbox. On a host that cannot create one, such as some containers, the launch fails; set `OPEN_SECURITY_AGENT_CHROMIUM_SANDBOX=0` only there. Optionally set `OPEN_SECURITY_AGENT_CHROMIUM` to the absolute path of an installed compatible Chromium. For a live input, start the project's local development server and pass one known page, e.g. `--url http://127.0.0.1:8000/login`. The reader performs one GET, accepts HTTP 200 uncompressed HTML up to 1 MiB and refuses redirects. It uses literal loopback addresses, sends no credentials and prints no field values. The Chromium context parses the supplied HTML offline.

## Interpreting the result

A named and enabled password input plus a possible GET method is a review candidate. Check the form's default method and submit-button overrides. Confirm the production HTML and actual submission path with the owner before drawing a runtime conclusion. One form can legitimately have different submit actions. The inspection covers initial markup, not content built later by JavaScript, HTTP headers, cookies, the server's authorization decisions or a complete browser session.

[HTML forms](https://developer.mozilla.org/en-US/docs/Web/HTML/Reference/Elements/form) · [Playwright networking](https://playwright.dev/python/docs/network)
