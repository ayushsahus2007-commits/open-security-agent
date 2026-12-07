"""Read one local HTML page and inspect its form declarations in Chromium."""
import argparse
import hashlib
import http.client
import json
import os
import sys
from pathlib import Path
from urllib.parse import urlsplit

MAX_BYTES = 1024 * 1024
INSPECT = (Path(__file__).with_name("form-review.js").read_text(encoding="utf-8")
           .removeprefix("const inspectForms = ").rstrip().removesuffix(";"))


def retrieve(url):
    target = urlsplit(url)
    if (target.scheme != "http" or target.hostname not in {"127.0.0.1","::1"}
            or target.username is not None or target.password is not None or target.query or target.fragment):
        raise ValueError("Use an HTTP page on literal loopback, without credentials, query or fragment")
    connection = http.client.HTTPConnection(target.hostname, target.port or 80, timeout=5)
    try:
        connection.request("GET", target.path or "/", headers={"Accept": "text/html", "Accept-Encoding": "identity"})
        response = connection.getresponse()
        if response.status != 200 or response.headers.get_content_type() != "text/html":
            raise ValueError(f"Expected HTTP 200 with text/html (received {response.status})")
        if response.getheader("Content-Encoding", "identity").lower() != "identity":
            raise ValueError("Expected uncompressed HTML")
        data = response.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise ValueError("HTML exceeds 1 MiB")
        return data, response.headers.get_content_charset() or "utf-8"
    finally:
        connection.close()


def inspect(raw, encoding="utf-8"):
    from playwright.sync_api import sync_playwright
    if len(raw) > MAX_BYTES:
        raise ValueError("HTML exceeds 1 MiB")
    markup = raw.decode(encoding)
    with sync_playwright() as engine:
        # Playwright starts Chromium without its sandbox unless asked. The page is untrusted markup, so ask for it.
        # OPEN_SECURITY_AGENT_CHROMIUM_SANDBOX=0 turns it off for hosts that cannot create one, such as some containers.
        sandbox = os.environ.get("OPEN_SECURITY_AGENT_CHROMIUM_SANDBOX", "1") != "0"
        browser = engine.chromium.launch(executable_path=os.environ.get("OPEN_SECURITY_AGENT_CHROMIUM") or None,
                                         chromium_sandbox=sandbox)
        try:
            context = browser.new_context(offline=True, service_workers="block", accept_downloads=False)
            context.route("**/*", lambda route: route.abort())
            page = context.new_page()
            summary = page.evaluate(INSPECT, markup)
        finally:
            browser.close()
    return {"format":"open_security_agent.dom/1", "html_sha256":hashlib.sha256(raw).hexdigest(), **summary}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--html", type=Path)
    group.add_argument("--url")
    args = parser.parse_args()
    if args.url:
        raw, encoding = retrieve(args.url)
    else:
        with args.html.open("rb") as stream:
            raw, encoding = stream.read(MAX_BYTES + 1), "utf-8"
    print(json.dumps(inspect(raw, encoding), indent=2))


if __name__ == "__main__":
    try:
        main()
    except ImportError:
        sys.exit("Install requirements-browser.txt and run python -m playwright install chromium")
    except (ValueError, OSError, LookupError, http.client.HTTPException) as error:
        sys.exit(str(error))
