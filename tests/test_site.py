"""Validate the project site with the same asset layout as GitHub Pages."""
import os
import shutil
import tempfile
import threading
import unittest
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, *_args):
        pass


@unittest.skipUnless(os.environ.get("OPEN_SECURITY_AGENT_TEST_BROWSER") == "1",
                     "requires Playwright Chromium")
class ProjectSiteTest(unittest.TestCase):
    def test_layout_copy_and_reduced_motion(self):
        from playwright.sync_api import expect, sync_playwright

        with tempfile.TemporaryDirectory() as staging, sync_playwright() as playwright:
            root = Path(staging)
            shutil.copytree(ROOT / "site", root, dirs_exist_ok=True)
            shutil.copytree(ROOT / "assets/mascots", root / "assets/mascots")
            handler = partial(QuietHandler, directory=staging)
            with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                browser = playwright.chromium.launch()
                try:
                    context = browser.new_context(
                        permissions=["clipboard-read", "clipboard-write"], reduced_motion="reduce"
                    )
                    page = context.new_page()
                    page.goto(f"http://127.0.0.1:{server.server_port}/")
                    self.assertEqual(page.locator("html").get_attribute("lang"), "en")
                    self.assertTrue(page.get_by_role("heading", name="Built for coding agents.").is_visible())
                    self.assertEqual(page.locator(".member").count(), 8)
                    self.assertEqual(page.locator(".lineup .slot").count(), 3)
                    modes = page.get_by_role("tablist", name="Assessment modes")
                    self.assertEqual(modes.get_by_role("tab").count(), 3)
                    modes.get_by_role("tab", name="Gray-box").click()
                    expect(page.get_by_role("tabpanel", name="Gray-box")).to_contain_text(
                        "Roles, configuration, and telemetry."
                    )
                    self.assertTrue(page.get_by_role("link", name="Compare the assessment modes").is_visible())
                    self.assertEqual(page.locator(".nav-github img, .btn-ic img").count(), 3)
                    for width in (320, 390, 768, 1024, 1440, 1920):
                        with self.subTest(width=width):
                            page.set_viewport_size({"width": width, "height": 900})
                            self.assertTrue(page.evaluate(
                                "document.documentElement.scrollWidth <= innerWidth"
                            ))
                    # The agent marquee never stops moving, so scroll with the DOM API
                    # instead of Playwright's wait-until-stable helper.
                    for image in page.locator("img").all():
                        image.evaluate("(el) => { el.scrollIntoView({block: 'center'}); return el.decode(); }")
                    for selector in (".slot--center img", ".hero-facts .dot", ".prompt i"):
                        with self.subTest(reduced_motion=selector):
                            self.assertEqual(page.locator(selector).first.evaluate(
                                "(el) => getComputedStyle(el).animationName"
                            ), "none")
                    self.assertEqual(page.locator(".rain").evaluate(
                        "(el) => getComputedStyle(el).display"
                    ), "none")
                    page.get_by_role("button", name="Copy command").click()
                    expect(page.get_by_role("status")).to_have_text("Copied.")
                    self.assertEqual(page.evaluate("navigator.clipboard.readText()"),
                                     "python3 -m open_security_agent demo")
                finally:
                    browser.close()
                    server.shutdown()
                    thread.join()
