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
                    modes = page.get_by_role("list", name="Assessment modes")
                    self.assertEqual(modes.get_by_role("listitem").count(), 3)
                    self.assertTrue(page.get_by_role("link", name="Compare the assessment modes").is_visible())
                    self.assertEqual(page.locator(".nav-github img, .primary img").count(), 3)
                    for width in (320, 390, 768, 1024, 1440, 1920):
                        with self.subTest(width=width):
                            page.set_viewport_size({"width": width, "height": 900})
                            self.assertTrue(page.evaluate(
                                "document.documentElement.scrollWidth <= innerWidth"
                            ))
                    for image in page.locator("img").all():
                        image.scroll_into_view_if_needed()
                        image.evaluate("(el) => el.decode()")
                    self.assertEqual(page.locator(".portrait-center").evaluate(
                        "(el) => getComputedStyle(el).animationName"
                    ), "none")
                    page.get_by_role("button", name="Copy command").click()
                    expect(page.get_by_role("status")).to_have_text("Copied.")
                    self.assertEqual(page.evaluate("navigator.clipboard.readText()"),
                                     "python3 -m open_security_agent demo")
                finally:
                    browser.close()
                    server.shutdown()
                    thread.join()
