"""Full HTML PDF export via headless Chromium (Chrome print engine)."""

import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import List, Optional

from ghosthound.reports import html_report
from ghosthound.reports.models import GhostHoundReport

DEFAULT_OUTPUT = "ghosthound_report.pdf"

_PREPARE_PRINT_JS = """
async () => {
  if (typeof prepareForPrint === 'function') {
    await prepareForPrint();
  } else {
    document.querySelectorAll('details').forEach(d => { d.open = true; });
  }
}
"""


def write(report: GhostHoundReport, output_path: str = DEFAULT_OUTPUT) -> str:
    """Render the HTML dashboard to PDF using Chromium's print engine."""
    with tempfile.TemporaryDirectory(prefix="ghosthound_pdf_") as tmpdir:
        html_path = Path(tmpdir) / "report.html"
        html_report.write(report, str(html_path))

        if _print_with_playwright(html_path, output_path):
            return output_path
        if _print_with_system_chrome(html_path, output_path):
            return output_path

    raise ImportError(
        "Full PDF export requires a Chromium-based browser.\n\n"
        "Option 1 (recommended):\n"
        "  pip install ghosthound[pdf]\n"
        "  playwright install chromium\n\n"
        "Option 2:\n"
        "  Install Google Chrome or Microsoft Edge\n\n"
        "Option 3 (text-only PDF):\n"
        "  ghosthound analyze input/ --format pdf --pdf-style text"
    )


def _print_with_playwright(html_path: Path, output_path: str) -> bool:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return False

    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 1800})
                page.goto(html_path.as_uri(), wait_until="networkidle", timeout=120_000)
                page.wait_for_timeout(800)
                page.emulate_media(media="print")
                page.wait_for_timeout(300)
                page.evaluate(_PREPARE_PRINT_JS)
                page.wait_for_timeout(1500)
                page.pdf(
                    path=output_path,
                    format="A4",
                    print_background=True,
                    prefer_css_page_size=True,
                    margin={
                        "top": "8mm",
                        "bottom": "8mm",
                        "left": "8mm",
                        "right": "8mm",
                    },
                )
            finally:
                browser.close()
        return Path(output_path).is_file()
    except Exception:
        return False


def _chrome_candidates() -> List[str]:
    paths: List[str] = []
    if sys.platform == "win32":
        env_roots = [
            os.environ.get("PROGRAMFILES", ""),
            os.environ.get("PROGRAMFILES(X86)", ""),
            os.environ.get("LOCALAPPDATA", ""),
        ]
        suffixes = [
            "Google/Chrome/Application/chrome.exe",
            "Microsoft/Edge/Application/msedge.exe",
        ]
        for root in env_roots:
            if not root:
                continue
            for suffix in suffixes:
                candidate = Path(root) / suffix
                if candidate.is_file():
                    paths.append(str(candidate))
    elif sys.platform == "darwin":
        paths.extend([
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        ])
    else:
        for name in ("google-chrome", "chromium", "chromium-browser", "microsoft-edge"):
            paths.append(name)
    return paths


def _print_with_system_chrome(html_path: Path, output_path: str) -> bool:
    out = Path(output_path).resolve()
    uri = html_path.as_uri()

    for browser in _chrome_candidates():
        cmd = [
            browser,
            "--headless=new",
            "--disable-gpu",
            "--run-all-compositor-stages-before-draw",
            f"--print-to-pdf={out}",
            "--no-pdf-header-footer",
            uri,
        ]
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                timeout=120,
                check=False,
            )
            if result.returncode == 0 and out.is_file() and out.stat().st_size > 0:
                return True
        except (OSError, subprocess.SubprocessError):
            continue
    return False
