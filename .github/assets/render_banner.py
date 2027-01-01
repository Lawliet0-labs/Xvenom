"""Render the README banner from banner.html: banner-dark.png and banner-light.png, at 2x for sharp text.

    python .github/assets/render_banner.py

Needs Playwright's Chromium (`xvenom setup` installs it) and an internet connection for the web fonts
(Inter and JetBrains Mono from Google Fonts, both under the SIL Open Font License).
"""

from pathlib import Path

from playwright.sync_api import sync_playwright

HERE = Path(__file__).resolve().parent


def _optimize(png: Path) -> None:
    """Lossless recompression (about 5% smaller) when Pillow is installed."""
    try:
        from PIL import Image
    except ImportError:
        return
    with Image.open(png) as im:
        im.load()
        im.save(png, optimize=True)


def main() -> None:
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1280, "height": 500}, device_scale_factor=2)
        for theme in ("dark", "light"):
            page.goto(f"{(HERE / 'banner.html').as_uri()}?theme={theme}")
            page.wait_for_function("window.bannerReady === true", timeout=60_000)
            if not page.evaluate("window.fontsOK"):
                raise SystemExit("web fonts did not load (offline?): the banner would use fallback fonts")
            out = HERE / f"banner-{theme}.png"
            page.locator("#banner").screenshot(path=str(out), omit_background=True)
            _optimize(out)
            print(f"wrote {out} ({out.stat().st_size // 1024} KB)")
        browser.close()


if __name__ == "__main__":
    main()
