"""
URL Crawler — Active URL analysis using Playwright headless browser.
Crawls URLs to detect credential harvesting forms, redirections, and DOM anomalies.
"""

import asyncio
import os
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from urllib.parse import urlparse


@dataclass
class CrawlFeatures:
    """Feature vector from crawling a URL."""
    num_redirects: float = 0.0           # Number of HTTP redirections
    final_domain_different: float = 0.0  # 1.0 if final domain ≠ original domain
    has_password_input: float = 0.0      # 1.0 if page has password inputs
    has_login_form: float = 0.0          # 1.0 if page appears to be a login form
    has_hidden_iframe: float = 0.0       # 1.0 if page has hidden iframes
    has_right_click_disabled: float = 0.0  # 1.0 if right-click is suppressed
    form_action_external: float = 0.0    # 1.0 if form posts to different domain
    is_https: float = 0.0               # 1.0 if final page is HTTPS
    page_load_time: float = 0.0         # Page load time in seconds
    content_length: float = 0.0         # Approximate page content length

    def to_dict(self) -> Dict[str, float]:
        return {
            "num_redirects": self.num_redirects,
            "final_domain_different": self.final_domain_different,
            "has_password_input": self.has_password_input,
            "has_login_form": self.has_login_form,
            "has_hidden_iframe": self.has_hidden_iframe,
            "has_right_click_disabled": self.has_right_click_disabled,
            "form_action_external": self.form_action_external,
            "is_https": self.is_https,
            "page_load_time": self.page_load_time,
            "content_length": self.content_length,
        }

    def to_vector(self) -> List[float]:
        return list(self.to_dict().values())


@dataclass
class CrawlResult:
    """Full result of crawling a URL."""
    url: str
    final_url: str = ""
    features: CrawlFeatures = field(default_factory=CrawlFeatures)
    redirect_chain: List[Dict[str, str]] = field(default_factory=list)
    dom_warnings: List[str] = field(default_factory=list)
    screenshot_path: Optional[str] = None
    error: Optional[str] = None

    def to_dict(self):
        return {
            "url": self.url,
            "final_url": self.final_url,
            "features": self.features.to_dict(),
            "redirect_chain": self.redirect_chain,
            "dom_warnings": self.dom_warnings,
            "screenshot_path": self.screenshot_path,
            "error": self.error,
        }


class URLCrawler:
    """Crawls URLs using Playwright headless Chromium."""

    def __init__(self, screenshot_dir: str = "screenshots"):
        self.screenshot_dir = screenshot_dir
        os.makedirs(screenshot_dir, exist_ok=True)
        self._playwright = None
        self._browser = None

    async def _ensure_browser(self):
        """Launch browser if not already running."""
        if self._browser is None:
            from playwright.async_api import async_playwright
            self._playwright = await async_playwright().start()
            self._browser = await self._playwright.chromium.launch(
                headless=True,
                args=[
                    "--no-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-gpu",
                    "--disable-web-security",
                ]
            )

    async def close(self):
        """Clean up browser resources."""
        if self._browser:
            await self._browser.close()
            self._browser = None
        if self._playwright:
            await self._playwright.stop()
            self._playwright = None

    async def crawl_url(self, url: str, timeout_ms: int = 15000) -> CrawlResult:
        """
        Crawl a single URL and extract features.

        Args:
            url: The URL to crawl
            timeout_ms: Maximum time to wait for page load

        Returns:
            CrawlResult with features, redirect chain, warnings, and screenshot
        """
        result = CrawlResult(url=url)

        try:
            await self._ensure_browser()
        except Exception as e:
            result.error = f"Browser launch failed: {str(e)}"
            return result

        context = None
        page = None

        try:
            # Create isolated context for each crawl
            context = await self._browser.new_context(
                user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
                viewport={"width": 1280, "height": 720},
            )

            page = await context.new_page()

            # Track redirections
            redirect_chain = []
            original_domain = urlparse(url).hostname or ""

            def on_response(response):
                if response.status in (301, 302, 303, 307, 308):
                    redirect_chain.append({
                        "status": response.status,
                        "from": response.url,
                        "to": response.headers.get("location", "unknown"),
                    })

            page.on("response", on_response)

            # Navigate
            start_time = time.time()
            try:
                response = await page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
            except Exception as nav_err:
                result.error = f"Navigation failed: {str(nav_err)}"
                return result

            load_time = time.time() - start_time
            result.features.page_load_time = round(load_time, 2)

            # Wait a bit for dynamic content
            await page.wait_for_timeout(2000)

            # Final URL
            result.final_url = page.url
            final_domain = urlparse(page.url).hostname or ""

            # Features
            result.features.num_redirects = float(len(redirect_chain))
            result.redirect_chain = redirect_chain

            if final_domain and original_domain and final_domain != original_domain:
                result.features.final_domain_different = 1.0
                result.dom_warnings.append(
                    f"Domain changed: {original_domain} → {final_domain}"
                )

            # HTTPS check
            if page.url.startswith("https://"):
                result.features.is_https = 1.0

            # --- DOM Analysis ---

            # Password inputs
            password_inputs = await page.query_selector_all('input[type="password"]')
            if password_inputs:
                result.features.has_password_input = 1.0
                if result.features.is_https == 0.0:
                    result.dom_warnings.append(
                        "⚠ Password input on non-HTTPS page!"
                    )

            # Login form detection
            login_indicators = await page.evaluate("""() => {
                const inputs = document.querySelectorAll('input');
                let hasEmail = false, hasPassword = false, hasSubmit = false;
                for (const inp of inputs) {
                    const type = (inp.type || '').toLowerCase();
                    const name = (inp.name || '').toLowerCase();
                    const placeholder = (inp.placeholder || '').toLowerCase();
                    if (type === 'email' || name.includes('email') || name.includes('user') || placeholder.includes('email') || placeholder.includes('username')) hasEmail = true;
                    if (type === 'password') hasPassword = true;
                    if (type === 'submit') hasSubmit = true;
                }
                return { hasEmail, hasPassword, hasSubmit };
            }""")
            if login_indicators.get("hasEmail") and login_indicators.get("hasPassword"):
                result.features.has_login_form = 1.0
                result.dom_warnings.append("Login form detected (email + password fields)")

            # Hidden iframes
            hidden_iframes = await page.evaluate("""() => {
                const iframes = document.querySelectorAll('iframe');
                let hidden = 0;
                for (const iframe of iframes) {
                    const style = window.getComputedStyle(iframe);
                    if (style.display === 'none' || style.visibility === 'hidden' || 
                        style.opacity === '0' || iframe.width === '0' || iframe.height === '0' ||
                        parseInt(style.width) <= 1 || parseInt(style.height) <= 1) {
                        hidden++;
                    }
                }
                return hidden;
            }""")
            if hidden_iframes > 0:
                result.features.has_hidden_iframe = 1.0
                result.dom_warnings.append(f"Found {hidden_iframes} hidden iframe(s)")

            # Right-click disabled
            right_click_disabled = await page.evaluate("""() => {
                return document.oncontextmenu !== null || 
                       document.body?.oncontextmenu !== null ||
                       document.querySelector('[oncontextmenu]') !== null;
            }""")
            if right_click_disabled:
                result.features.has_right_click_disabled = 1.0
                result.dom_warnings.append("Right-click is disabled on this page")

            # Form action pointing to external domain
            external_forms = await page.evaluate("""(currentDomain) => {
                const forms = document.querySelectorAll('form[action]');
                let external = 0;
                for (const form of forms) {
                    const action = form.action;
                    try {
                        const actionUrl = new URL(action, window.location.href);
                        if (actionUrl.hostname !== currentDomain) {
                            external++;
                        }
                    } catch(e) {}
                }
                return external;
            }""", final_domain)
            if external_forms > 0:
                result.features.form_action_external = 1.0
                result.dom_warnings.append(f"Form submits data to external domain ({external_forms} form(s))")

            # Content length
            content = await page.content()
            result.features.content_length = float(len(content))

            # --- Screenshot ---
            screenshot_name = f"crawl_{int(time.time() * 1000)}.png"
            screenshot_path = os.path.join(self.screenshot_dir, screenshot_name)
            await page.screenshot(path=screenshot_path, full_page=False)
            result.screenshot_path = screenshot_name

        except Exception as e:
            result.error = f"Crawl error: {str(e)}"

        finally:
            if page:
                await page.close()
            if context:
                await context.close()

        return result

    async def crawl_urls(self, urls: List[str]) -> List[CrawlResult]:
        """Crawl multiple URLs sequentially."""
        results = []
        for url in urls[:5]:  # Limit to 5 URLs per email to avoid abuse
            result = await self.crawl_url(url)
            results.append(result)
        return results


def aggregate_crawl_features(results: List[CrawlResult]) -> CrawlFeatures:
    """Aggregate crawl features from multiple URL results."""
    if not results:
        return CrawlFeatures()

    aggregated = CrawlFeatures()
    valid_results = [r for r in results if r.error is None]

    if not valid_results:
        return aggregated

    aggregated.num_redirects = max(r.features.num_redirects for r in valid_results)
    aggregated.final_domain_different = max(r.features.final_domain_different for r in valid_results)
    aggregated.has_password_input = max(r.features.has_password_input for r in valid_results)
    aggregated.has_login_form = max(r.features.has_login_form for r in valid_results)
    aggregated.has_hidden_iframe = max(r.features.has_hidden_iframe for r in valid_results)
    aggregated.has_right_click_disabled = max(r.features.has_right_click_disabled for r in valid_results)
    aggregated.form_action_external = max(r.features.form_action_external for r in valid_results)
    aggregated.is_https = min(r.features.is_https for r in valid_results)  # 0 if ANY is non-https
    aggregated.page_load_time = max(r.features.page_load_time for r in valid_results)
    aggregated.content_length = sum(r.features.content_length for r in valid_results) / len(valid_results)

    return aggregated
