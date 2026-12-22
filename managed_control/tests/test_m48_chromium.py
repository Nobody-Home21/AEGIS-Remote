"""Real Chromium UI acceptance of the M48 loopback PKCE login and admin CRUD.

No internet or production IdP: browser-side authorize navigation is intercepted,
while the actual portal HTTPS and signature+MFA verifier run unmodified.
"""

from __future__ import annotations

import os
import shutil
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from managed_control.tests import test_m48_browser_login as fixtures


def test_m48_actual_chromium_sso_lifecycle():
    playwright = pytest.importorskip("playwright.sync_api")
    executable = (
        os.environ.get("AEGIS_CHROMIUM")
        or shutil.which("chromium")
        or shutil.which("chromium-browser")
    )
    if not executable:
        if os.environ.get("AEGIS_BROWSER_REQUIRED") == "1":
            pytest.fail("Required Chromium browser is missing")
        pytest.skip("Chromium not installed; verified API coverage still runs")
    case = fixtures.BrowserLoginTests(
        "test_real_https_auth_code_pkce_oidc_cookie_and_crud"
    )
    case.setUp()
    try:
        with playwright.sync_playwright() as driver:
            browser = driver.chromium.launch(
                headless=True,
                executable_path=executable,
                args=["--no-sandbox", "--disable-dev-shm-usage"],
            )
            try:
                context = browser.new_context(ignore_https_errors=True)
                unexpected = []
                page = context.new_page()
                page.on("pageerror", lambda error: unexpected.append(str(error)))
                # The authorization endpoint is reached by a redirect.
                # Intercept the synthetic issuer even after the browser follows the 303.
                cdp = context.new_cdp_session(page)

                def identity_provider(event):
                    url = urlsplit(event["request"]["url"])
                    assert url.path == "/tenant/oauth2/v2.0/authorize"
                    query = parse_qs(url.query)
                    case.issued_nonce = query["nonce"][0]
                    case.challenge = query["code_challenge"][0]
                    assert query["redirect_uri"] == [case.url + "/auth/callback"]
                    callback = (
                        case.url
                        + "/auth/callback?"
                        + urlencode({"state": query["state"][0], "code": "testcode"})
                    )
                    cdp.send(
                        "Fetch.fulfillRequest",
                        dict(
                            requestId=event["requestId"],
                            responseCode=302,
                            body="",
                            responseHeaders=[
                                dict(name="Location", value=callback),
                                dict(name="Cache-Control", value="no-store"),
                            ],
                        ),
                    )

                cdp.on("Fetch.requestPaused", identity_provider)
                cdp.send(
                    "Fetch.enable",
                    dict(patterns=[dict(urlPattern="https://login.example.net/*")]),
                )
                try:
                    page.goto(case.url + "/portal/", wait_until="domcontentloaded")
                except playwright.Error as exc:
                    if "ERR_BLOCKED_BY_ADMINISTRATOR" in str(exc):
                        if os.environ.get("AEGIS_BROWSER_REQUIRED") == "1":
                            pytest.fail(
                                "Required browser acceptance blocked by Chromium policy"
                            )
                        pytest.skip(
                            "Managed Chromium policy blocks local HTTPS navigation in this environment"
                        )
                    raise
                page.locator("#ssoArea").wait_for(state="visible", timeout=10000)
                assert page.locator("#manualLogin").is_hidden()
                page.get_by_role("button", name="Sign in with single sign-on").click()
                page.locator("#workspace").wait_for(state="visible", timeout=15000)
                assert (
                    page.locator("#identity")
                    .inner_text()
                    .startswith("Signed in with MFA")
                )
                assert page.locator("#countDevices").inner_text() == "0"
                assert page.evaluate("localStorage.length") == 0
                assert page.evaluate("sessionStorage.length") == 0
                assert "__Host-AegisPortalSession" not in page.evaluate(
                    "document.cookie"
                )
                session_cookies = [
                    c
                    for c in context.cookies()
                    if c["name"] == "__Host-AegisPortalSession"
                ]
                assert len(session_cookies) == 1 and session_cookies[0]["httpOnly"]
                assert session_cookies[0]["secure"]
                page.get_by_role("button", name="Groups", exact=True).click()
                page.locator("#groupName").fill("Engineering")
                page.get_by_role("button", name="Create group").click()
                playwright.expect(page.locator("#groupRows")).to_contain_text(
                    "Engineering", timeout=10000
                )
                assert "Engineering" in page.locator("#groupRows").inner_text()
                # Sign-out invalidates the server session and clears the client workspace.
                page.get_by_role("button", name="Sign out").click()
                page.locator("#workspace").wait_for(state="hidden")
                page.reload(wait_until="domcontentloaded")
                assert page.locator("#workspace").is_hidden()
                assert not unexpected, f"Browser runtime failures: {unexpected}"
            finally:
                browser.close()
    finally:
        case.doCleanups()
