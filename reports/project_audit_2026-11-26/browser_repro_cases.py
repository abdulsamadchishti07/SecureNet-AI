"""Browser regression for an authentication response arriving after sign-out.

Reuses the isolated existing browser fixtures and the freshly built application.
The refresh API is real; only delivery of its response is temporarily delayed.
"""
from pathlib import Path

from playwright.sync_api import expect

from browser_tests.conftest import (browser, dashboard_server, disable_external_notifications,
                                   login, page)


def test_inflight_refresh_cannot_restore_signed_out_session(page, login):
    page.clock.install()
    login()
    expect(page.locator("#connection-status")).to_have_text("Connected", timeout=10000)
    held = []

    def delay_response(route):
        response = route.fetch()
        held.append((route, response))

    page.route("**/api/auth/refresh", delay_response)
    page.clock.fast_forward(270_001)
    page.wait_for_timeout(250)
    assert len(held) == 1, "The proactive refresh did not start"
    page.get_by_role("button", name="Sign out", exact=True).click()
    expect(page.locator("#login-screen")).to_be_visible()
    route, response = held[0]
    route.fulfill(response=response)
    page.wait_for_timeout(500)
    restored = page.locator("#workspace").is_visible()
    persisted = page.evaluate("Boolean(localStorage.getItem('securenet_refresh_token'))")
    if restored:
        page.screenshot(path=str(Path(__file__).with_name("logout-refresh-race.png")))
    assert not restored and not persisted, (
        f"Late refresh undid sign-out: workspace_visible={restored}, refresh_token_stored={persisted}")
