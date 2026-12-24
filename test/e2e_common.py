"""Shared HTTP helpers for Mattermost-Authentik E2E test scripts."""

import http.cookiejar
import json
import os
import urllib.request

DEFAULT_MATTERMOST_URL = os.environ.get("MATTERMOST_URL", "http://localhost:8065").rstrip("/")
DEFAULT_AUTHENTIK_URL = os.environ.get("AUTHENTIK_URL", "http://localhost:9000").rstrip("/")


class LocalhostCookiePolicy(http.cookiejar.DefaultCookiePolicy):
    def return_ok_secure(self, cookie, request):
        return True


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def verify_webapp_bundle_and_config(opener, mattermost_url=None, plugin_id="io.christopherturner.mattermost-authentik"):
    """Verify public /config endpoint and authenticated webapp bundle asset return 200 OK."""
    mattermost_url = (mattermost_url or DEFAULT_MATTERMOST_URL).rstrip("/")
    with urllib.request.urlopen(f"{mattermost_url}/plugins/{plugin_id}/config") as resp:
        cfg = json.loads(resp.read().decode("utf-8"))
        if not cfg.get("enable") or not cfg.get("enable_slo"):
            raise AssertionError(f"Unexpected public plugin config: {cfg}")
    print("   [PASS] /config returned enable=True, enable_slo=True.")

    with opener.open(urllib.request.Request(f"{mattermost_url}/api/v4/plugins/webapp")) as resp:
        plugins = json.loads(resp.read().decode("utf-8"))
    manifest = next((p for p in plugins if p.get("id") == plugin_id), None)
    if not manifest or not manifest.get("webapp", {}).get("bundle_path"):
        raise AssertionError("Plugin webapp bundle_path not found in /api/v4/plugins/webapp")
    bundle_path = manifest["webapp"]["bundle_path"]
    with urllib.request.urlopen(f"{mattermost_url}{bundle_path}") as resp:
        if resp.status != 200 or len(resp.read()) == 0:
            raise AssertionError(f"Webapp bundle {bundle_path} returned invalid response")
    print(f"   [PASS] Webapp bundle served (HTTP 200): {bundle_path}")
