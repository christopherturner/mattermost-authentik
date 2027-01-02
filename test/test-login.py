#!/usr/bin/env python3
"""
Automated End-to-End Test for Authentik for Mattermost Plugin.
Simulates a full browser login session through the OAuth2 / OIDC code flow.
"""

import os
import sys
import json
import urllib.request
import urllib.parse
import urllib.error
import http.cookiejar

from e2e_common import LocalhostCookiePolicy, NoRedirect, verify_webapp_bundle_and_config

MATTERMOST_URL = os.environ.get("MATTERMOST_URL", "http://localhost:8065").rstrip("/")
PLUGIN_ID = "io.christopherturner.mattermost-authentik"


def verify_callback_cookie_flags(set_cookie_headers):
    """Verify HttpOnly is set on MMAUTHTOKEN and absent on MMUSERID and MMCSRF."""
    parsed = {}
    for header in set_cookie_headers:
        parts = [p.strip() for p in header.split(";")]
        if not parts or "=" not in parts[0]:
            continue
        name, value = parts[0].split("=", 1)
        attrs = {p.lower() for p in parts[1:]}
        if value:
            parsed[name] = "httponly" in attrs

    if parsed.get("MMAUTHTOKEN") is not True:
        print(f"FAILED: Expected HttpOnly on MMAUTHTOKEN Set-Cookie, got: {set_cookie_headers}")
        sys.exit(1)
    for client_cookie in ("MMUSERID", "MMCSRF"):
        if parsed.get(client_cookie) is not False:
            print(f"FAILED: Expected non-HttpOnly {client_cookie} Set-Cookie, got: {set_cookie_headers}")
            sys.exit(1)
    print("   [PASS] Set-Cookie flags verified (HttpOnly on MMAUTHTOKEN; non-HttpOnly on MMUSERID, MMCSRF).")


def run_test(user_type="admin"):
    print("\n=======================================================")
    print(f"Testing Login for user type: {user_type}")
    print("=======================================================")

    cj = http.cookiejar.CookieJar(LocalhostCookiePolicy())
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

    # 1. Connect
    print("1. Requesting /oauth2/connect from Mattermost plugin...")
    req = urllib.request.Request(f"{MATTERMOST_URL}/plugins/{PLUGIN_ID}/oauth2/connect")
    auth_url = ""
    try:
        resp = opener.open(req)
        auth_url = resp.geturl()
    except urllib.error.HTTPError as e:
        auth_url = e.headers.get("Location") or ""

    if not auth_url:
        print("FAILED: Did not receive authorization redirect URL.")
        sys.exit(1)

    print(f"   -> Redirected to Authentik: {auth_url[:70]}...")

    # 2. Authorize in Authentik (do not follow redirect into callback yet)
    print("2. Authorizing in Authentik...")
    cb_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj), NoRedirect())
    data = urllib.parse.urlencode({"user_type": user_type}).encode("utf-8")
    post_req = urllib.request.Request(auth_url, data=data, method="POST")
    cb_url = ""
    try:
        resp = cb_opener.open(post_req)
        cb_url = resp.geturl()
    except urllib.error.HTTPError as e:
        cb_url = e.headers.get("Location") or ""

    if not cb_url:
        print("FAILED: Did not receive callback redirect URL.")
        sys.exit(1)

    print(f"   -> Redirected back to callback: {cb_url[:70]}...")

    # 3. Callback (do not follow redirect so we can inspect Set-Cookie headers directly)
    print("3. Executing callback in Mattermost plugin...")
    cb_req = urllib.request.Request(cb_url)
    try:
        cb_resp = cb_opener.open(cb_req)
        set_cookies = cb_resp.headers.get_all("Set-Cookie") or []
    except urllib.error.HTTPError as e:
        if e.code not in (301, 302, 303, 307, 308):
            raise
        set_cookies = e.headers.get_all("Set-Cookie") or []

    verify_callback_cookie_flags(set_cookies)

    # 4. Check cookies
    cookies: dict[str, str] = {c.name: c.value or "" for c in cj}
    token = cookies.get("MMAUTHTOKEN")
    if not token:
        print("FAILED: MMAUTHTOKEN cookie not issued.")
        sys.exit(1)

    print(f"   -> Received MMAUTHTOKEN: {token[:16]}...")

    cookie_header = "; ".join(f"{k}={v}" for k, v in cookies.items())
    opener.addheaders = [("Cookie", cookie_header)]

    # 5. Verify /api/v4/users/me
    print("4. Fetching authenticated user profile from /api/v4/users/me...")
    user_req = urllib.request.Request(f"{MATTERMOST_URL}/api/v4/users/me")
    user_resp = opener.open(user_req)
    user_data = json.loads(user_resp.read().decode("utf-8"))
    roles = user_data.get('roles', '')

    print("   [SUCCESS] User authenticated successfully:")
    print(f"   - User ID:  {user_data.get('id')}")
    print(f"   - Username: {user_data.get('username')}")
    print(f"   - Email:    {user_data.get('email')}")
    print(f"   - Roles:    {roles}")
    print(f"   - Service:  {user_data.get('auth_service')}")

    # 6. Verify Admin Privileges & Endpoints
    print("5. Verifying Admin authorization & endpoints...")
    csrf_token = cookies.get("MMCSRF", "")
    is_admin = "system_admin" in roles

    if user_type == "admin":
        if not is_admin:
            print("   [FAILED] Expected system_admin role for admin user!")
            sys.exit(1)
        print("   [PASS] User correctly granted system_admin role.")

        # Test Admin Diagnose endpoint
        diag_req = urllib.request.Request(
            f"{MATTERMOST_URL}/plugins/{PLUGIN_ID}/api/v1/admin/diagnose",
            data=b"{}",
            headers={
                "Content-Type": "application/json",
                "X-Requested-With": "XMLHttpRequest",
                "X-CSRF-Token": csrf_token
            },
            method="POST"
        )
        diag_resp = opener.open(diag_req)
        diag_body = json.loads(diag_resp.read().decode("utf-8"))
        if not diag_body.get("success"):
            print("   [FAILED] Admin diagnosis returned failure:", diag_body)
            sys.exit(1)
        print("   [PASS] Admin diagnose endpoint returned 200 OK with all checks passed.")

        # Test Admin LDAP Users endpoint
        ldap_req = urllib.request.Request(f"{MATTERMOST_URL}/plugins/{PLUGIN_ID}/api/v1/admin/ldap-users")
        opener.open(ldap_req)
        print("   [PASS] Admin LDAP endpoint returned 200 OK.")

    else:
        if is_admin:
            print("   [FAILED] Standard user unexpectedly has system_admin role!")
            sys.exit(1)
        print("   [PASS] User correctly restricted to non-admin roles.")

        # Verify non-admin is blocked from diagnose (HTTP 403)
        try:
            diag_req = urllib.request.Request(
                f"{MATTERMOST_URL}/plugins/{PLUGIN_ID}/api/v1/admin/diagnose",
                data=b"{}",
                headers={
                    "Content-Type": "application/json",
                    "X-Requested-With": "XMLHttpRequest",
                    "X-CSRF-Token": csrf_token
                },
                method="POST"
            )
            opener.open(diag_req)
            print("   [FAILED] Non-admin unexpectedly accessed admin diagnose endpoint!")
            sys.exit(1)
        except urllib.error.HTTPError as e:
            if e.code == 403:
                print("   [PASS] Non-admin correctly rejected from admin diagnose endpoint (HTTP 403).")
            else:
                print(f"   [FAILED] Unexpected status code {e.code}")
                sys.exit(1)

        # Verify non-admin is blocked from ldap-users (HTTP 403)
        try:
            ldap_req = urllib.request.Request(f"{MATTERMOST_URL}/plugins/{PLUGIN_ID}/api/v1/admin/ldap-users")
            opener.open(ldap_req)
            print("   [FAILED] Non-admin unexpectedly accessed admin LDAP endpoint!")
            sys.exit(1)
        except urllib.error.HTTPError as e:
            if e.code == 403:
                print("   [PASS] Non-admin correctly rejected from admin LDAP endpoint (HTTP 403).")
            else:
                print(f"   [FAILED] Unexpected status code {e.code}")
                sys.exit(1)

    return opener, cookies, cb_url


def test_invalid_and_replayed_state(replayed_cb_url):
    print("\n>>> Verify Invalid & Replayed OAuth State Rejection")
    for label, url in (
        ("invalid state", f"{MATTERMOST_URL}/plugins/{PLUGIN_ID}/oauth2/callback?code=fake-code&state=invalid.state"),
        ("replayed state", replayed_cb_url),
    ):
        cj = http.cookiejar.CookieJar(LocalhostCookiePolicy())
        cb_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj), NoRedirect())
        try:
            resp = cb_opener.open(urllib.request.Request(url))
            print(f"   [FAILED] Expected HTTP 401 for {label}, got HTTP {resp.status}")
            sys.exit(1)
        except urllib.error.HTTPError as e:
            if e.code != 401:
                print(f"   [FAILED] Expected HTTP 401 for {label}, got HTTP {e.code}")
                sys.exit(1)
        if any(c.name == "MMAUTHTOKEN" and c.value for c in cj):
            print(f"   [FAILED] MMAUTHTOKEN cookie unexpectedly issued for {label}!")
            sys.exit(1)
        print(f"   [PASS] Callback rejected {label} (HTTP 401, no MMAUTHTOKEN).")


def test_slo_logout(opener):
    print("\n>>> Phase 5: Test OIDC Logout Endpoint & Session Revocation")
    logout_opener = urllib.request.build_opener(NoRedirect())
    cookie_header = next((v for k, v in opener.addheaders if k == "Cookie"), "")
    logout_req = urllib.request.Request(
        f"{MATTERMOST_URL}/plugins/{PLUGIN_ID}/oauth2/logout",
        headers={"Cookie": cookie_header},
    )
    location = ""
    try:
        resp = logout_opener.open(logout_req)
        location = resp.geturl()
    except urllib.error.HTTPError as e:
        location = e.headers.get("Location") or ""

    if "/end-session/" not in location or "post_logout_redirect_uri=" not in location:
        print(f"   [FAILED] Expected redirect to end_session_endpoint with post_logout_redirect_uri, got: {location}")
        sys.exit(1)
    print(f"   [PASS] /oauth2/logout redirected to end_session_endpoint: {location}")

    try:
        opener.open(urllib.request.Request(f"{MATTERMOST_URL}/api/v4/users/me"))
        print("   [FAILED] Session remained valid after /oauth2/logout!")
        sys.exit(1)
    except urllib.error.HTTPError as e:
        if e.code == 401:
            print("   [PASS] Session revoked after /oauth2/logout (HTTP 401 on /api/v4/users/me).")
        else:
            print(f"   [FAILED] Unexpected status code after logout: {e.code}")
            sys.exit(1)

    with urllib.request.urlopen(f"{MATTERMOST_URL}/plugins/{PLUGIN_ID}/config") as resp:
        if resp.status != 200:
            print(f"   [FAILED] Plugin /config unhealthy after /oauth2/logout: HTTP {resp.status}")
            sys.exit(1)
    print("   [PASS] Plugin remained healthy after /oauth2/logout (HTTP 200 on /config).")


if __name__ == "__main__":
    user_arg = sys.argv[1] if len(sys.argv) > 1 else "all"
    if user_arg == "admin":
        run_test("admin")
    elif user_arg == "user":
        run_test("user")
    elif user_arg == "demoted":
        run_test("demoted")
    else:
        # Full lifecycle: promote -> bundle/config -> state replay -> demote -> re-promote -> standard user -> SLO logout
        print("\n>>> Phase 1: Test Admin Promotion & Endpoint Privileges")
        admin_opener, _, admin_cb_url = run_test("admin")
        print("\n>>> Verify Public Plugin Config & Webapp Bundle")
        verify_webapp_bundle_and_config(admin_opener, MATTERMOST_URL)
        test_invalid_and_replayed_state(admin_cb_url)
        print("\n>>> Phase 2: Test Admin Revocation & Privilege Stripping")
        run_test("demoted")
        print("\n>>> Phase 3: Test Admin Re-Promotion")
        run_test("admin")
        print("\n>>> Phase 4: Test Standard Non-Admin User")
        user_opener, _, _ = run_test("user")
        test_slo_logout(user_opener)
    print("\nAll end-to-end authentication & authorization tests passed successfully!\n")
