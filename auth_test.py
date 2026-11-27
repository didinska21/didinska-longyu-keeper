#!/usr/bin/env python3
"""Longyu auth probe: full X OAuth ticket flow from a plain HTTP client.
Obtains Longyu API tokens using the saved X session cookies, verifies the
account, and probes device-attest + mining-challenge WITHOUT starting a
session. Tokens are saved to session.json (mode 600) next to this script;
no token values are printed.
"""
import base64, hashlib, json, os, re, secrets, sys, urllib.parse, uuid

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
COOKIE_FILE = os.path.expanduser("~/workspace/x-session/x_cookies.json")
SESSION_FILE = os.path.join(HERE, "session.json")
API = "https://api.longyu.network"
UA = ("Mozilla/5.0 (Linux; Android 14; I2218) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36")


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def load_x_session() -> requests.Session:
    cookies = json.load(open(COOKIE_FILE))
    s = requests.Session()
    s.headers.update({"user-agent": UA})
    for domain in (".x.com", ".twitter.com"):
        s.cookies.set("auth_token", cookies["auth_token"], domain=domain)
        s.cookies.set("ct0", cookies["ct0"], domain=domain)
    s.headers.update({"x-csrf-token": cookies["ct0"]})
    return s


def main() -> int:
    state = {}
    if os.path.exists(SESSION_FILE):
        state = json.load(open(SESSION_FILE))
    install_id = state.get("installId") or str(uuid.uuid4())

    verifier = secrets.token_hex(32)
    challenge = b64url(hashlib.sha256(verifier.encode()).digest())

    api = requests.Session()
    api.headers.update({"user-agent": UA, "content-type": "application/json"})

    r = api.post(f"{API}/v1/auth/x/start", json={
        "appChallenge": challenge, "purpose": "sign-in", "client": "web"})
    print("auth/x/start:", r.status_code)
    if r.status_code != 200:
        print("body:", r.text[:300]); return 1
    authorize_url = r.json().get("authorizeUrl")
    if not authorize_url:
        print("no authorizeUrl:", r.text[:300]); return 1
    print("authorize host:", urllib.parse.urlparse(authorize_url).netloc)

    xs = load_x_session()
    ticket = None
    resp = xs.get(authorize_url, allow_redirects=False, timeout=30)
    print("x authorize GET:", resp.status_code)
    hops = 0
    while resp.status_code in (301, 302, 303, 307, 308) and hops < 8:
        loc = resp.headers.get("Location", "")
        frag = urllib.parse.urlparse(loc).fragment
        params = urllib.parse.parse_qs(frag)
        if "ticket" in params:
            ticket = params["ticket"][0]
            print("ticket captured from redirect to",
                  urllib.parse.urlparse(loc).netloc)
            break
        if "mine.longyu.network" in loc and "error" in params:
            print("x flow error:", params.get("error")); return 1
        resp = xs.get(urllib.parse.urljoin(str(resp.url), loc),
                      allow_redirects=False, timeout=30)
        hops += 1
        print("  hop", hops, "->", urllib.parse.urlparse(str(resp.url)).netloc,
              resp.status_code)
    if not ticket and resp.status_code == 200:
        html = resp.text
        m = re.search(r'<form[^>]+action="([^"]+)"[^>]*>(.*?)</form>', html, re.S)
        if not m:
            print("consent page without form; title:",
                  (re.search(r"<title>(.*?)</title>", html) or [None, "?"])[1])
            print("snippet:", re.sub(r"\s+", " ", html)[:400]); return 1
        action, body_html = m.group(1), m.group(2)
        fields = {}
        for name, val in re.findall(
                r'<input[^>]+name="([^"]+)"[^>]+value="([^"]*)"', body_html):
            fields[name] = val
        for name, val in re.findall(
                r'<input[^>]+value="([^"]*)"[^>]+name="([^"]+)"', body_html):
            fields.setdefault(name, val)
        fields["approval"] = "true"
        print("consent form fields:", sorted(fields.keys()))
        resp2 = xs.post(urllib.parse.urljoin("https://x.com", action),
                        data=fields, allow_redirects=False, timeout=30)
        print("consent POST:", resp2.status_code)
        loc = resp2.headers.get("Location", "")
        frag = urllib.parse.urlparse(loc).fragment
        params = urllib.parse.parse_qs(frag)
        if "ticket" in params:
            ticket = params["ticket"][0]
            print("ticket captured after consent")
        else:
            print("consent redirect:", loc[:160]); return 1
    if not ticket:
        print("no ticket obtained; last status:", resp.status_code); return 1

    r = api.post(f"{API}/v1/auth/x/finish", json={
        "ticket": ticket, "appVerifier": verifier, "installId": install_id,
        "platform": "web"})
    print("auth/x/finish:", r.status_code)
    if r.status_code != 200:
        print("body:", r.text[:300]); return 1
    tokens = r.json()
    state.update({"installId": install_id,
                  "accessToken": tokens["accessToken"],
                  "refreshToken": tokens["refreshToken"]})
    with open(SESSION_FILE, "w") as f:
        json.dump(state, f)
    os.chmod(SESSION_FILE, 0o600)
    print("tokens saved to session.json (0600)")

    api.headers.update({"authorization": f"Bearer {tokens['accessToken']}"})
    me = api.get(f"{API}/v1/me")
    print("/v1/me:", me.status_code,
          json.dumps(me.json())[:220] if me.status_code == 200 else me.text[:200])
    st = api.get(f"{API}/v1/mining/status")
    print("/v1/mining/status:", st.status_code,
          json.dumps(st.json())[:220] if st.status_code == 200 else st.text[:200])

    ch = api.post(f"{API}/v1/device/challenge", json={})
    print("/v1/device/challenge:", ch.status_code, ch.text[:220])
    if ch.status_code == 200:
        cj = ch.json()
        print("  humanCheck =", cj.get("humanCheck"))
        if cj.get("humanCheck") is False:
            at = api.post(f"{API}/v1/device/attest", json={
                "challengeId": cj["challengeId"], "token": "skipped"})
            print("/v1/device/attest (skipped):", at.status_code, at.text[:200])

    mc = api.post(f"{API}/v1/mining/challenge", json={})
    print("/v1/mining/challenge:", mc.status_code, mc.text[:300])
    return 0


if __name__ == "__main__":
    sys.exit(main())
