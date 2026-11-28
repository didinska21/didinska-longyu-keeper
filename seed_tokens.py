#!/usr/bin/env python3
"""One-time Longyu token seeder.

Drives the REAL Longyu web app in a real Chromium (Playwright) through its
own "Continue with X" flow, with Bos's saved X session cookies injected so
the X consent screen is already signed in. The app itself exchanges the
ticket and stores the token pair in localStorage; this script reads
`longyu.tokens` + `longyu.installId` from the page and writes session.json
(mode 600) for longyu_keeper.py. No token values are printed.
"""
import json, os, sys, urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
_LOCAL_COOKIES = os.path.join(HERE, "x_cookies.json")
COOKIE_FILE = (_LOCAL_COOKIES if os.path.exists(_LOCAL_COOKIES) else
               os.path.expanduser("~/workspace/x-session/x_cookies.json"))
OUT_FILE = os.path.join(HERE, "session.json")

from playwright.sync_api import sync_playwright


def _proxy_from_url(raw):
    u = urllib.parse.urlparse(raw)
    proxy = {"server": f"{u.scheme}://{u.hostname}:{u.port}"}
    if u.username:
        proxy["username"] = urllib.parse.unquote(u.username)
    if u.password:
        proxy["password"] = urllib.parse.unquote(u.password)
    return proxy


def main() -> int:
    headed = "--headed" in sys.argv
    cookies = json.load(open(COOKIE_FILE))
    with sync_playwright() as p:
        proxy = None
        if "--proxy-stdin" in sys.argv:
            line = sys.stdin.readline().strip()
            if line:
                proxy = _proxy_from_url(line)
        if proxy is None:
            pfile = os.path.join(HERE, "proxy.txt")
            if os.path.exists(pfile):
                line = open(pfile).read().strip().splitlines()
                if line and line[0].strip():
                    proxy = _proxy_from_url(line[0].strip())
                    print("proxy loaded from proxy.txt")
        if proxy is None:
            raw = os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY")
            if raw and "hatch-egress" not in raw:
                proxy = _proxy_from_url(raw)
        browser = p.chromium.launch(headless=not headed, proxy=proxy)
        ctx = browser.new_context(
            locale="en-US",
            user_agent=("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                        "AppleWebKit/537.36 (KHTML, like Gecko) "
                        "Chrome/131.0.0.0 Safari/537.36"))
        jar = []
        for domain in (".x.com", ".twitter.com"):
            jar.append({"name": "auth_token", "value": cookies["auth_token"],
                        "domain": domain, "path": "/", "httpOnly": True,
                        "secure": True})
            jar.append({"name": "ct0", "value": cookies["ct0"],
                        "domain": domain, "path": "/", "secure": True})
        ctx.add_cookies(jar)
        page = ctx.new_page()
        netlog = []
        authorize_url = [None]

        def on_request(req):
            if "x.com/i/oauth2/authorize" in req.url:
                authorize_url[0] = req.url

        def on_response(resp):
            if len(netlog) < 25 and ("x.com" in resp.url or
                                     "twimg.com" in resp.url):
                netlog.append(f"resp {resp.status} {resp.url[:110]}")

        def on_failed(req):
            if len(netlog) < 25:
                netlog.append(f"FAILED {req.failure} {req.url[:110]}")

        page.on("request", on_request)
        page.on("response", on_response)
        page.on("requestfailed", on_failed)
        page.goto("https://mine.longyu.network/", wait_until="domcontentloaded",
                  timeout=60000)
        page.wait_for_timeout(3000)
        btn = page.get_by_text("Continue with X")
        btn.first.wait_for(state="visible", timeout=30000)
        print("sign-in page loaded; clicking Continue with X")
        btn.first.click()
        page.wait_for_url("**x.com/i/oauth2/authorize**", timeout=60000)
        print("on X consent page")
        msgs = []
        page.on("console", lambda m: msgs.append(f"console:{m.type}:{m.text[:120]}"))
        page.on("pageerror", lambda e: msgs.append(f"pageerror:{str(e)[:160]}"))
        try:
            page.wait_for_load_state("networkidle", timeout=60000)
        except Exception:
            print("networkidle timeout (continuing)")
        clicked = None
        for attempt in range(12):
            page.wait_for_timeout(5000)
            for label in ("Authorize app", "Izinkan aplikasi", "Authorize",
                          "Allow", "Izinkan", "Continue", "Lanjutkan"):
                cand = page.get_by_role("button", name=label)
                if cand.count() == 0:
                    cand = page.get_by_text(label, exact=True)
                if cand.count() > 0:
                    try:
                        cand.first.click(timeout=5000)
                        clicked = label
                        break
                    except Exception:
                        continue
            if clicked:
                break
            print(f"  attempt {attempt + 1}: no button yet, "
                  f"buttons={page.locator('button').count()}, "
                  f"body_len={len(page.content())}")
        if not clicked and authorize_url[0]:
            print("page stayed empty; retrying authorize URL in a fresh tab")
            page2 = ctx.new_page()
            page2.on("response", on_response)
            page2.on("requestfailed", on_failed)
            try:
                resp = page2.goto(authorize_url[0],
                                  wait_until="domcontentloaded", timeout=60000)
                print("direct goto status:", resp.status if resp else None)
            except Exception as e:
                print("direct goto error:", str(e)[:200])
            for attempt in range(6):
                page2.wait_for_timeout(5000)
                for label in ("Authorize app", "Izinkan aplikasi",
                              "Authorize", "Allow", "Izinkan"):
                    cand = page2.get_by_role("button", name=label)
                    if cand.count() == 0:
                        cand = page2.get_by_text(label, exact=True)
                    if cand.count() > 0:
                        try:
                            cand.first.click(timeout=5000)
                            clicked = label
                            page = page2
                            break
                        except Exception:
                            continue
                if clicked:
                    break
                print(f"  retry {attempt + 1}: buttons="
                      f"{page2.locator('button').count()}, "
                      f"body_len={len(page2.content())}")
        if not clicked:
            texts = []
            try:
                texts = page.locator("button").all_inner_texts()
            except Exception:
                pass
            print("NO authorize button found. Buttons on page:", texts)
            print("final URL:", page.url)
            print("page title:", page.title())
            print("content head:", page.content()[:800].replace("\n", " "))
            print("console tail:", msgs[-6:])
            print("netlog:", netlog)
            page.screenshot(path=os.path.join(HERE, "seed_fail.png"))
            browser.close()
            return 1
        print("consent clicked via button:", clicked)
        print("waiting for tokens in localStorage")
        tokens_raw = None
        for _ in range(60):
            page.wait_for_timeout(1000)
            try:
                tokens_raw = page.evaluate(
                    "() => localStorage.getItem('longyu.tokens')")
            except Exception:
                tokens_raw = None
            if tokens_raw:
                break
        if not tokens_raw:
            print("FAILED: no tokens after 60s; final URL:", page.url)
            page.screenshot(path=os.path.join(HERE, "seed_fail.png"))
            browser.close()
            return 1
        tokens = json.loads(tokens_raw)
        install_id = page.evaluate(
            "() => localStorage.getItem('longyu.installId')")
        state = {"installId": install_id,
                 "accessToken": tokens["accessToken"],
                 "refreshToken": tokens["refreshToken"]}
        with open(OUT_FILE, "w") as f:
            json.dump(state, f)
        os.chmod(OUT_FILE, 0o600)
        print("session.json written (0600); installId present:",
              bool(install_id))
        browser.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
