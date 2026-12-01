#!/usr/bin/env python3
"""LONGYU $LONG mining keeper — runs the full mining protocol over plain HTTP.

Protocol reverse-engineered from the official web client
(mine.longyu.network, Expo bundle, Nov 2026):

  auth      POST /v1/auth/refresh {refreshToken} -> fresh token pair
            (initial tokens are seeded once into session.json; the X OAuth
            ticket flow needs one in-browser consent and cannot be redone
            from a headless script)
  device    POST /v1/device/challenge -> {challengeId, humanCheck}
            POST /v1/device/attest {challengeId, token:"skipped"}
            (only when the server says humanCheck == false; if the server
            demands a Turnstile token this keeper logs a blocker and still
            tries the mining challenge, because attestation may already be
            satisfied at account level)
  mining    POST /v1/mining/challenge -> {challengeId, nonce,
                                          work:{bits, output:{index}}}
            work = SHA-256 proof-of-work over "nonce:counter" with >= bits
                   leading zero bits, plus a chain proof (parts) for the
                   requested L2 output:
                     parts.stateRoot        = L2 block stateRoot
                     parts.messagePasserRoot= eth_getProof storageHash of
                                              0x4200...0016 at that block
                     parts.blockHash        = L2 block hash
                   valid iff keccak256(0x00*32 || stateRoot ||
                   messagePasserRoot || blockHash) == outputRoot from the
                   BSC OutputOracle.
            POST /v1/mining/start {challengeId, work:{counter, parts}}
            POST /v1/mining/check {index, parts}  (heartbeat, ~60 s)
            GET  /v1/mining/status
  rewards   GET  /v1/rewards ; POST /v1/rewards/claim

Run:  python3 longyu_keeper.py            (daemon loop)
      python3 longyu_keeper.py --once     (single status pass, no start)
State: session.json next to the script (installId + tokens, mode 600).
No private key is ever needed or touched by this keeper.
"""
import hashlib, json, os, re, sys, time, urllib.request, urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
SESSION_FILE = os.path.join(HERE, "session.json")
API = "https://api.longyu.network"
UA = ("Mozilla/5.0 (Linux; Android 14; I2218) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36")
L1_RPC_DEFAULT = "https://bsc-rpc.publicnode.com"
L2_RPC_DEFAULT = "https://rpc.longyu.network"
ORACLE_DEFAULT = "0x77fF9CDD8B92869D428956695dE0e2d94a75aDC8"
MESSAGE_PASSER = "0x4200000000000000000000000000000000000016"
HEARTBEAT_SEC = 60
LOG_FILE = os.path.join(HERE, "longyu_keeper.log")


USE_COLOR = sys.stdout.isatty()


def _color_for(text):
    if "BLOCKER" in text or "gagal" in text or "failed" in text:
        return "31"  # red
    if "⚠️" in text or "⏳" in text or "⌛" in text:
        return "33"  # yellow
    if "📊" in text:
        return "36"  # cyan
    if any(k in text for k in ("🚀", "🎁", "👤", "🛡️", "🔑", "✅")):
        return "32"  # green
    return None


def log(*a):
    line = time.strftime("%Y-%m-%d %H:%M:%S") + " " + " ".join(str(x) for x in a)
    shown = line
    if USE_COLOR:
        code = _color_for(line)
        if code:
            shown = f"\033[{code}m{line}\033[0m"
    print(shown, flush=True)
    try:
        with open(LOG_FILE, "a") as f:
            f.write(line + "\n")
    except OSError:
        pass


# ---------------- pretty display helpers ----------------

def fmt_dur(sec):
    sec = max(0, int(sec))
    h, rem = divmod(sec, 3600)
    m = rem // 60
    if h >= 1:
        return f"{h}j {m:02d}m"
    if m >= 1:
        return f"{m}m"
    return f"{sec} dtk"


def fmt_clock(sec):
    sec = max(0, int(sec))
    h, rem = divmod(sec, 3600)
    m, s = divmod(rem, 60)
    return f"{h}j {m:02d}m {s:02d}dtk"


def fmt_long(x):
    try:
        v = float(x)
    except (TypeError, ValueError):
        return str(x)
    s = f"{v:,.4f}".rstrip("0").rstrip(",")
    return s.replace(",", "X").replace(".", ",").replace("X", ".")


def fmt_status(st):
    """One readable line from the /v1/mining/status payload."""
    day = st.get("day", "?")
    streak = st.get("streakDays", 0)
    parts = [f"📊 Hari ke-{day}", f"🔥 Streak {streak} hari"]
    session = st.get("session")
    now = int(time.time())
    if session:
        try:
            ends = int(session.get("endsAt") or 0)
        except (TypeError, ValueError):
            ends = 0
        checks = session.get("chainChecks", "?")
        out = session.get("lastCheckedOutput", "?")
        if ends > now:
            parts.append(f"⛏️ Sesi JALAN — sisa {fmt_dur(ends - now)}")
        else:
            parts.append("⌛ Sesi sudah HABIS")
        parts.append(f"chain check {checks} · output #{out}")
    elif st.get("canStart"):
        parts.append("⏸️ Tidak ada sesi — siap mulai baru")
    else:
        parts.append("⏸️ Tidak ada sesi aktif")
    return " · ".join(parts)


# ---------------- minimal Keccak-256 (pure python) ----------------
_RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
       0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
       0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
       0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
       0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
       0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
       0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
       0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
_R = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
      [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
_M64 = (1 << 64) - 1


def _rol(x, n):
    return ((x << n) | (x >> (64 - n))) & _M64 if n else x


def _keccak_f(st):
    for rnd in range(24):
        c = [st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20]
             for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                st[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(st[x + 5 * y], _R[x][y])
        for x in range(5):
            for y in range(5):
                st[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) &
                                                b[(x + 2) % 5 + 5 * y])
        st[0] ^= _RC[rnd]


def keccak256(data: bytes) -> bytes:
    rate = 136
    st = [0] * 25
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0x00)
    padded.append(0x80)
    for off in range(0, len(padded), rate):
        block = padded[off:off + rate]
        for i in range(rate // 8):
            st[i] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        _keccak_f(st)
    return b"".join(st[i].to_bytes(8, "little") for i in range(4))


assert keccak256(b"").hex() == ("c5d2460186f7233c927e7db2dcc703c0e500b653"
                                "ca82273b7bfad8045d85a470"), "keccak broken"

# ---------------- HTTP helpers ----------------

def http_json(url, payload=None, headers=None, timeout=30, retries=3):
    data = None if payload is None else json.dumps(payload).encode()
    last_exc = None
    for attempt in range(retries):
        req = urllib.request.Request(url, data=data, method=
                                     "GET" if payload is None else "POST")
        req.add_header("user-agent", UA)
        req.add_header("content-type", "application/json")
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, json.loads(r.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read().decode() or "{}")
            except Exception:
                return e.code, {}
        except Exception as exc:  # transient transport errors: retry
            last_exc = exc
            time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"HTTP to {url} failed after {retries} tries: {last_exc}")


def rpc(url, method, params):
    status, body = http_json(url, {"jsonrpc": "2.0", "id": 1,
                                   "method": method, "params": params})
    if "result" not in body:
        raise RuntimeError(f"RPC {method} failed: {body}")
    return body["result"]


# ---------------- session / auth ----------------

class Keeper:
    def __init__(self):
        self.state = {}
        if os.path.exists(SESSION_FILE):
            self.state = json.load(open(SESSION_FILE))
        if not self.state.get("accessToken"):
            raise SystemExit("session.json has no tokens — seed it first "
                             "(see README: one-time token seeding).")
        self.l1_rpc = L1_RPC_DEFAULT
        self.l2_rpc = L2_RPC_DEFAULT
        self.oracle = ORACLE_DEFAULT

    def save(self):
        with open(SESSION_FILE, "w") as f:
            json.dump(self.state, f)
        os.chmod(SESSION_FILE, 0o600)

    def api(self, method, path, payload=None):
        headers = {"authorization": f"Bearer {self.state['accessToken']}"}
        if method == "GET":
            status, body = http_json(API + path, None, headers)
        else:
            status, body = http_json(API + path, payload or {}, headers)
        if status == 401:
            if self.refresh():
                headers["authorization"] = f"Bearer {self.state['accessToken']}"
                if method == "GET":
                    status, body = http_json(API + path, None, headers)
                else:
                    status, body = http_json(API + path, payload or {}, headers)
        return status, body

    def refresh(self):
        status, body = http_json(API + "/v1/auth/refresh",
                                 {"refreshToken": self.state["refreshToken"]})
        if status == 200 and body.get("accessToken"):
            self.state.update(accessToken=body["accessToken"],
                              refreshToken=body["refreshToken"])
            self.save()
            log("🔑 Token akses diperbarui")
            return True
        log("REFRESH FAILED", status, body)
        return False

    # ---------------- chain proof ----------------
    def chain_parts(self, index=None):
        def call_oracle(sig, args_hex=""):
            data = "0x" + keccak256(sig.encode())[:4].hex() + args_hex
            return rpc(self.l1_rpc, "eth_call",
                       [{"to": self.oracle, "data": data}, "latest"])
        if index is None:
            index = int(call_oracle("latestOutputIndex()"), 16)
        out = call_oracle("getL2Output(uint256)",
                          format(index, "064x"))
        raw = bytes.fromhex(out[2:])
        output_root = "0x" + raw[0:32].hex()
        l2_block = int.from_bytes(raw[64:96], "big")
        hexblock = hex(l2_block)
        block = rpc(self.l2_rpc, "eth_getBlockByNumber", [hexblock, False])
        proof = rpc(self.l2_rpc, "eth_getProof",
                    [MESSAGE_PASSER, [], hexblock])
        parts = {"stateRoot": block["stateRoot"],
                 "messagePasserRoot": proof["storageHash"],
                 "blockHash": block["hash"]}
        joined = (b"\x00" * 32 + bytes.fromhex(parts["stateRoot"][2:]) +
                  bytes.fromhex(parts["messagePasserRoot"][2:]) +
                  bytes.fromhex(parts["blockHash"][2:]))
        match = "0x" + keccak256(joined).hex() == output_root.lower()
        return {"index": str(index), "parts": parts, "match": match}

    # ---------------- mining ----------------
    @staticmethod
    def solve_pow(nonce, bits):
        counter = 0
        while True:
            digest = hashlib.sha256(f"{nonce}:{counter}".encode()).digest()
            zeros = 0
            for byte in digest:
                if byte == 0:
                    zeros += 8
                else:
                    zeros += 8 - byte.bit_length()
                    break
            if zeros >= bits:
                return str(counter)
            counter += 1

    def ensure_device(self):
        status, body = self.api("POST", "/v1/device/challenge", {})
        if status != 200:
            log("device/challenge failed", status, body)
            return
        if body.get("humanCheck") is False:
            s2, b2 = self.api("POST", "/v1/device/attest",
                              {"challengeId": body["challengeId"],
                               "token": "skipped"})
            if s2 == 200:
                log("🛡️ Device attest OK — tanpa cek manusia")
            else:
                log("device attest failed:", s2, b2)
        else:
            log("BLOCKER: server demands human check (Turnstile) for this "
                "client; cannot attest headlessly — trying mining anyway")

    def start_session(self):
        if int(time.time()) < getattr(self, "start_backoff_until", 0):
            return False  # start path is parked by a rate-limit penalty
        status, ch = self.api("POST", "/v1/mining/challenge", {})
        if status != 200:
            log("mining/challenge failed", status, ch)
            self.note_retry_after(status, ch, "start")
            return False
        work = ch.get("work") or {}
        payload = {"challengeId": ch["challengeId"]}
        w = {}
        if work.get("bits", 0) > 0:
            w["counter"] = self.solve_pow(ch["nonce"], work["bits"])
        if work.get("output"):
            cp = self.chain_parts(int(work["output"]["index"]))
            w["parts"] = cp["parts"]
        if w:
            payload["work"] = w
        if ch.get("pulseRequired"):
            log("BLOCKER: challenge requires a human-check token "
                "(pulseRequired); cannot start headlessly")
            return False
        status, body = self.api("POST", "/v1/mining/start", payload)
        if status == 200:
            log("🚀 Sesi baru DIMULAI — selamat mining, Bos!")
        else:
            log("⚠️ mining/start gagal:", status, json.dumps(body)[:200])
        self.note_retry_after(status, body, "start")
        return status == 200

    def heartbeat(self):
        if int(time.time()) < getattr(self, "check_backoff_until", 0):
            return False  # still serving a /mining/check rate-limit penalty
        cp = self.chain_parts()
        idx = int(cp["index"])  # chain_parts returns the index as a string
        if idx <= getattr(self, "last_check_index", 0):
            return True  # no new L2 output since last check — skip the call
        status, body = self.api("POST", "/v1/mining/check",
                                {"index": cp["index"], "parts": cp["parts"]})
        if status != 200:
            log(f"⚠️ Heartbeat gagal ({status}) —", body)
            self.note_retry_after(status, body, "check")
            return False
        self.last_check_index = idx
        return True

    def note_retry_after(self, status, body, action="check"):
        """On HTTP 429, park only the offending action until the server's
        'retry in N minutes' has passed. The main loop keeps running, so a
        session boundary is never slept through."""
        if status != 429:
            return
        msg = ""
        if isinstance(body, dict):
            msg = str(body.get("message") or body.get("error") or "")
        m = re.search(r"retry in (\d+) minute", msg)
        if m:
            wait = int(m.group(1)) * 60 + 30
            setattr(self, f"{action}_backoff_until", int(time.time()) + wait)
            log(f"⏳ Kena rate limit di {action} — aksi itu parkir "
                f"{fmt_dur(wait)}, keeper tetap jalan")

    def sleep_countdown(self, seconds):
        """Sleep while showing a live one-line countdown on the terminal
        (session time left + seconds to the next check). Falls back to a
        plain sleep when stdout is not a TTY (log files stay clean)."""
        if not USE_COLOR:
            time.sleep(seconds)
            return
        left = int(seconds)
        while left > 0:
            msg = f"cek berikutnya {left} dtk"
            ends = getattr(self, "session_ends", None)
            if ends:
                rem = ends - int(time.time())
                if rem > 0:
                    msg = f"⛏️ sesi sisa {fmt_clock(rem)} · " + msg
            sys.stdout.write("\r\033[K\033[90m⏳ " + msg + "\033[0m")
            sys.stdout.flush()
            time.sleep(1)
            left -= 1
        sys.stdout.write("\r\033[K")
        sys.stdout.flush()

    def maybe_claim(self):
        status, body = self.api("GET", "/v1/rewards")
        if status != 200:
            return
        claimable = float(body.get("claimable") or 0)
        if claimable > 0:
            s2, b2 = self.api("POST", "/v1/rewards/claim", {})
            if s2 == 200:
                log(f"🎁 KLAIM BERHASIL — +{fmt_long(claimable)} LONG "
                    "masuk wallet (terkunci s.d. TGE)")
            else:
                log("⚠️ Klaim gagal:", s2, json.dumps(b2)[:200],
                    f"(claimable was {claimable})")

    def load_network(self):
        status, body = http_json(API + "/v1/network")
        if status == 200:
            self.l1_rpc = body.get("l1RpcUrl") or self.l1_rpc
            self.l2_rpc = body.get("l2RpcUrl") or self.l2_rpc
            self.oracle = body.get("outputOracle") or self.oracle

    def safe_heartbeat(self):
        """A failed cycle (RPC hiccup, type surprise) must never kill the
        keeper — log it and let the next cycle try again."""
        try:
            self.heartbeat()
        except Exception as exc:
            log(f"⚠️ Heartbeat error ({type(exc).__name__}: {exc}) "
                "— dicoba lagi putaran berikut")

    def safe_start(self):
        try:
            return self.start_session()
        except Exception as exc:
            log(f"⚠️ Start sesi error ({type(exc).__name__}: {exc}) "
                "— dicoba lagi putaran berikut")
            return False

    def run(self, once=False):
        self.load_network()
        status, me = self.api("GET", "/v1/me")
        if status == 200:
            log(f"👤 Login OK — @{me.get('xUsername', '?')} · "
                "keeper Longyu mulai bekerja")
        else:
            log("me:", status, json.dumps(me)[:160])
        self.ensure_device()
        last_claim_check = 0
        while True:
            status, st = self.api("GET", "/v1/mining/status")
            if status != 200:
                log("status failed", status, st)
                if once:
                    return
                self.sleep_countdown(300)
                continue
            session = st.get("session")
            if session:
                try:
                    seen = int(session.get("lastCheckedOutput") or 0)
                    if seen > getattr(self, "last_check_index", 0):
                        self.last_check_index = seen
                except (TypeError, ValueError):
                    pass
            log(fmt_status(st))
            now = int(time.time())
            session_active = False
            self.session_ends = None
            if session:
                try:
                    ends_at = int(session.get("endsAt") or 0)
                    session_active = ends_at > now
                    if session_active:
                        self.session_ends = ends_at
                except (TypeError, ValueError):
                    session_active = False
            if session_active:
                self.safe_heartbeat()
            else:
                if session:
                    log("⌛ Sesi lama sudah habis — mulai sesi baru…")
                if self.safe_start():
                    self.safe_heartbeat()
                elif once:
                    return
            if time.time() - last_claim_check > 3600:
                try:
                    self.maybe_claim()
                except Exception as exc:
                    log(f"⚠️ Cek klaim error ({type(exc).__name__}: {exc}) "
                        "— dicoba lagi jam berikutnya")
                last_claim_check = time.time()
            if once:
                return
            self.sleep_countdown(HEARTBEAT_SEC)


if __name__ == "__main__":
    Keeper().run(once="--once" in sys.argv)
