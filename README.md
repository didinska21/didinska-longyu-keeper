# LONGYU $LONG Mining Keeper

Keeper otomatis mining $LONG (mine.longyu.network) untuk VPS. Protokolnya
hasil reverse-engineering bundle web resmi Longyu: auth tiket X + PKCE,
device attest, proof-of-work SHA-256, chain proof OutputOracle (BSC), dan
klaim settlement — semua jalan lewat API + RPC publik, tanpa browser dan
**tanpa private key wallet** (keeper tidak pernah menyentuh kunci).

## Isi

- `longyu_keeper.py` — keeper utama (Python 3, hanya stdlib, termasuk
  implementasi Keccak-256 murni).
- `auth_test.py` — alat diagnostik seeding token (tidak dipakai di VPS).
- `seed_tokens.py` — seeder token SATU KALI (Playwright + Chromium):
  menjalankan alur "Continue with X" asli di browser beneran memakai
  cookie sesi X (`x_cookies.json`, tidak ikut repo), lalu menyimpan
  token API ke `session.json`.
- `session.json` — **tidak ikut repo** (rahasia). Berisi installId + token
  API; dibuat sekali saat seeding, lalu token diperbarui sendiri lewat
  refresh token.

## Cara kerja

1. Refresh token otomatis bila API membalas 401.
2. Device challenge: bila server tidak menuntut human-check, attest dengan
   token `skipped` (sama seperti klien web saat device check lolos
   otomatis). Bila server menuntut Turnstile, keeper mencatat BLOCKER di
   log dan tetap mencoba mining challenge.
3. Tidak ada sesi aktif → ambil mining challenge, kerjakan PoW
   (`sha256("nonce:counter")` dengan leading zero bits sesuai permintaan)
   + chain proof (output root L2 direkonstruksi dari OutputOracle BSC dan
   diverifikasi lokal), lalu start sesi.
4. Heartbeat ±60 detik: chain proof terbaru ke `/v1/mining/check`.
   Mesin chain proof terverifikasi live 27 Nov 2026 (output index 541,
   match dengan oracle).
5. Cek `/v1/rewards` tiap jam; klaim bila `claimable > 0`.

## Pasang di VPS

```bash
git clone https://github.com/didinska21/didinska-longyu-keeper.git
cd didinska-longyu-keeper
# SEKALI SAJA — seeding token (butuh x_cookies.json dari Potato di folder ini):
python3 -m venv .venv && .venv/bin/pip install playwright==1.56.0
.venv/bin/playwright install chromium
.venv/bin/python seed_tokens.py        # menghasilkan session.json
rm x_cookies.json                      # cookie X tidak diperlukan lagi
chmod 600 session.json
python3 longyu_keeper.py --once   # tes sekali jalan
screen -dmS longyu bash -c 'cd ~/didinska-longyu-keeper && python3 longyu_keeper.py > keeper.out 2>&1'
tail -f longyu_keeper.log
```

## Batasan jujur

- Seeding token awal butuh SATU kali persetujuan OAuth X di browser
  (tiket sekali-pakai; tidak bisa dari script headless). Selama refresh
  token hidup, keeper mandiri. Bila refresh mati, keeper berhenti dan
  log meminta seeding ulang.
- Bila server menyalakan human-check (Turnstile) untuk sesi baru atau
  `pulseRequired` pada challenge, start sesi bisa tertahan; keeper
  mencatatnya sebagai BLOCKER, tidak memalsukan token captcha.
- Program mining 30 hari (± berakhir 23 Des 2026); hasil terkunci
  sampai TGE.
