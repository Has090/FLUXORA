# FLUXORA — Entropy Quality Assessment & Key Generation Tool

Physical Entropy Conditioning, Quality Gating, and Key Vault System.

A desktop application (Windows / Linux / macOS) that collects **real physical randomness** from the computer's **webcam** and **enabled microphone**, **verifies randomness quality using statistical metrics and machine learning before hashing**, blocks predictable sources, conditions approved entropy via RFC 5869 HKDF-SHA256, and demonstrates why weak randomness fails against brute-force attacks.

---

## 5-Stage Pipeline (Proposal Modules)

| Tab | Proposal Module | What Happens |
|---|---|---|
| **1. Harvest** | Sensor Ingestion & Pre-Processing | Streams least-significant-bit (LSB) noise from **Webcam** frame differences (with live camera view & LSB bitplane noise map) and **enabled Microphone** 16-bit PCM audio (with live dBFS VU meter). Supports arbitrary-duration live harvesting with rolling SHA-256 digests or single quick 4,096-byte capture. |
| **2. Analyze** | Statistical Quality Analyzer + Security Gate | Computes Shannon entropy, min-entropy, bit balance, and 64-byte windowed features (mean, variance, lag-1 autocorrelation). The **default gatekeeper is always on**: a source passes only if `min-entropy >= 4.5 bits/byte` (live-adjustable) **and** it clears the **NIST SP 800-90B health tests** (Repetition Count Test + Adaptive Proportion Test). One optional **second option, Isolation Forest**, is enabled by default to add an unsupervised ML anomaly check on top (the source must then also keep `>= 85%` inlier windows). Visual gate cards and plots show byte uniformity and the window feature space. |
| **3. Key Vault** | Cryptographic Extraction & Key Vault | Locked unless at least one source passes Step 2. Concatenates approved raw bytes as Input Keying Material (IKM) and derives an **AES-256 key**, an **ECDSA P-256 key pair**, and a **128-bit signature nonce** via **HKDF-SHA256**. Includes a **live animated AES-256-GCM encrypt / decrypt walkthrough** (with a tamper test and custom messages), PEM public-key export, and passphrase-encrypted `.evault` storage (`Scrypt + AES-256-GCM`). |
| **4. Attack & NIST** | NIST Benchmark & Low-Entropy Exploit | Runs **NIST SP 800-22** tests (Frequency Monobit, Runs, Block Frequency; pass if `p >= 0.01`) side-by-side on raw hardware bytes vs. HKDF output, and executes a live `2^20` (1,048,576 candidate) brute-force search cracking an unverified 20-bit seed key in ~1s while the gate-approved HKDF key resists search. |
| **5. Key Vault & Custody** | Threshold Key Protection & Lifecycle Management | Downstream of Module 3, splits derived keys via custom **Shamir's Secret Sharing (`k`-of-`n`)** over `GF(2^8)`, wraps each share using **Argon2id + AES-256-GCM** (`.eshare`), and manages key **TTL expiration**, **manual revocation**, and **key rotation** in a SQLite metadata vault storing **zero plaintext keys**, with interactive demos for 3-of-5 recovery, `k - 1` theft resistance, single-byte tamper detection, and lifecycle rotation. |

Additional features: offline-bundled modern WebView2 desktop UI (also opens in browser), Markdown session audit report export (never writes secret keys), non-blocking toast notifications, masked-by-default secrets, and **Security Gate Demo toggles** simulating covered-camera / silent-mic zero streams.

---

## Run It

Requires Python 3.10 or newer (tested on Python 3.11–3.13).

- **Windows:** double-click `run_windows.bat` (automatically sets up `.venv` and installs dependencies on first run).
- **Linux / macOS:** `./run.sh` (Linux audio requires PortAudio: `sudo apt install libportaudio2`).

**Command Line:**
```bash
python -m venv .venv
.venv\Scripts\activate          # Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt

# Launch modern native desktop window (default):
python main.py

# Launch directly in your default web browser:
python main.py --browser

# Launch legacy PyQt5 desktop UI:
python main.py --qt

# Run headless pipeline self-test:
python main.py --selftest
```

---

## Suggested Presentation Demo Flow

1. **1. Harvest**: Confirm your webcam and enabled microphone are ticked, then click **Start Live Harvest**. Watch the **Camera Frame** alongside the green **LSB Noise Map**, speak or tap near the mic to animate the **dBFS VU Meter**, and observe the **Master Rolling SHA-256 Digest** updating in real time. Click **Stop & Finalize** and then **Analyze Session →**.
2. **2. Analyze**: Show the visual gate cards and inspect the table & charts — genuine sensor noise stays flat across the byte histogram and forms a cloud around the ideal-random centre in the window feature plot (`PASS`). Optionally flip on the **second option: Isolation Forest** to add the ML anomaly check and see any flagged windows turn red.
3. **Test Gate Rejection**: Return to **1. Harvest**, tick *Simulate covered camera* (or physically cover the lens), harvest again, and show **2. Analyze** marking the camera **`BLOCKED`** with its window plot collapsing to a single dot far from the ideal centre.
4. **3. Key Vault**: Click **Derive Cryptographic Keys (HKDF-SHA256)**. Point out that only the approved source(s) entered the IKM, reveal a key, then watch the **AES-256-GCM** card play the encryption and decryption live (message bytes, counter blocks, keystream, XOR, authentication tag, tag check, decrypt). Press **Tamper test (flip 1 bit)** to see GCM reject a modified ciphertext, or save an encrypted `.evault` file.
5. **4. Attack & NIST**: Compare the **NIST SP 800-22** p-values, then run **Execute 2^20 Brute-Force Exploit**: the unverified 20-bit weak key is **COMPROMISED** and plaintext exposed in ~1s, while the gated HKDF key remains **SECURE / SURVIVED**.
6. **5. Key Vault & Custody**: Split the Module 3 derived key into `5` Argon2id + AES-256-GCM encrypted shares (`k = 3`), reconstruct it with any 3 valid shares, run the `2`-share **Theft Resistance** demo (0 key leakage), run **Single-Byte Tamper Detection** (AES-256-GCM rejection), then **Revoke / Expire** the key to prove blocked access and **Rotate** to a fresh active key version.
7. Click **Export Report** in the header to save a clean Markdown summary of all measurements.

---

## Project Layout

```text
main.py                 Application entry point (WebView2 / --browser / --qt / --selftest)
core/                   Pure backend logic (organized by module)
  harvest/                Module 1: Physical Sensors
    ingestion.py            webcam & enabled-microphone LSB capture
    harvester.py            continuous live streaming & rolling SHA-256
  analyze/                Module 2: Security Gate
    analyzer.py             statistics, 64B window features, NIST SP 800-90B & Isolation Forest
  key_vault/              Module 3: Key Vault
    keyderive.py            RFC 5869 HKDF-SHA256, AES-GCM verification, ECDSA P-256
    gcm_trace.py            step-by-step AES-256-GCM trace for live encrypt / decrypt walkthrough
    vault_store.py          passphrase-encrypted .evault storage (Scrypt + AES-256-GCM) & PEM export
  attack_nist/            Module 4: Attack & NIST
    nist_tests.py           NIST SP 800-22 (Monobit, Runs, Block Frequency)
    attack.py               real 2^20 ciphertext-only AES-256-GCM brute-force exploit
  shamir.py               Module 5a: custom Shamir's Secret Sharing (k-of-n) over GF(2^8)
  share_custody.py        Module 5b: Argon2id + AES-256-GCM encrypted share custody & tamper detection
  lifecycle_vault.py      Module 5c: zero-plaintext SQLite key lifecycle vault (TTL, revocation, rotation)
  report.py               Markdown session audit report builder
web/
  server.py               FastAPI REST backend bridging core/ modules to the UI
  static/index.html       Offline-capable responsive UI (Tailwind CSS, Lucide, Chart.js)
gui/                    Legacy PyQt5 desktop interface (--qt fallback)
tests/                  Automated backend & GUI smoke test suite (pytest)
assets/                 Application icon
docs/                   Proposal implementation plan & architecture notes
```

---

## Automated Tests

```bash
python -m pytest -v
```
Runs unit and end-to-end GUI smoke tests with mocked camera/microphone devices so it executes reliably on any machine.

---

## Build Stand-Alone Executable

- **Windows:** run `run_windows.bat` once, then `build_exe.bat` → `dist\EntropyVault\EntropyVault.exe`
- **Linux / macOS:** `./run.sh` once, then `./build_exe.sh`

---

## Troubleshooting

| Issue | Solution |
|---|---|
| `"Could not open webcam"` | Close other apps using the camera (Zoom, Teams, Camera app), verify Windows camera privacy permissions, or try another camera index and click **Test Camera**. |
| No enabled microphone shown | Check **Windows Settings → Sound → Input** to verify a microphone is connected and enabled, then click **Refresh**. |
| Audio driver missing (`PortAudio`) | Linux: `sudo apt install libportaudio2`. Windows/macOS: `pip install --force-reinstall sounddevice`. |
| Real microphone gets `BLOCKED` | On laptops with heavy digital noise-suppression/auto-mute in quiet rooms, ambient samples may hold near zero; click inside the mic or lower the Min-Entropy slider in **2. Analyze** slightly during experimentation. |
| Raw NIST test shows `FAIL` occasionally | Each NIST test uses `α = 0.01` (expected 1% false reject rate on raw samples); HKDF-conditioned output expands deterministically into a uniform pseudo-random stream. |
