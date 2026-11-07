# Entropy Quality Assessment & Key Generation Tool — Desktop Software

CS3002 Information Security (BCS-7K), FAST-NU Lahore
Shawaiz Ali (L23-0510) • Aimen Abdul (L23-0670) • Hassan Raza (L23-3049)

A desktop program (Windows / Linux / macOS) that collects **real physical randomness** from the
computer's webcam, microphone and CPU timing, **checks its quality before using it**, and only then
turns it into cryptographic keys. It also shows what happens when weak randomness is used.

## What the program does

| Tab | Module (from the proposal) | What happens |
|---|---|---|
| **1. Harvest** | Sensor ingestion & pre-processing | Reads the webcam (frame-difference noise), the microphone (audio sample noise) and nanosecond timing jitter. The least-significant bit of each reading is packed into 4,096-byte blocks. You can pick the camera / microphone and preview the camera. |
| **2. Analyze** | ML & statistical quality analyzer + security gate | For each source: Shannon entropy, min-entropy, bit balance, window mean / variance, lag-1 autocorrelation and a **KMeans (k = 2) cluster-dispersion** score. A source passes only if min-entropy ≥ 5.5 bits/byte **and** dispersion ≥ 50 (both editable). Plots show the byte histogram and the window clusters. |
| **3. Key Vault** | HKDF conditioning & key derivation | Only sources that passed the gate are used (all others are blocked). HKDF-SHA256 (RFC 5869) derives an AES-256 key, an ECDSA P-256 key pair and a 128-bit signature nonce; an AES-GCM encrypt/decrypt check proves the key works. Keys can be saved to a passphrase-protected vault file. |
| **4. Attack & Tests** | NIST benchmark + exploit demo | NIST SP 800-22 tests (Frequency, Runs, Block Frequency) on the raw input vs the HKDF output, and a 2^20 brute-force attack that cracks a key made from a 20-bit seed in about a second or less while the gated key survives. |

Extra desktop features: menu bar (File / Tools / Help), session report export (Markdown),
encrypted `.evault` file, PEM public-key export, copy buttons, hidden-by-default secrets, background
threads (the window never freezes), and "Demo" tick-boxes that simulate a covered camera / silent
microphone so the gate can be shown without touching the hardware.

## Run it

You need Python 3.10 or newer (the test suite and the packaged build run on Python 3.11-3.13).

**Windows:** double-click `run_windows.bat` (first start creates `.venv` and installs everything automatically).

**Linux / macOS:** `./run.sh`

**Command Line:**
```bash
python -m venv .venv
.venv\Scripts\activate          # Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt

# Launch modern desktop interface:
python main.py

# Or launch directly in your default web browser:
python main.py --browser

# Or launch legacy Qt5 interface:
python main.py --qt

# Headless pipeline self-test:
python main.py --selftest
```

## Suggested demo for the presentation

1. **Harvest** → tick all three sources → *Capture physical entropy* (cover nothing). Show the camera frame and the raw bytes.
2. **Analyze** → all sources PASS. Click each row to show the flat histogram and the wide cluster cloud.
3. Go back to **Harvest** → tick *Demo: simulate a covered camera* → capture again. Camera is **BLOCKED**; its plot collapses to a single dot. (Or really cover the webcam with your hand.)
4. **Key Vault** → *Derive keys*. Only the passing sources are used. Press *Show* to reveal the keys, then *Save encrypted vault…*.
5. **Attack & Tests** → NIST table, then *Run 2^20 brute-force exploit*: weak key COMPROMISED, gated key SECURE.
6. *File → Export session report…* for the numbers used in the report.

## Project layout

```
main.py                 start the program (python main.py)
core/                   all the logic (no GUI code)
  ingestion.py            Module 1  webcam / microphone / timing capture
  analyzer.py             Module 2  statistics, KMeans clustering, security gate
  keyderive.py            Module 3  HKDF, AES-GCM, ECDSA key derivation
  nist_tests.py           Module 4a NIST SP 800-22 tests
  attack.py               Module 4b brute-force exploit demo
  vault_store.py          NEW       passphrase-encrypted vault file (scrypt + AES-256-GCM)
  report.py               NEW       Markdown session report
gui/                    PyQt5 desktop interface (one file per tab)
tests/                  automated tests (python -m pytest -q)
assets/                 application icon
docs/                   proposal, original implementation plan, CHANGES.md
```

## Tests

```
python -m pytest -q
```
Runs the backend and the whole window with fake webcam / microphone, so it works on any machine.

## Build a stand-alone program (no Python needed on the target PC)

Windows: run `run_windows.bat` once, then `build_exe.bat` → `dist\EntropyVault\EntropyVault.exe`
Linux / macOS: `./run.sh` once, then `./build_exe.sh`

The folder is large (several hundred MB) because it contains scikit-learn and SciPy.
Build on the operating system you want to run on (a Linux build does not run on Windows).

## Troubleshooting

| Problem | Fix |
|---|---|
| "Could not open webcam" | Close other programs using the camera (Zoom, Teams). Try camera index 1 and press *Test camera*. Allow camera access for desktop apps in Windows Privacy settings. |
| Webcam takes very long to open on Windows | Set `OPENCV_VIDEOIO_PRIORITY_MSMF=0` before starting (`set OPENCV_VIDEOIO_PRIORITY_MSMF=0` then `python main.py`). |
| Microphone greyed out / "PortAudio not available" | Linux: `sudo apt install libportaudio2`. Windows/macOS: `pip install --force-reinstall sounddevice`. |
| Microphone records but gets BLOCKED | A very quiet or digitally-silent microphone really has low entropy — that is the gate working. Check that the right input device is selected. |
| A real source is BLOCKED and you think it should pass | The thresholds are starting values. In tab 2 change them and press *Apply* (re-analyzes the captured data). Tune them with one good capture and one covered-camera capture. |
| One NIST test shows FAIL for the raw input | Each test has a 1 % false-alarm rate by design (p < 0.01). Capture again. The HKDF output is a pseudo-random expansion and normally passes. |
