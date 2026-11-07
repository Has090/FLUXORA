# What changed: Android app → desktop software

## Why
The uploaded folder was generated as an **Android (Kotlin / Jetpack Compose) app**. In that app the
camera and microphone were not read at all: the "sensor" data was produced by `SecureRandom`
(plus a fake "covered camera" switch). The project is for **computers**, so it was rebuilt as a real
desktop program on top of the Python modules that were already in the folder.

## Removed
- Entire Android project: `app/` (Kotlin sources, `AndroidManifest.xml`, resources, Android tests), `build.gradle.kts`, `settings.gradle.kts`, `gradle.properties`, `gradle/`
- AI Studio leftovers: `.aistudio/`, `metadata.json`, `.env.example` (Gemini key placeholder), `.streamlit/` (the proposal PDF and the original implementation plan were kept in `docs/`)
- The Streamlit browser UI (`app.py`) — replaced by the desktop window (it ran in a browser, not as a program)

## Kept (logic unchanged)
`ingestion`, `analyzer`, `keyderive`, `nist_tests`, `attack` — moved into `core/`.
Thresholds, HKDF, AES-GCM, ECDSA, NIST tests and the brute-force attack work exactly as before.

## Changed in the backend (small, additive)
| File | Change |
|---|---|
| `core/ingestion.py` | Fixed a crash: `import sounddevice` raises `OSError` (not `ImportError`) when PortAudio is missing, so the old code could not even start on such PCs. Camera index and preview hook, microphone device selection, 44.1 kHz → device-rate fallback, `list_input_devices()`, `probe_camera()`, `simulate_weak_source()` for the demo tick-boxes. |
| `core/analyzer.py` | Added `cluster_windows()` (same KMeans k = 2 run, but also returns labels and centres) so the GUI can draw the cluster plot. |
| `core/attack.py` | Optional `progress_cb` so the progress bar can move. The attack itself is untouched. |

## New
| File | Purpose |
|---|---|
| `main.py`, `gui/` | PyQt5 desktop application: 4 tabs, menu bar, status bar, background threads, plots (byte histogram + KMeans clusters), editable thresholds, device pickers, copy buttons, hidden secrets |
| `core/vault_store.py` | Real "key vault" file: passphrase → scrypt → AES-256-GCM, public key bound to the encryption, `.evault` format; PEM public-key export |
| `core/report.py` | Markdown session report (never contains secret keys) |
| `tests/` | 32 automated tests (backend + full GUI flow with fake webcam / microphone) |
| `run_windows.bat`, `run.sh`, `build_exe.*`, `requirements.txt`, `assets/` | Start scripts, stand-alone program build, icon |

## Not changed on purpose
- The attack ("crack") logic is still the original brute-force over a 20-bit seed space.
- `docs/Implementation_Plan_original.md` is the earlier plan (it still says "Streamlit"); the README describes the current desktop design.
