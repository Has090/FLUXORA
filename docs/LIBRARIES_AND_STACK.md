# FLUXORA — Libraries & Tech Stack Map

A visual, at-a-glance map of every library used in FLUXORA, grouped by what it does.

---

## Visual Architecture Map

![FLUXORA Libraries & Architecture Map](diagrams/libraries_map.svg)

---

## Libraries Grouped by Function

### 1. Physical Sensor Capture (Module 1)
| Library | Role | Used In |
| :--- | :--- | :--- |
| **`opencv-python` (`cv2`)** | Opens Windows webcam (MSMF), reads BGR frames, JPEG-encodes live preview | [`core/harvest/ingestion.py`](../core/harvest/ingestion.py), [`core/harvest/harvester.py`](../core/harvest/harvester.py) |
| **`sounddevice` (`sd`)** | Talks to PortAudio (WASAPI + DirectSound) to filter active mics & stream 16-bit audio | [`core/harvest/ingestion.py`](../core/harvest/ingestion.py), [`core/harvest/harvester.py`](../core/harvest/harvester.py) |
| **`threading`** *(stdlib)* | Runs webcam loop & audio callback concurrently behind a `Lock` | [`core/harvest/harvester.py`](../core/harvest/harvester.py) |
| **`hashlib`** *(stdlib)* | Live rolling SHA-256 pool digest & per-sensor session SHA-256 | [`core/harvest/harvester.py`](../core/harvest/harvester.py), [`web/server.py`](../web/server.py) |

### 2. Math, Statistics & ML Gate (Modules 2 & 4a)
| Library | Role | Used In |
| :--- | :--- | :--- |
| **`numpy`** | LSB extraction (`& 1`), bit packing (`packbits`), Shannon/Min-Entropy, 64B windows, NIST RCT/APT | [`core/harvest/`](../core/harvest/), [`core/analyze/analyzer.py`](../core/analyze/analyzer.py), [`core/attack_nist/nist_tests.py`](../core/attack_nist/nist_tests.py) |
| **`scikit-learn`** | `StandardScaler` + `IsolationForest` (100 trees) to flag abnormal 64-byte windows | [`core/analyze/analyzer.py`](../core/analyze/analyzer.py) |
| **`scipy`** | `erfc` & `gammaincc` special functions to compute NIST SP 800-22 p-values | [`core/attack_nist/nist_tests.py`](../core/attack_nist/nist_tests.py) |

### 3. Cryptography & Vault Storage (Modules 3 & 4b)
| Library | Role | Used In |
| :--- | :--- | :--- |
| **`cryptography`** | `HKDF` (SHA-256), `AESGCM` (AES-256-GCM), `ec` (ECDSA P-256 + PEM), `Scrypt` (`.evault` passphrase KDF) | [`core/key_vault/`](../core/key_vault/), [`core/attack_nist/attack.py`](../core/attack_nist/attack.py) |
| **`os` / `secrets`** *(stdlib)* | Cryptographically secure random salts (`os.urandom`) & 20-bit demo seed (`secrets.randbelow`) | [`core/key_vault/`](../core/key_vault/), [`core/attack_nist/attack.py`](../core/attack_nist/attack.py) |

### 4. Desktop & Web UI
| Library | Role | Used In |
| :--- | :--- | :--- |
| **`pywebview`** | Native desktop window wrapper (Windows WebView2) | [`main.py`](../main.py) |
| **`fastapi` + `uvicorn`** | Local REST API server (`127.0.0.1:8765`) connecting UI to Python `core/` | [`web/server.py`](../web/server.py), [`main.py`](../main.py) |
| **`Tailwind CSS`** *(offline)* | Layout, cards, badges, responsive design | [`web/static/index.html`](../web/static/index.html) |
| **`Chart.js`** *(offline)* | Byte uniformity histogram & 64-byte window scatter plot | [`web/static/index.html`](../web/static/index.html) |
| **`Lucide`** *(offline)* | Vector UI icons | [`web/static/index.html`](../web/static/index.html) |
| **`PyQt5` + `matplotlib`** | Legacy desktop UI fallback (`python main.py --qt`) | [`gui/`](../gui/) |

### 5. Testing & Packaging
| Library | Role | Used In |
| :--- | :--- | :--- |
| **`pytest`** | Automated unit, GCM trace, API, and GUI smoke tests | [`tests/`](../tests/) |
| **`pyinstaller`** | Packages FLUXORA into a standalone Windows `.exe` | [`build_exe.bat`](../build_exe.bat) |
