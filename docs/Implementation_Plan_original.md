# Implementation Plan: Entropy Quality Assessment & Key Generation Tool

CS3002 Information Security (BCS-7K), FAST-NU Lahore. Shawaiz Ali, Aimen Abdul, Hassan Raza.

## 1. Overview

A Python prototype that collects raw physical entropy (webcam, microphone, timing jitter), checks its quality with statistical metrics and unsupervised ML before hashing, blocks weak sources, derives keys with HKDF (RFC 5869), and demonstrates how weak entropy leads to compromised keys. It follows the four modules in the proposal and nothing more.

## 2. Tech Stack

| Purpose | Library |
| --- | --- |
| Language and UI | Python 3, Streamlit |
| Webcam capture | opencv-python |
| Microphone capture | sounddevice |
| Math and statistics | numpy, scipy |
| Clustering | scikit-learn (KMeans) |
| Cryptography (HKDF, AES-GCM, ECDSA) | cryptography |

## 3. Modules

### Module 1: Sensor Ingestion & Pre-Processing

Each source returns a block of raw bytes labelled with its source name.

- **Camera:** capture a few consecutive frames and take the least significant bit of each pixel value (or of the difference between frames) to extract sensor noise.
- **Microphone:** record a short PCM buffer and take the least significant bits of each sample.
- **Timing jitter:** record the differences between consecutive `time.perf_counter_ns()` readings and take their least significant bits.

Weak sources are tested for real: cover the camera lens, or record in a silent room.

### Module 2: ML & Statistical Quality Analyzer

**Statistical metrics (per source):**

- Shannon entropy
- Min-entropy
- Bit balance (ratio of ones to zeros)

**ML check (per source):**

- Split the data into fixed-size windows.
- Extract three features per window: mean, variance, and lag-1 autocorrelation.
- Run KMeans (k = 2) on the window features.
- Compute a dispersion score: the average distance of windows from their cluster centres. Very low dispersion or many identical windows means repeated or degenerate data.

**Security gate and source selection:**

- A source passes if its min-entropy meets a threshold and its dispersion score is not flagged.
- Thresholds are set from your own experiments on good and covered or silent captures.
- Only passing sources are used. If none pass, key generation is blocked with a warning.

### Module 3: Cryptographic Extraction & Key Derivation

- Concatenate the data from passing sources as input keying material.
- Run HKDF-SHA256 (extract and expand) with a random salt.
- Derive three outputs: an AES-256 key, one ECDSA P-256 key pair, and a 128-bit nonce.
- Display the outputs in hex, plus a quick AES-GCM encrypt/decrypt check to show the key works.

### Module 4: Attack Simulation & Security Analysis

**NIST SP 800-22 tests (p-value, pass if p ≥ 0.01):**

- Frequency (monobit)
- Runs
- Block frequency

Run them on the raw harvested bits and on the HKDF output, and show the results side by side.

**One exploit: key recovery from low-entropy input.**

1. Derive an AES key by hashing a weak input (for example, a covered-camera capture reduced to a small range of possible values, around 2^20) without any entropy check.
2. Encrypt a sample message with that key.
3. The attacker enumerates every possible input, derives each candidate key, and recovers the key in seconds. Show the attempts and time taken.
4. Repeat with a gated, HKDF-conditioned key from good sources and show that the same search space does not work.

## 4. User Interface

One Streamlit app with four sections, one per module:

1. **Harvest:** choose sources, capture, and show the raw bit preview.
2. **Analyze:** metrics table, ML dispersion result, and the gate verdict (PASS or BLOCKED) per source.
3. **Key Vault:** derive keys and show the outputs.
4. **Attack and Tests:** NIST results table and the exploit demo with a Run button.

## 5. Project Structure

```
project/
  app.py            # Streamlit UI
  ingestion.py      # webcam, mic, timing capture
  analyzer.py       # entropy metrics, KMeans dispersion, gate
  keyderive.py      # HKDF, AES-256, ECDSA, nonce
  nist_tests.py     # monobit, runs, block frequency
  attack.py         # low-entropy brute-force demo
  requirements.txt
```

## 6. Build Order

1. `ingestion.py`: capture bytes from all three sources and check they save correctly.
2. `analyzer.py`: metrics, windowed features, KMeans score, and gate logic. Tune thresholds using good and covered or silent captures.
3. `keyderive.py`: HKDF and key outputs.
4. `nist_tests.py`: the three tests.
5. `attack.py`: weak-input brute-force versus conditioned key.
6. `app.py`: connect everything in the four-section UI.
7. Collect screenshots and results for the report.

## 7. Traceability to Proposal

| Proposal goal | Where it is covered |
| --- | --- |
| Multi-modal physical entropy harvesting | Module 1: camera, microphone, timing jitter |
| ML-assisted randomness quality verification | Module 2: windowed features, KMeans dispersion, Shannon and min-entropy |
| Automated security gating and source selection | Module 2: gate and passing-source selection |
| Cryptographic conditioning and key vault | Module 3: HKDF, AES-256, ECDSA key pair, nonce |
| Vulnerability demonstration and security analysis | Module 4: NIST tests and low-entropy key recovery exploit |
| Simple evaluation and testing interface | Streamlit app |

## 8. Deliberately Left Out

Android and mobile development, the Gemini advisor, gyroscope, accelerometer and light sensors, RSA, a biased-nonce ECDSA lattice attack, extra NIST tests, and extra UI visualizations. None of these are in the proposal.
