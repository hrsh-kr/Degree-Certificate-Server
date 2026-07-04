# Digitally Signed Degree Certificates — Web Server

**Assignment 4 — Network Security & Cryptography**
Harsh Kumar (2022198) and Shreyashi Binod Kumar (2022486)

---

## 1. Problem Statement

Design and implement a web server that issues digitally signed degree certificates and grade cards. The system must authenticate graduates, embed cryptographically verifiable signatures, timestamp documents using a reliable time source, and provide public verification infrastructure.

---

## 2. System Architecture

### 2.1. Overview

A single Flask server (`server.py`) supports two RSA signing modes, selectable at startup:

```
python3 server.py --mode manual     # from-scratch RSA (128-bit, educational)
python3 server.py --mode library    # cryptography lib RSA-PSS (2048-bit)
```

```
Graduate (Browser)                Verifier (Browser / verify_client.py)
     |                                     |
     |  1. Login (Roll + DOB + PIN)        |
     |  2. Request certificate/gradecard   |  5. Submit Document ID
     v                                     v
+---------------------------------------------------------+
|                Flask Web Server (server.py)              |
|                                                         |
|   +------------------+    +------------------------+    |
|   | Authentication   |    |  Signature Verification |   |
|   | (multi-factor)   |    |  + Stats for Nerds      |   |
|   +------------------+    +------------------------+    |
|                                                         |
|   +------------------+    +------------------------+    |
|   | PDF Generator    |    |  NTP Client             |   |
|   | (watermarks,     |    |  (pool.ntp.org,         |   |
|   |  borders, tables)|    |   time.google.com, ...) |   |
|   +------------------+    +------------------------+    |
|                                                         |
|   +------------------+    +------------------------+    |
|   | RSA Signing      |    |  Issued Documents       |   |
|   | (--mode selects  |    |  (in-memory registry)   |   |
|   |  manual/library) |    |                         |   |
|   +------------------+    +------------------------+    |
+---------------------------------------------------------+
        |                        |
   PDF + signature           Public key (e,n / PEM)
```

### 2.2. Mode Comparison

| Aspect | `--mode manual` | `--mode library` |
|--------|-----------------|------------------|
| Key size | 128-bit (2 × 64-bit primes) | 2048-bit |
| Padding | None (textbook RSA) | RSA-PSS (probabilistic) |
| What is signed | JSON-serialised certificate data | Raw PDF file bytes |
| Signature format | Integer (hex string) | Binary `.sig` file |
| Key distribution | (e, n) integers via API | PEM file download |
| Security level | Educational / demonstration | Production-grade |

### 2.3. Route Table

| Method | Route | Auth | Description |
|--------|-------|:----:|-------------|
| GET | `/` | No | Login page (Roll No + DOB + PIN) |
| POST | `/authenticate` | No | Verify credentials, issue session cookie |
| GET | `/dashboard` | Session | Student dashboard with download links |
| GET | `/certificate/<roll>` | Session + ownership | Download signed degree certificate PDF |
| GET | `/gradecard/<roll>` | Session + ownership | Download signed grade card PDF |
| GET/POST | `/verify` | No | Verify a document by ID (with Stats for Nerds) |
| GET | `/publickey` | No | View university public key |
| GET | `/publickey/pem` | No | Download PEM file (library mode only) |
| GET | `/logout` | Session | Clear session |
| POST | `/api/certificate` | JSON body | JSON API: authenticate and issue document |
| POST | `/api/verify` | JSON body | JSON API: verify document by ID |
| GET | `/api/publickey` | No | JSON API: return public key |

### 2.4. Data Flow

```
1. Graduate submits Roll No + DOB + PIN
2. Server validates all three factors
3. Session cookie issued → redirect to dashboard
4. Graduate clicks "Download Certificate"
5. Server fetches UTC timestamp from NTP
6. Server creates certificate data (name, roll, CGPA, timestamp, unique ID)
7. Server signs:
     manual:  SHA-256(JSON) mod n → RSA encrypt with d → embed sig in PDF
     library: generate PDF → RSA-PSS sign raw PDF bytes → store .sig
8. Watermarked PDF served as download; document stored in registry
```

---

## 3. Key Design Decisions

**Two RSA modes in one server.** The manual mode demonstrates the mathematics of RSA (Miller-Rabin, modular inverse, textbook signing) without opaque library calls. The library mode shows the production approach (RSA-PSS with proper padding). A `--mode` flag keeps both approaches in a single codebase, eliminating code duplication.

**PDF as document format.** PDFs are the standard for academic documents. ReportLab generates them programmatically with watermarks, double-line borders, course tables, and an embedded cryptographic footer — no template files needed.

**In-memory student database.** A Python dictionary avoids database dependencies, making the submission self-contained (`python3 server.py --mode manual` runs everything).

**Session-based access control.** Flask sessions use cookies signed with a 256-bit random key. Download routes enforce ownership: a student can only access their own documents.

**In-memory document registry.** `issued_documents[doc_id]` stores signed documents for verification. Trade-off: data is lost on restart; in production, a persistent store would be used.

---

## 4. Answers to Assignment Questions

### Q1. How and where do you get the correct GMT date and time?

**Source:** NTP servers — `pool.ntp.org`, `time.google.com`, `time.cloudflare.com`. These are Stratum 1–2 servers synchronised to atomic clocks.

**Reliability:** Three servers are queried sequentially with 3-second timeouts and automatic fallback. The returned time is UTC, avoiding timezone ambiguity.

**Security:** NTPv3 communicates over UDP port 123 without encryption. However, the timestamp is embedded in the signed certificate data — any modification after signing would invalidate the RSA signature, providing retroactive integrity. For production hardening, NTS (RFC 8915) adds TLS-based authentication to NTP.

### Q2. How do you ensure that only the graduate can download?

**Multi-factor authentication** with three knowledge factors:

| Factor | Field | Verifies |
|--------|-------|----------|
| Institutional | Roll Number | Student identity |
| Personal | Date of Birth | Private personal information |
| Geographic | Home PIN Code | Residential address |

All three must match. On success, a signed session cookie is issued. Download routes additionally enforce **ownership** — `/certificate/<roll>` checks that `session["roll_no"] == roll`. A student logged in as 2022198 cannot download 2022486's documents by changing the URL.

### Q3. How can one trace the origin of a shared document?

1. **Watermark:** Diagonal "IIIT-Delhi - OFFICIAL" text at 4% opacity, visible on inspection and in photocopies.
2. **Unique Document ID:** Format `IIIT-Delhi-CERTIFICATE-<roll>-<hex>`, printed in the PDF footer and stored in the server registry.
3. **Embedded digital signature:** The full RSA signature (manual mode) or algorithm reference (library mode) is in the PDF footer. The `/verify` endpoint confirms authenticity by ID.

### Q4. Do we need access to public keys?

**Yes — the university's public key only.** Graduates authenticate via multi-factor login (no keys needed). Verifiers need the university's public key to check signatures.

**Distribution channels:**
- `/publickey` — web page displaying (e, n) or PEM
- `/publickey/pem` — downloadable PEM file (library mode)
- `/api/publickey` — JSON API

In production, the key would also be published on the university HTTPS website and registered with a Certificate Authority.

### Q5. Which security properties are relevant?

| Property | Relevant? | How achieved |
|----------|:---------:|--------------|
| **Authentication** | ✓ | Multi-factor login verifies the graduate. Digital signatures authenticate the issuer. |
| **Integrity** | ✓ | Any modification to signed data produces a different hash that won't match the signature. Both modes demonstrate tamper detection. |
| **Non-repudiation** | ✓ | Only the university holds the private key. A valid signature is proof of issuance. |
| **Confidentiality** | Partial | Session-based access control prevents unauthorised download. In production, HTTPS encrypts the channel. But degree certificates are meant to be shared, so content confidentiality is not a primary goal. |

---

## 5. Sample Output

### 5.1. Manual Mode (`python3 server.py --mode manual`)

```
  Mode: MANUAL

======================================================================
  RSA KEY GENERATION (from scratch, 128-bit)
======================================================================
  Public Key:  e=65537, n=131906737593864022176053938853232822841

======================================================================
  SIGNED DEGREE CERTIFICATE
======================================================================
  Student:     Harsh Kumar
  Document ID: IIIT-Delhi-CERTIFICATE-2022198-F7ACF575
  Issued At:   2026-04-12 06:03:23 UTC
  NTP Server:  time.google.com (secure=True)
  Signature:   0x3f207b0cb79bdf512281f46b4fdb4539...

======================================================================
  SIGNATURE VERIFICATION
======================================================================
  Certificate: PASSED
  Grade Card: PASSED

  TAMPER DETECTION
  Original name: Harsh Kumar → Tampered: Fake Student
  Verification:  FAILED (tamper detected)
```

### 5.2. Library Mode (`python3 server.py --mode library`)

```
  Mode: LIBRARY

======================================================================
  RSA KEY GENERATION (cryptography library, 2048-bit)
======================================================================
  Key Size:  2048 bits  |  Padding: PSS (MGF1-SHA256)

======================================================================
  SIGNED DEGREE CERTIFICATE
======================================================================
  Student:     Harsh Kumar
  PDF Size:    2767 bytes  |  Sig Size: 256 bytes

======================================================================
  SIGNATURE VERIFICATION
======================================================================
  Certificate: PASSED
  Grade Card: PASSED

  TAMPER DETECTION
  Original PDF: 2767 bytes → Tampered: 2775 bytes
  Verification: FAILED (tamper detected)
```

Full sample outputs are in `sample_output_manual.txt` and `sample_output_library.txt`.

---

## 6. Files

| File | Description |
|------|-------------|
| `server.py` | Unified server with `--mode manual\|library` flag. Contains RSA implementations, NTP, PDF generation, Flask web app, JSON API, and demo |
| `verify_client.py` | Verification client: connects via JSON API, auto-detects mode, demonstrates signing, verification, and tamper detection |
| `README.md` | This design document |
| `req.txt` | Assignment requirements |
| `sample_output_manual.txt` | Terminal output from manual mode |
| `sample_output_library.txt` | Terminal output from library mode |

## 7. Dependencies

```bash
pip install flask reportlab ntplib cryptography requests
```

## 8. Usage

```bash
# Start the server (choose one mode)
python3 server.py --mode manual      # from-scratch RSA
python3 server.py --mode library     # cryptography library RSA-PSS

# In a separate terminal, run the verification client
python3 verify_client.py
```

**Browser:** Navigate to `http://localhost:5000` and log in with:

```
Roll Number:    2022198
Date of Birth:  2004-03-15
PIN Code:       110001
```

## Authors

Harsh Kumar (2022198) and Shreyashi Binod Kumar (2022486)
IIIT-Delhi, B.Tech CSE, Semester 7
Network Security and Cryptography — Assignment 4
