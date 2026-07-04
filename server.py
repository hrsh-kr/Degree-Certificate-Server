#!/usr/bin/env python3

import sys
import random
import hashlib
import json
import io
import os
import secrets
from datetime import datetime, timezone
from functools import wraps

try:
    import ntplib
    NTP_AVAILABLE = True
except ImportError:
    NTP_AVAILABLE = False

from flask import (
    Flask, request, send_file, session,
    redirect, url_for, render_template, jsonify,
)
from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import cm
from reportlab.lib.colors import Color

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False


# ═══════════════════════════════════════════════════════════════════════════════
#  GLOBAL STATE — Initialised at startup via init_keys()
# ═══════════════════════════════════════════════════════════════════════════════

MODE = "manual"       # "manual" or "library", set from --mode CLI argument
public_key = None     # (e, n) tuple  OR  RSAPublicKey object
private_key = None    # (d, n) tuple  OR  RSAPrivateKey object
pem_bytes = None      # PEM-encoded public key bytes (library mode only)


# ═══════════════════════════════════════════════════════════════════════════════
#  MANUAL RSA — From-scratch implementation using modular arithmetic
# ═══════════════════════════════════════════════════════════════════════════════

def is_prime(n, rounds=20):
    if n < 2:
        return False
    if n < 4:
        return True
    if n % 2 == 0:
        return False
    # Write n-1 as 2^r * d
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    for _ in range(rounds):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits=64):
    while True:
        candidate = random.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_prime(candidate):
            return candidate


def extended_gcd(a, b):
    old_r, r = a, b
    old_s, s = 0, 1
    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
    if old_r != 1:
        raise ValueError("Modular inverse does not exist")
    return old_s % a


def generate_rsa_keypair(bits=64):
    p = generate_prime(bits)
    q = generate_prime(bits)
    while q == p:
        q = generate_prime(bits)

    n = p * q
    phi = (p - 1) * (q - 1)

    e = 65537
    from math import gcd
    if gcd(phi, e) != 1:        # extremely rare with 65537
        e = 3
        while gcd(phi, e) != 1:
            e += 2

    d = extended_gcd(phi, e)
    return (e, n), (d, n)


def manual_sign(data_dict, priv_key):
    canonical_json = json.dumps(data_dict, sort_keys=True)
    digest = int(hashlib.sha256(canonical_json.encode()).hexdigest(), 16)
    _, n = priv_key
    return pow(digest % n, priv_key[0], n)


def manual_verify(data_dict, signature, pub_key):
    canonical_json = json.dumps(data_dict, sort_keys=True)
    digest = int(hashlib.sha256(canonical_json.encode()).hexdigest(), 16)
    _, n = pub_key
    decrypted = pow(signature, pub_key[0], n)
    return decrypted == digest % n


# ═══════════════════════════════════════════════════════════════════════════════
#  LIBRARY RSA — Production-grade RSA-PSS via the `cryptography` package
# ═══════════════════════════════════════════════════════════════════════════════

PSS_PADDING = (padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                            salt_length=padding.PSS.MAX_LENGTH)
               if CRYPTO_AVAILABLE else None)


def generate_keypair():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return priv, priv.public_key()


def export_public_key_pem(pub_key, path="ca_public_key.pem"):
    pem = pub_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with open(path, "wb") as f:
        f.write(pem)
    return pem


def library_sign(pdf_bytes, priv_key):
    return priv_key.sign(pdf_bytes, PSS_PADDING, hashes.SHA256())


def library_verify(pdf_bytes, signature, pub_key):
    try:
        pub_key.verify(signature, pdf_bytes, PSS_PADDING, hashes.SHA256())
        return True
    except Exception:
        return False


# ═══════════════════════════════════════════════════════════════════════════════
#  NTP — Secure UTC timestamping with multi-server fallback
# ═══════════════════════════════════════════════════════════════════════════════

NTP_SERVERS = ["pool.ntp.org", "time.google.com", "time.cloudflare.com"]


def get_ntp_time():
    if NTP_AVAILABLE:
        for server in NTP_SERVERS:
            try:
                resp = ntplib.NTPClient().request(server, version=3, timeout=3)
                return (datetime.fromtimestamp(resp.tx_time, tz=timezone.utc),
                        server, True)
            except Exception:
                continue
    return datetime.now(timezone.utc), "system-clock (fallback)", False


# ═══════════════════════════════════════════════════════════════════════════════
#  UNIVERSITY CONFIGURATION & STUDENT DATABASE
# ═══════════════════════════════════════════════════════════════════════════════

UNIVERSITY = "Indraprastha Institute of Information Technology, Delhi"
UNI_SHORT  = "IIIT-Delhi"
UNI_ISSUER = "IIITD-CA"

STUDENTS = {
    "2022198": {
        "name": "Harsh Kumar", "dob": "2004-03-15", "pin": "110001",
        "program": "B.Tech Computer Science & Engineering",
        "year_of_graduation": 2026, "cgpa": 9.2,
        "courses": [
            {"code": "CSE101", "name": "Introduction to Programming",       "credits": 4, "grade": "A+"},
            {"code": "CSE102", "name": "Data Structures & Algorithms",      "credits": 4, "grade": "A"},
            {"code": "CSE201", "name": "Operating Systems",                 "credits": 4, "grade": "A+"},
            {"code": "CSE202", "name": "Computer Networks",                 "credits": 4, "grade": "A"},
            {"code": "CSE301", "name": "Network Security & Cryptography",   "credits": 4, "grade": "A+"},
            {"code": "CSE302", "name": "Database Management Systems",       "credits": 4, "grade": "A"},
            {"code": "CSE303", "name": "Machine Learning",                  "credits": 3, "grade": "A+"},
            {"code": "MAT101", "name": "Linear Algebra",                    "credits": 4, "grade": "A"},
        ],
    },
    "2022486": {
        "name": "Shreyashi Binod Kumar", "dob": "2004-07-22", "pin": "201301",
        "program": "B.Tech Computer Science & Engineering",
        "year_of_graduation": 2026, "cgpa": 9.0,
        "courses": [
            {"code": "CSE101", "name": "Introduction to Programming",       "credits": 4, "grade": "A"},
            {"code": "CSE102", "name": "Data Structures & Algorithms",      "credits": 4, "grade": "A+"},
            {"code": "CSE201", "name": "Operating Systems",                 "credits": 4, "grade": "A"},
            {"code": "CSE202", "name": "Computer Networks",                 "credits": 4, "grade": "A+"},
            {"code": "CSE301", "name": "Network Security & Cryptography",   "credits": 4, "grade": "A"},
            {"code": "CSE302", "name": "Database Management Systems",       "credits": 4, "grade": "A+"},
            {"code": "CSE303", "name": "Machine Learning",                  "credits": 3, "grade": "A"},
            {"code": "MAT101", "name": "Linear Algebra",                    "credits": 4, "grade": "A+"},
        ],
    },
    "2022100": {
        "name": "Test Student", "dob": "2003-01-10", "pin": "400001",
        "program": "B.Tech Computer Science & Engineering",
        "year_of_graduation": 2026, "cgpa": 8.5,
        "courses": [
            {"code": "CSE101", "name": "Introduction to Programming",       "credits": 4, "grade": "A"},
            {"code": "CSE102", "name": "Data Structures & Algorithms",      "credits": 4, "grade": "B+"},
            {"code": "CSE201", "name": "Operating Systems",                 "credits": 4, "grade": "A"},
            {"code": "CSE202", "name": "Computer Networks",                 "credits": 4, "grade": "B+"},
            {"code": "CSE301", "name": "Network Security & Cryptography",   "credits": 4, "grade": "A"},
            {"code": "CSE302", "name": "Database Management Systems",       "credits": 4, "grade": "B+"},
            {"code": "CSE303", "name": "Machine Learning",                  "credits": 3, "grade": "A"},
            {"code": "MAT101", "name": "Linear Algebra",                    "credits": 4, "grade": "B+"},
        ],
    },
}


# ═══════════════════════════════════════════════════════════════════════════════
#  AUTHENTICATION — Multi-factor: Roll Number + Date of Birth + PIN Code
# ═══════════════════════════════════════════════════════════════════════════════

def authenticate(roll_no, dob, pin):
    if roll_no not in STUDENTS:
        return False
    student = STUDENTS[roll_no]
    return student["dob"] == dob and student["pin"] == pin


# ═══════════════════════════════════════════════════════════════════════════════
#  PDF GENERATION — Watermarked certificates and grade cards
# ═══════════════════════════════════════════════════════════════════════════════

UNI_BLUE = Color(0.1, 0.2, 0.5)
GOLD     = Color(0.7, 0.5, 0.1)


def _draw_watermark(pdf, width, height):
    pdf.saveState()
    pdf.setFillColor(Color(0, 0, 0, alpha=0.04))
    pdf.setFont("Helvetica-Bold", 50)
    pdf.translate(width / 2, height / 2)
    pdf.rotate(35)
    for y_offset in [150, 0, -150]:
        pdf.drawCentredString(0, y_offset, f"{UNI_SHORT} - OFFICIAL")
    pdf.restoreState()


def _draw_border(pdf, width, height):
    pdf.setStrokeColor(UNI_BLUE)
    pdf.setLineWidth(3)
    pdf.rect(1.5 * cm, 1.5 * cm, width - 3 * cm, height - 3 * cm)
    pdf.setLineWidth(1)
    pdf.rect(1.8 * cm, 1.8 * cm, width - 3.6 * cm, height - 3.6 * cm)


def _draw_header(pdf, width, y):
    pdf.setFont("Helvetica-Bold", 18)
    pdf.setFillColor(UNI_BLUE)
    pdf.drawCentredString(width / 2, y, UNIVERSITY)
    y -= 28
    pdf.setFont("Helvetica", 10)
    pdf.setFillColor(Color(0.3, 0.3, 0.3))
    pdf.drawCentredString(width / 2, y,
                          "Okhla Industrial Estate, Phase III, New Delhi - 110020")
    return y


def _draw_signature_footer(pdf, y, timestamp, doc_id, signature=None):
    pdf.setFont("Helvetica", 9)
    pdf.setFillColor(Color(0.3, 0.3, 0.3))
    pdf.drawString(2.5 * cm, y, f"Issued on: {timestamp}")
    y -= 14
    pdf.drawString(2.5 * cm, y, f"Document ID: {doc_id}")
    y -= 22

    if MODE == "manual" and signature is not None:
        pdf.setFont("Helvetica-Bold", 8)
        pdf.setFillColor(UNI_BLUE)
        pdf.drawString(2.5 * cm, y, "DIGITAL SIGNATURE")
        y -= 11
        pdf.setFont("Courier", 6)
        pdf.setFillColor(Color(0.4, 0.4, 0.4))
        sig_hex = hex(signature)
        for i in range(0, len(sig_hex), 100):
            pdf.drawString(2.5 * cm, y, sig_hex[i:i + 100])
            y -= 8
        y -= 4
        pdf.setFont("Helvetica", 7)
        e, n = public_key
        pdf.drawString(2.5 * cm, y,
                       f"Signed by: {UNI_ISSUER} | Public Key (e={e}, n={n})")
    else:
        pdf.setFont("Helvetica-Bold", 8)
        pdf.setFillColor(UNI_BLUE)
        pdf.drawString(2.5 * cm, y,
                       "DIGITALLY SIGNED (RSA-PSS, SHA-256, 2048-bit)")
        y -= 11
        pdf.setFont("Helvetica", 7)
        pdf.setFillColor(Color(0.4, 0.4, 0.4))
        pdf.drawString(2.5 * cm, y,
                       f"Signed by: {UNI_ISSUER} | Verify at /publickey"
                       " | Signature in .sig file")
    return y


def generate_certificate_pdf(student, roll_no, timestamp, doc_id,
                              signature=None):
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    w, h = A4

    _draw_watermark(c, w, h)
    _draw_border(c, w, h)

    y = h - 3.5 * cm
    y = _draw_header(c, w, y)
    y -= 50

    # Title
    c.setFont("Helvetica-Bold", 22)
    c.setFillColor(Color(0.1, 0.1, 0.1))
    c.drawCentredString(w / 2, y, "DEGREE CERTIFICATE")
    y -= 14
    c.setStrokeColor(GOLD)
    c.setLineWidth(2)
    c.line(w / 2 - 120, y, w / 2 + 120, y)
    y -= 50

    # Body text
    c.setFillColor(Color(0, 0, 0))
    body_lines = [
        ("Helvetica",           12, "This is to certify that"),
        (None, 0, ""),
        ("Helvetica-Bold",      16, student["name"]),
        (None, 0, ""),
        ("Helvetica",           12, f"(Roll Number: {roll_no})"),
        (None, 0, ""),
        ("Helvetica",           12,
         "has successfully completed all the requirements for the degree of"),
        (None, 0, ""),
        ("Helvetica-BoldOblique", 13, student["program"]),
        (None, 0, ""),
        ("Helvetica",           12,
         f"with a Cumulative Grade Point Average of {student['cgpa']:.1f}"),
        (None, 0, ""),
        ("Helvetica",           12,
         f"in the year {student['year_of_graduation']}."),
    ]
    for font, size, text in body_lines:
        if font:
            c.setFont(font, size)
            c.drawCentredString(w / 2, y, text)
        y -= 22

    # Signature lines
    y -= 30
    c.setFont("Helvetica", 10)
    c.drawCentredString(w / 4, y, "____________________")
    c.drawCentredString(3 * w / 4, y, "____________________")
    y -= 15
    c.drawCentredString(w / 4, y, "Dean of Academics")
    c.drawCentredString(3 * w / 4, y, "Director")
    y -= 45

    _draw_signature_footer(c, y, timestamp, doc_id, signature)
    c.save()
    buf.seek(0)
    return buf


def generate_gradecard_pdf(student, roll_no, timestamp, doc_id,
                            signature=None):
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    w, h = A4

    _draw_watermark(c, w, h)
    _draw_border(c, w, h)

    y = h - 3.5 * cm
    y = _draw_header(c, w, y)
    y -= 40

    # Title
    c.setFont("Helvetica-Bold", 20)
    c.setFillColor(Color(0.1, 0.1, 0.1))
    c.drawCentredString(w / 2, y, "CONSOLIDATED GRADE CARD")
    y -= 12
    c.setStrokeColor(GOLD)
    c.setLineWidth(2)
    c.line(w / 2 - 130, y, w / 2 + 130, y)
    y -= 32

    # Student info
    left = 3 * cm
    c.setFont("Helvetica", 11)
    c.setFillColor(Color(0, 0, 0))
    c.drawString(left, y, f"Name: {student['name']}")
    c.drawString(w / 2, y, f"Roll Number: {roll_no}")
    y -= 18
    c.drawString(left, y, f"Program: {student['program']}")
    y -= 18
    c.drawString(left, y,
                 f"Year of Graduation: {student['year_of_graduation']}")
    y -= 28

    # Course table
    table_width = w - 6 * cm

    # Header row
    c.setFillColor(UNI_BLUE)
    c.rect(left, y - 5, table_width, 18, fill=1)
    c.setFillColor(Color(1, 1, 1))
    c.setFont("Helvetica-Bold", 10)
    for x_off, label in [(8, "S.No"), (45, "Code"), (110, "Course Name"),
                          (310, "Credits"), (375, "Grade")]:
        c.drawString(left + x_off, y, label)
    y -= 22

    # Data rows
    c.setFont("Helvetica", 10)
    total_credits = 0
    for i, course in enumerate(student["courses"], 1):
        if i % 2 == 0:  # alternating row shading
            c.setFillColor(Color(0.93, 0.93, 0.97))
            c.rect(left, y - 5, table_width, 18, fill=1)
        c.setFillColor(Color(0, 0, 0))
        c.drawString(left + 12, y, str(i))
        c.drawString(left + 45, y, course["code"])
        c.drawString(left + 110, y, course["name"])
        c.drawString(left + 325, y, str(course["credits"]))
        c.drawString(left + 383, y, course["grade"])
        total_credits += course["credits"]
        y -= 20

    # Summary line
    y -= 8
    c.setStrokeColor(Color(0.5, 0.5, 0.5))
    c.line(left, y + 5, left + table_width, y + 5)
    y -= 12
    c.setFont("Helvetica-Bold", 11)
    c.drawString(left, y, f"Total Credits: {total_credits}")
    c.drawString(w / 2, y, f"CGPA: {student['cgpa']:.1f}")
    y -= 45

    # Authority signature lines
    c.setFont("Helvetica", 10)
    c.drawCentredString(w / 4, y, "____________________")
    c.drawCentredString(3 * w / 4, y, "____________________")
    y -= 15
    c.drawCentredString(w / 4, y, "Controller of Examinations")
    c.drawCentredString(3 * w / 4, y, "Dean of Academics")
    y -= 35

    _draw_signature_footer(c, y, timestamp, doc_id, signature)
    c.save()
    buf.seek(0)
    return buf


# ═══════════════════════════════════════════════════════════════════════════════
#  DOCUMENT ISSUANCE — Sign, generate PDF, and register in memory
# ═══════════════════════════════════════════════════════════════════════════════

issued_documents = {}   # doc_id → {data, signature, type, pdf_bytes}


def issue_document(roll_no, doc_type):
    student = STUDENTS[roll_no]
    timestamp_dt, ntp_server, ntp_used = get_ntp_time()
    timestamp = timestamp_dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    doc_id = (f"{UNI_SHORT}-{doc_type.upper()}-{roll_no}-"
              f"{secrets.token_hex(4).upper()}")

    cert_data = {
        "doc_id": doc_id, "doc_type": doc_type, "roll_no": roll_no,
        "name": student["name"], "program": student["program"],
        "cgpa": student["cgpa"],
        "year_of_graduation": student["year_of_graduation"],
        "issued_at": timestamp, "issuer": UNI_ISSUER,
    }
    if doc_type == "gradecard":
        cert_data["courses"] = student["courses"]

    pdf_fn = (generate_certificate_pdf if doc_type == "certificate"
              else generate_gradecard_pdf)

    if MODE == "manual":
        # Sign the structured data, then embed the signature in the PDF
        signature = manual_sign(cert_data, private_key)
        pdf_bytes = pdf_fn(student, roll_no, timestamp, doc_id,
                           signature).read()
    else:
        # Generate the PDF first, then sign its raw bytes
        pdf_bytes = pdf_fn(student, roll_no, timestamp, doc_id).read()
        signature = library_sign(pdf_bytes, private_key)

    issued_documents[doc_id] = {
        "data": cert_data, "signature": signature,
        "type": doc_type, "pdf_bytes": pdf_bytes,
    }
    return pdf_bytes, signature, doc_id, cert_data, ntp_server, ntp_used


# ═══════════════════════════════════════════════════════════════════════════════
#  FLASK WEB APPLICATION
# ═══════════════════════════════════════════════════════════════════════════════

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

# ── HTML Templates (inline, no external files needed) ────────────────────────

# ── Route helpers ────────────────────────────────────────────────────────────

def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "roll_no" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return wrapper


def mode_label():
    return ("Manual RSA, 128-bit" if MODE == "manual"
            else "Library RSA-PSS, 2048-bit")


# ── Web routes ───────────────────────────────────────────────────────────────

@app.route("/")
def login():
    return render_template("login.html", uni=UNIVERSITY,
                                 label=mode_label(),
                                 error=request.args.get("error"))


@app.route("/authenticate", methods=["POST"])
def do_authenticate():
    roll_no = request.form.get("roll_no", "").strip()
    dob     = request.form.get("dob", "").strip()
    pin     = request.form.get("pin", "").strip()
    if not authenticate(roll_no, dob, pin):
        return redirect(url_for("login", error="Invalid credentials"))
    session["roll_no"] = roll_no
    return redirect(url_for("dashboard"))


@app.route("/dashboard")
@login_required
def dashboard():
    roll_no = session["roll_no"]
    return render_template("dashboard.html", uni=UNIVERSITY,
                                 student=STUDENTS[roll_no], roll=roll_no)


@app.route("/certificate/<roll_no>")
@login_required
def download_certificate(roll_no):
    if session["roll_no"] != roll_no or roll_no not in STUDENTS:
        return redirect(url_for("dashboard"))
    pdf_bytes, *_ = issue_document(roll_no, "certificate")
    return send_file(io.BytesIO(pdf_bytes), mimetype="application/pdf",
                     as_attachment=True,
                     download_name=f"degree_certificate_{roll_no}.pdf")


@app.route("/gradecard/<roll_no>")
@login_required
def download_gradecard(roll_no):
    if session["roll_no"] != roll_no or roll_no not in STUDENTS:
        return redirect(url_for("dashboard"))
    pdf_bytes, *_ = issue_document(roll_no, "gradecard")
    return send_file(io.BytesIO(pdf_bytes), mimetype="application/pdf",
                     as_attachment=True,
                     download_name=f"grade_card_{roll_no}.pdf")


@app.route("/verify", methods=["GET", "POST"])
def verify_document():
    result, doc_record, searched_id = None, None, ""
    stats = {}

    if request.method == "POST":
        searched_id = request.form.get("doc_id", "").strip()

        if searched_id in issued_documents:
            doc = issued_documents[searched_id]

            if MODE == "manual":
                result = manual_verify(doc["data"], doc["signature"],
                                       public_key)
                # Compute detailed hash-chain stats for "Stats for Nerds"
                canon = json.dumps(doc["data"], sort_keys=True)
                full_hash = int(hashlib.sha256(canon.encode()).hexdigest(), 16)
                _, n = public_key
                stats = {
                    "sig_hex":       hex(doc["signature"]),
                    "data_hash":     hex(full_hash),
                    "hash_mod_n":    hex(full_hash % n),
                    "decrypted_sig": hex(pow(doc["signature"],
                                             public_key[0], n)),
                    "pub_e": public_key[0],
                    "pub_n": public_key[1],
                }
            else:
                result = library_verify(doc["pdf_bytes"], doc["signature"],
                                        public_key)
                stats = {
                    "sig_hex":  doc["signature"].hex(),
                    "pdf_hash": hashlib.sha256(doc["pdf_bytes"]).hexdigest(),
                    "pdf_size": len(doc["pdf_bytes"]),
                }

            if result:
                doc_record = doc
        else:
            result = False
            if MODE == "manual":
                stats = {"pub_e": public_key[0], "pub_n": public_key[1]}

    icon = "&#10003;" if result else "&#10007;"
    return render_template(
        "verify.html", uni=UNIVERSITY, mode=MODE, result=result,
        doc=doc_record, searched_id=searched_id, icon=icon, **stats)


@app.route("/publickey")
def show_public_key():
    if MODE == "manual":
        return render_template(
            "pubkey.html", uni=UNIVERSITY, mode=MODE, issuer=UNI_ISSUER,
            e=public_key[0], n=public_key[1])
    return render_template(
        "pubkey.html", uni=UNIVERSITY, mode=MODE, pem=pem_bytes.decode())


@app.route("/publickey/pem")
def download_pem():
    if MODE != "library":
        return "PEM export available in library mode only", 404
    return send_file(io.BytesIO(pem_bytes), mimetype="application/x-pem-file",
                     as_attachment=True, download_name="ca_public_key.pem")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ── JSON API ─────────────────────────────────────────────────────────────────

@app.route("/api/certificate", methods=["POST"])
def api_issue():
    body = request.json
    roll_no  = body.get("roll", "")
    dob      = body.get("dob", "")
    pin      = body.get("pin", "")
    doc_type = body.get("doc_type", "certificate")

    if not authenticate(roll_no, dob, pin):
        return jsonify({"error": "Authentication failed"}), 403

    pdf, sig, doc_id, cert_data, ntp_srv, ntp_ok = issue_document(
        roll_no, doc_type)

    if MODE == "manual":
        return jsonify({
            "doc_id": doc_id, "cert_data": cert_data,
            "signature": hex(sig),
            "public_key": {"e": public_key[0], "n": public_key[1]},
            "ntp_server": ntp_srv, "ntp_used": ntp_ok,
        })
    else:
        # Save PDF + .sig to disk so the client can verify independently
        filename = f"{roll_no}_{doc_type}.pdf"
        with open(filename, "wb") as f:
            f.write(pdf)
        with open(filename + ".sig", "wb") as f:
            f.write(sig)
        return jsonify({
            "doc_id": doc_id, "cert_data": cert_data,
            "file": filename, "signature_file": filename + ".sig",
            "ntp_server": ntp_srv, "ntp_used": ntp_ok,
        })


@app.route("/api/verify", methods=["POST"])
def api_verify():
    doc_id = request.json.get("doc_id", "")
    if doc_id not in issued_documents:
        return jsonify({"valid": False, "error": "Not found"}), 404
    doc = issued_documents[doc_id]
    if MODE == "manual":
        valid = manual_verify(doc["data"], doc["signature"], public_key)
    else:
        valid = library_verify(doc["pdf_bytes"], doc["signature"], public_key)
    return jsonify({"valid": valid, "doc_id": doc_id,
                    "type": doc["type"], "data": doc["data"]})


@app.route("/api/publickey")
def api_public_key():
    if MODE == "manual":
        return jsonify({"issuer": UNI_ISSUER,
                        "key": {"e": public_key[0], "n": public_key[1]}})
    return jsonify({"issuer": UNI_ISSUER, "pem": pem_bytes.decode()})


# ═══════════════════════════════════════════════════════════════════════════════
#  DEMO & STARTUP
# ═══════════════════════════════════════════════════════════════════════════════

def run_demo():
    roll = "2022198"
    script_dir = os.getcwd()

    # ── Issue certificate ────────────────────────────────────────────────
    print("=" * 70)
    print("  SIGNED DEGREE CERTIFICATE")
    print("=" * 70)
    pdf1, sig1, id1, data1, ntp1, ok1 = issue_document(roll, "certificate")
    print(f"  Student:     {data1['name']}")
    print(f"  Roll No:     {data1['roll_no']}")
    print(f"  Document ID: {id1}")
    print(f"  Issued At:   {data1['issued_at']}")
    print(f"  NTP Server:  {ntp1} (secure={ok1})")
    if MODE == "manual":
        print(f"  Signature:   {hex(sig1)[:60]}...")
    else:
        print(f"  PDF Size:    {len(pdf1)} bytes")
        print(f"  Sig Size:    {len(sig1)} bytes")
    cert_path = os.path.join(script_dir, f"demo_certificate_{roll}.pdf")
    with open(cert_path, "wb") as f:
        f.write(pdf1)
    print(f"  Saved:       {cert_path}")
    if MODE == "library":
        with open(cert_path + ".sig", "wb") as f:
            f.write(sig1)
        print(f"  Sig:         {cert_path}.sig")

    # ── Issue grade card ─────────────────────────────────────────────────
    print()
    print("-" * 70)
    print("  SIGNED GRADE CARD")
    print("-" * 70)
    pdf2, sig2, id2, data2, ntp2, ok2 = issue_document(roll, "gradecard")
    print(f"  Student:     {data2['name']}")
    print(f"  Document ID: {id2}")
    print(f"  Courses:     {len(STUDENTS[roll]['courses'])}")
    if MODE == "manual":
        print(f"  Signature:   {hex(sig2)[:60]}...")
    gc_path = os.path.join(script_dir, f"demo_gradecard_{roll}.pdf")
    with open(gc_path, "wb") as f:
        f.write(pdf2)
    print(f"  Saved:       {gc_path}")
    if MODE == "library":
        with open(gc_path + ".sig", "wb") as f:
            f.write(sig2)
        print(f"  Sig:         {gc_path}.sig")

    # ── Verify signatures ────────────────────────────────────────────────
    print()
    print("=" * 70)
    print("  SIGNATURE VERIFICATION")
    print("=" * 70)
    for label, pdf, sig, data in [("Certificate", pdf1, sig1, data1),
                                   ("Grade Card",  pdf2, sig2, data2)]:
        if MODE == "manual":
            ok = manual_verify(data, sig, public_key)
        else:
            ok = library_verify(pdf, sig, public_key)
        print(f"  {label}: {'PASSED' if ok else 'FAILED'}")

    # ── Tamper detection ─────────────────────────────────────────────────
    print()
    print("-" * 70)
    print("  TAMPER DETECTION")
    print("-" * 70)
    if MODE == "manual":
        tampered = {**data1, "name": "Fake Student"}
        print(f"  Original name: {data1['name']}")
        print(f"  Tampered name: {tampered['name']}")
        ok = manual_verify(tampered, sig1, public_key)
        print(f"  Verification:  {'PASSED' if ok else 'FAILED (tamper detected)'}")
        print()
        print(f"  Verifying original untampered certificate...")
        ok = manual_verify(data1, sig1, public_key)
        print(f"  Verification:  {'PASSED' if ok else 'FAILED'}")
    else:
        tampered_pdf = pdf1 + b"TAMPERED"
        print(f"  Original PDF:  {len(pdf1)} bytes")
        print(f"  Tampered PDF:  {len(tampered_pdf)} bytes")
        ok = library_verify(tampered_pdf, sig1, public_key)
        print(f"  Verification:  {'PASSED' if ok else 'FAILED (tamper detected)'}")
        print()
        print(f"  Verifying original untampered PDF...")
        ok = library_verify(pdf1, sig1, public_key)
        print(f"  Verification:  {'PASSED' if ok else 'FAILED'}")


def init_keys():
    global public_key, private_key, pem_bytes

    if MODE == "manual":
        print("=" * 70)
        print("  RSA KEY GENERATION (from scratch, 128-bit)")
        print("=" * 70)
        public_key, private_key = generate_rsa_keypair()
        print(f"  Public Key:  e={public_key[0]}, n={public_key[1]}")
        print(f"  Private Key: d={private_key[0]}, n={private_key[1]}")
    else:
        if not CRYPTO_AVAILABLE:
            print("ERROR: 'cryptography' library required for library mode.")
            print("Install: pip install cryptography")
            sys.exit(1)
        print("=" * 70)
        print("  RSA KEY GENERATION (cryptography library, 2048-bit)")
        print("=" * 70)
        private_key, public_key = generate_keypair()
        pem_bytes = export_public_key_pem(public_key)
        print("  Key Size:  2048 bits")
        print("  Exponent:  65537")
        print("  Padding:   PSS (MGF1-SHA256)")
        print("  PEM File:  ca_public_key.pem")


# ── Entry point ──────────────────────────────────────────────────────────────

if __name__ == "__main__":
    # Parse --mode argument
    if "--mode" in sys.argv:
        idx = sys.argv.index("--mode")
        if idx + 1 < len(sys.argv):
            MODE = sys.argv[idx + 1].lower()
    if MODE not in ("manual", "library"):
        print("Usage: python3 server.py --mode manual|library")
        sys.exit(1)

    print(f"\n  Mode: {MODE.upper()}\n")
    init_keys()

    # NTP check
    ntp_time, ntp_server, ntp_used = get_ntp_time()
    print()
    print("-" * 70)
    print("  SECURE TIMESTAMP (NTP)")
    print("-" * 70)
    print(f"  Server: {ntp_server}")
    print(f"  Used:   {ntp_used}")
    print(f"  Time:   {ntp_time.strftime('%Y-%m-%d %H:%M:%S UTC')}")

    # Student database
    print()
    print("-" * 70)
    print("  STUDENT DATABASE")
    print("-" * 70)
    print(f"  {'Roll':<10} {'Name':<24} {'DOB':<14} {'PIN':<10} {'CGPA'}")
    print(f"  {'-'*10} {'-'*24} {'-'*14} {'-'*10} {'-'*5}")
    for roll, stu in STUDENTS.items():
        print(f"  {roll:<10} {stu['name']:<24} {stu['dob']:<14}"
              f" {stu['pin']:<10} {stu['cgpa']}")

    print()
    run_demo()

    # Start Flask
    print()
    print("-" * 70)
    print("  STARTING WEB SERVER")
    print("-" * 70)
    print("  URL:    http://localhost:5000")
    print("  Login:  Roll=2022198, DOB=2004-03-15, PIN=110001")
    print("  API:    POST /api/certificate | POST /api/verify"
          " | GET /api/publickey")
    print()
    app.run(port=5000, debug=False, use_reloader=False)

else:
    # When imported (e.g. by verify_client tests), still initialise keys
    if MODE == "manual":
        public_key, private_key = generate_rsa_keypair()
    elif CRYPTO_AVAILABLE:
        private_key, public_key = generate_keypair()
        pem_bytes = export_public_key_pem(public_key)
