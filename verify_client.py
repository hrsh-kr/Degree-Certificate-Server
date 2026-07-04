#!/usr/bin/env python3


import requests
import json
import hashlib
import copy
import os
import sys

API_URL = "http://127.0.0.1:5000"


# ─── Helpers ─────────────────────────────────────────────────────────────────

def rsa_pow(value, key):
    exp, n = key
    return pow(value, exp, n)


def verify_manual(data_dict, signature_hex, public_key):
    data_str = json.dumps(data_dict, sort_keys=True)
    digest = int(hashlib.sha256(data_str.encode()).hexdigest(), 16)
    _, n = public_key
    digest %= n
    signature = int(signature_hex, 16)
    return rsa_pow(signature, public_key) == digest


def verify_library(filename, sig_filename, pem_path="ca_public_key.pem"):
    try:
        from cryptography.hazmat.primitives import serialization, hashes
        from cryptography.hazmat.primitives.asymmetric import padding
    except ImportError:
        print("  cryptography library not installed, skipping library verification")
        return None

    with open(pem_path, "rb") as f:
        pub_key = serialization.load_pem_public_key(f.read())
    with open(filename, "rb") as f:
        file_data = f.read()
    with open(sig_filename, "rb") as f:
        sig_data = f.read()

    try:
        pub_key.verify(
            sig_data, file_data,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                         salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False


# ─── Main ────────────────────────────────────────────────────────────────────

def main():
    # Check server is running
    try:
        requests.get(API_URL, timeout=2)
    except requests.ConnectionError:
        print(f"ERROR: Server not running at {API_URL}")
        print("Start the server first: python3 server_manual.py (or server_library.py)")
        sys.exit(1)

    # Issue a certificate
    print("=" * 70)
    print("  CERTIFICATE REQUEST")
    print("=" * 70)
    resp = requests.post(f"{API_URL}/api/certificate", json={
        "roll": "2022198", "dob": "2004-03-15", "pin": "110001",
        "doc_type": "certificate",
    })
    cert = resp.json()
    print(f"  Document ID: {cert['doc_id']}")
    print(f"  NTP Server:  {cert['ntp_server']} (secure={cert['ntp_used']})")

    # Issue a grade card
    print()
    print("-" * 70)
    print("  GRADE CARD REQUEST")
    print("-" * 70)
    resp2 = requests.post(f"{API_URL}/api/certificate", json={
        "roll": "2022198", "dob": "2004-03-15", "pin": "110001",
        "doc_type": "gradecard",
    })
    gc = resp2.json()
    print(f"  Document ID: {gc['doc_id']}")

    # Detect which server is running (manual has "signature" field, library has "file" field)
    is_manual = "signature" in cert and "public_key" in cert

    # Verify via server API
    print()
    print("=" * 70)
    print("  SERVER-SIDE VERIFICATION (API)")
    print("=" * 70)
    for label, doc in [("Certificate", cert), ("Grade Card", gc)]:
        vr = requests.post(f"{API_URL}/api/verify", json={"doc_id": doc["doc_id"]})
        vd = vr.json()
        print(f"  {label}: {'PASSED' if vd['valid'] else 'FAILED'}")

    # Client-side verification
    print()
    print("=" * 70)
    if is_manual:
        print("  CLIENT-SIDE VERIFICATION (Manual RSA)")
        print("=" * 70)
        pub = (cert["public_key"]["e"], cert["public_key"]["n"])
        result = verify_manual(cert["cert_data"], cert["signature"], pub)
        print(f"  Certificate: {'PASSED' if result else 'FAILED'}")

        gc_result = verify_manual(gc["cert_data"], gc["signature"],
                                  (gc["public_key"]["e"], gc["public_key"]["n"]))
        print(f"  Grade Card:  {'PASSED' if gc_result else 'FAILED'}")
    else:
        print("  CLIENT-SIDE VERIFICATION (Library RSA-PSS)")
        print("=" * 70)
        result = verify_library(cert["file"], cert["signature_file"])
        if result is not None:
            print(f"  Certificate: {'PASSED' if result else 'FAILED'}")
        gc_result = verify_library(gc["file"], gc["signature_file"])
        if gc_result is not None:
            print(f"  Grade Card:  {'PASSED' if gc_result else 'FAILED'}")

    # Tamper detection
    print()
    print("=" * 70)
    print("  TAMPER DETECTION")
    print("=" * 70)

    if is_manual:
        # Tamper with name
        tampered = copy.deepcopy(cert["cert_data"])
        tampered["name"] = "Fake Student"
        pub = (cert["public_key"]["e"], cert["public_key"]["n"])
        print(f"  Original name: {cert['cert_data']['name']}")
        print(f"  Tampered name: {tampered['name']}")
        t_res = verify_manual(tampered, cert["signature"], pub)
        print(f"  Verification:  {'PASSED' if t_res else 'FAILED (tamper detected)'}")

        # Tamper with CGPA
        print()
        tampered2 = copy.deepcopy(cert["cert_data"])
        tampered2["cgpa"] = 10.0
        print(f"  Original CGPA: {cert['cert_data']['cgpa']}")
        print(f"  Tampered CGPA: {tampered2['cgpa']}")
        t_res2 = verify_manual(tampered2, cert["signature"], pub)
        print(f"  Verification:  {'PASSED' if t_res2 else 'FAILED (tamper detected)'}")
    else:
        # Tamper with PDF file
        pdf_file = cert["file"]
        sig_file = cert["signature_file"]
        with open(pdf_file, "rb") as f:
            original = f.read()
        tampered_path = pdf_file + ".tampered"
        with open(tampered_path, "wb") as f:
            f.write(original + b"TAMPERED")
        print(f"  Original PDF: {len(original)} bytes")
        print(f"  Tampered PDF: {len(original) + 7} bytes")
        t_res = verify_library(tampered_path, sig_file)
        if t_res is not None:
            print(f"  Verification: {'PASSED' if t_res else 'FAILED (tamper detected)'}")
        os.remove(tampered_path)

    # Re-verify originals
    print()
    print("-" * 70)
    print("  RE-VERIFICATION OF ORIGINALS")
    print("-" * 70)
    for label, doc in [("Certificate", cert), ("Grade Card", gc)]:
        vr = requests.post(f"{API_URL}/api/verify", json={"doc_id": doc["doc_id"]})
        print(f"  {label}: {'PASSED' if vr.json()['valid'] else 'FAILED'}")


if __name__ == "__main__":
    main()
