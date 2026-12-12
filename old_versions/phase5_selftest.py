"""
phase5_selftest.py  -  automatic PHASE 5 test (no hardware needed)

Pretends to be the ESP32: encrypts bids with the Paillier public key and
signs them with the bidder keys from bidder_keys.h (made by kmc.py), then
sends them to the real cloud_server.py code and checks every answer.

Uses a TEMPORARY database, so your real etender.db is not touched.

Run (Anaconda Prompt, in the etender folder):
    python phase5_selftest.py
"""

import json
import os
import re
import secrets
import sqlite3
import tempfile
import time
from math import gcd

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

import cloud_server as cs

HERE = os.path.dirname(os.path.abspath(__file__))


# ---------- ESP32 simulator ----------
def load_bidder_private_keys():
    text = open(os.path.join(HERE, "bidder_keys.h")).read()
    pems = re.findall(r'"(-----BEGIN RSA PRIVATE KEY-----.*?-----END RSA PRIVATE KEY-----\\n)"', text)
    return {i + 1: serialization.load_pem_private_key(p.replace("\\n", "\n").encode(), None)
            for i, p in enumerate(pems)}


def paillier_encrypt(n, m):
    # same formula as the ESP32:  c = (1 + m*n) * r^n mod n^2
    n2 = n * n
    while True:
        r = secrets.randbelow(n)
        if r > 0 and gcd(r, n) == 1:
            break
    return ((1 + m * n) * pow(r, n, n2)) % n2


def make_bid(n, priv, bidder, amount, seq, tender=cs.TENDER_ID, sign_as=None):
    cipher_hex = format(paillier_encrypt(n, amount), "X")
    msg = f"{tender}|{bidder}|{seq}|{cipher_hex}"
    key = priv[sign_as or bidder]
    sig = key.sign(msg.encode(), padding.PKCS1v15(), hashes.SHA256()).hex()
    return f"BID|{msg}|{sig}"


def replace_field(line, idx, value):
    p = line.split("|")
    p[idx] = value
    return "|".join(p)


# ---------- tests ----------
def main():
    tmp = tempfile.mkdtemp()
    cs.DB_FILE = os.path.join(tmp, "test.db")
    conn = cs.db_open()
    keys = cs.load_keys()
    n = keys[0]
    priv = load_bidder_private_keys()
    print(f"Loaded {len(priv)} bidder signing keys from bidder_keys.h\n")
    print("-" * 70)

    results = []

    def check(name, line, expect):
        got = cs.handle_line(conn, keys, line) or ""
        ok = got.startswith(expect)
        results.append((name, expect, got, ok))

    def check_value(name, value, expect_text):
        results.append((name, expect_text, str(value), bool(value)))

    bid1 = make_bid(n, priv, 1, 4500000, 1)
    bid2 = make_bid(n, priv, 2, 3900000, 2)
    check("Valid bid, bidder 1", bid1, "ACK|1|1")
    check("Valid bid, bidder 2", bid2, "ACK|2|2")
    check("Second bid from bidder 1", make_bid(n, priv, 1, 100, 3), "NAK|1|DUPLICATE")
    check("Replay of bidder 2's old message", bid2, "NAK|2|DUPLICATE")

    b3 = make_bid(n, priv, 3, 4100000, 4)
    c = b3.split("|")[4]
    check("Ciphertext changed in transit", replace_field(b3, 4, c[:-1] + ("0" if c[-1] != "0" else "1")),
          "NAK|3|BAD_SIGNATURE")
    check("Sequence number changed", replace_field(b3, 3, "99"), "NAK|3|BAD_SIGNATURE")
    check("Bidder 4 signs, claims to be 5", make_bid(n, priv, 5, 100, 5, sign_as=4), "NAK|5|BAD_SIGNATURE")
    check("Wrong tender ID", make_bid(n, priv, 6, 100, 6, tender="TND-2026-999"), "NAK|6|BAD_TENDER")
    check("Unregistered bidder 10", replace_field(bid1, 2, "10"), "NAK|10|NOT_REGISTERED")
    check("Ciphertext out of range", replace_field(b3, 4, "0"), "NAK|3|BAD_CIPHERTEXT")
    check("Garbage line", "BID|hello", "NAK|0|BAD_FORMAT")
    noise = bytes(range(128, 255)).decode("latin-1")
    check("Start-up noise before a valid bid", noise + b3, "ACK|3|3")
    check("Server online check (PING)", f"PING|{cs.TENDER_ID}", f"PONG|{cs.TENDER_ID}|OPEN|3")

    conn.execute("UPDATE tender SET status='CLOSED'")
    conn.commit()
    check("Bid while tender CLOSED", make_bid(n, priv, 7, 100, 7), "NAK|7|TENDER_CLOSED")
    conn.execute("UPDATE tender SET status='OPEN'")
    conn.commit()

    # stored data must be encrypted only
    rows = conn.execute("SELECT ciphertext FROM bids").fetchall()
    cols = [c[1] for c in conn.execute("PRAGMA table_info(bids)")]
    plain_free = all("4500000" not in r[0] for r in rows) and not any("amount" in c for c in cols)
    check_value("Database holds no plain amounts", plain_free, "True")
    check_value("Exactly 3 bids stored", len(rows) == 3, "True")

    ok, _ = cs.check_audit_chain(conn)
    check_value("Audit log chain intact", ok, "True")
    conn.execute("UPDATE audit_log SET detail='edited by attacker' WHERE id=2")
    conn.commit()
    ok, bad = cs.check_audit_chain(conn)
    check_value("Edited audit entry detected", (not ok) and 2 in bad, "True")

    # performance of the cloud's checks
    t0 = time.perf_counter()
    for i in range(20):
        line = make_bid(n, priv, 8, 1000 + i, 100 + i)
    gen_ms = (time.perf_counter() - t0) * 1000 / 20
    t0 = time.perf_counter()
    pub = keys[1][8]
    for i in range(20):
        p = line.split("|")
        pub.verify(bytes.fromhex(p[5]), "|".join(p[1:5]).encode(), padding.PKCS1v15(), hashes.SHA256())
    ver_ms = (time.perf_counter() - t0) * 1000 / 20

    # ---------- report ----------
    print("-" * 70)
    print(f"\n{'#':>2}  {'TEST':<36} {'EXPECTED':<24} RESULT")
    passed = 0
    for i, (name, expect, got, ok) in enumerate(results, 1):
        passed += ok
        print(f"{i:>2}  {name:<36} {expect:<24} {'PASS' if ok else 'FAIL  got: ' + got}")
    print(f"\n{passed}/{len(results)} tests passed")
    print(f"Laptop: encrypt+sign one bid (simulated) {gen_ms:.1f} ms, "
          f"signature verify {ver_ms:.2f} ms")
    print("PHASE 5 BACKEND:", "ALL TESTS PASSED" if passed == len(results) else "SOME TESTS FAILED")

    conn.close()
    try:
        os.remove(cs.DB_FILE)
        os.rmdir(tmp)
    except OSError:
        pass


if __name__ == "__main__":
    main()
