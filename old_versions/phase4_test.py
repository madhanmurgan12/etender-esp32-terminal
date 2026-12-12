"""
phase4_test.py  -  PHASE 4 test tool (laptop side)

Listens to the ESP32 on USB serial and, for every bid it receives:
  1. checks the message format and tender ID
  2. VERIFIES the bidder's RSA signature (bidder_<N>_public.pem)
  3. TEST-decrypts the Paillier ciphertext to prove the encryption is correct

Step 3 is ONLY for testing Phase 4. In the real system (Phase 5+) the cloud
never decrypts; only the Tender Authority decrypts the final result.

Usage:
  python phase4_test.py                 -> lists COM ports
  python phase4_test.py COM5            -> listen on COM5
  python phase4_test.py COM5 --tamper   -> change 1 character of every bid
                                           before checking (signature must FAIL)
  python phase4_test.py --file log.txt  -> check bid lines saved in a text file

Close the Arduino Serial Monitor first - only one program can use the port.
"""

import json
import os
import sys

from phe import paillier
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

TENDER_ID = "TND-2026-001"
BAUD = 115200
HERE = os.path.dirname(os.path.abspath(__file__))
KEY_DIR = os.path.join(HERE, "keys")


def load_keys():
    with open(os.path.join(KEY_DIR, "paillier_private.json")) as f:
        d = json.load(f)
    pub = paillier.PaillierPublicKey(int(d["n"]))
    priv = paillier.PaillierPrivateKey(pub, int(d["p"]), int(d["q"]))
    with open(os.path.join(KEY_DIR, "registry.json")) as f:
        registry = json.load(f)
    bidder_keys = {}
    for b, info in registry["bidders"].items():
        with open(os.path.join(KEY_DIR, info["public_key_file"]), "rb") as f:
            bidder_keys[int(b)] = serialization.load_pem_public_key(f.read())
    return pub, priv, bidder_keys


def check_bid(line, pub, priv, bidder_keys, tamper=False):
    """line format: BID|tender|bidder|receipt|cipher_hex|signature_hex
    signed message = tender|bidder|receipt|cipher_hex"""
    parts = line.strip().split("|")
    if len(parts) != 6 or parts[0] != "BID":
        print("  REJECT: bad message format")
        return False
    _, tender, bidder_s, receipt, cipher_hex, sig_hex = parts
    if tamper:  # simulate an attacker changing the ciphertext on the way
        last = cipher_hex[-1]
        cipher_hex = cipher_hex[:-1] + ("0" if last != "0" else "1")
        print("  (tamper mode: ciphertext changed by 1 character)")

    print(f"  Tender={tender} Bidder={bidder_s} Receipt={receipt}")
    print(f"  Ciphertext: {len(cipher_hex)} hex chars  {cipher_hex[:24]}...")
    if tender != TENDER_ID:
        print("  REJECT: wrong tender ID")
        return False
    try:
        bidder = int(bidder_s)
        cipher = int(cipher_hex, 16)
        signature = bytes.fromhex(sig_hex)
    except ValueError:
        print("  REJECT: bad number/hex field")
        return False
    if bidder not in bidder_keys:
        print("  REJECT: bidder not registered with KMC")
        return False

    signed_msg = f"{tender}|{bidder_s}|{receipt}|{cipher_hex}".encode()
    try:
        bidder_keys[bidder].verify(signature, signed_msg,
                                   padding.PKCS1v15(), hashes.SHA256())
        print("  SIGNATURE : VALID (bid really came from bidder %d, unchanged)" % bidder)
    except InvalidSignature:
        print("  SIGNATURE : INVALID -> bid REJECTED")
        return False

    if not (0 < cipher < pub.nsquare):
        print("  REJECT: ciphertext out of range")
        return False
    amount = priv.raw_decrypt(cipher)
    print(f"  TEST DECRYPT: Rs {amount}  (compare with the amount you typed)")
    return True


def handle_line(line, keys, tamper):
    line = line.strip()
    if not line:
        return
    if line.startswith("BID|"):
        print("\n=== Bid received ===")
        ok = check_bid(line, *keys, tamper=tamper)
        print("  RESULT    :", "ACCEPTED" if ok else "REJECTED")
    else:
        print("[ESP32]", line)


def main():
    args = sys.argv[1:]
    tamper = "--tamper" in args
    args = [a for a in args if a != "--tamper"]
    keys = load_keys()
    print("Keys loaded for", len(keys[2]), "bidders.")

    if args and args[0] == "--file":
        with open(args[1]) as f:
            for line in f:
                handle_line(line, keys, tamper)
        return

    import serial
    import serial.tools.list_ports
    if not args:
        print("Available ports:")
        for p in serial.tools.list_ports.comports():
            print("  ", p.device, "-", p.description)
        print("Run again with the port, e.g.:  python phase4_test.py COM5")
        return

    print(f"Listening on {args[0]} at {BAUD} baud. Press Ctrl+C to stop.")
    with serial.Serial(args[0], BAUD, timeout=1) as ser:
        while True:
            raw = ser.readline()
            if raw:
                handle_line(raw.decode(errors="replace"), keys, tamper)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped.")
