"""
cloud_server.py  -  Cloud / Laptop Processing System (Entity 3) - PHASE 5

What it does for every bid that arrives from the ESP32 over USB serial:
  1. checks the message format
  2. checks the tender ID and that the tender is OPEN
  3. checks the bidder is registered with the KMC
  4. checks the ciphertext is a valid Paillier ciphertext (0 < c < n^2)
  5. VERIFIES the bidder's RSA signature
  6. rejects a second bid from the same bidder (duplicate / replay)
  7. stores the ENCRYPTED bid in the SQLite database  etender.db
  8. writes every event to a hash-chained audit log (tamper-evident)
  9. replies to the ESP32:  ACK|bidder|receipt   or   NAK|bidder|REASON

The cloud NEVER decrypts bids. It only has the Paillier PUBLIC key.

Usage (Anaconda Prompt, in the etender folder):
  python cloud_server.py            -> lists COM ports
  python cloud_server.py COM5       -> run the server on COM5
  python cloud_server.py --show     -> print tender, stored bids, audit log
                                       and check the audit log is untouched
  python cloud_server.py --reset    -> delete the database (fresh test)
  python cloud_server.py --export   -> save bids + audit log as CSV in exports\

Protocol (one text line each, ending in newline, 115200 baud):
  ESP32 -> cloud : PING|tender
  cloud -> ESP32 : PONG|tender|status|stored_bids
  ESP32 -> cloud : BID|tender|bidder|seq|ciphertext_hex|signature_hex
  cloud -> ESP32 : ACK|bidder|receipt     or     NAK|bidder|REASON

Close the Arduino Serial Monitor first - only one program can use the port.
"""

import hashlib
import json
import os
import sqlite3
import sys
import time
from datetime import datetime

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

# ---------- Tender settings (must match the ESP32 sketch) ----------
TENDER_ID = "TND-2026-001"
TENDER_TITLE = "Road Repair Work"
TENDER_DEADLINE = "2026-12-31 23:59"   # used in Phase 6

BAUD = 115200
HERE = os.path.dirname(os.path.abspath(__file__))
KEY_DIR = os.path.join(HERE, "keys")
DB_FILE = os.path.join(HERE, "etender.db")


# =====================================================================
#                           DATABASE
# =====================================================================
def db_open():
    conn = sqlite3.connect(DB_FILE)
    conn.execute("""CREATE TABLE IF NOT EXISTS tender (
        tender_id TEXT PRIMARY KEY, title TEXT, deadline TEXT, status TEXT)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS bids (
        receipt     INTEGER PRIMARY KEY AUTOINCREMENT,
        tender_id   TEXT    NOT NULL,
        bidder      INTEGER NOT NULL,
        device_seq  INTEGER NOT NULL,
        ciphertext  TEXT    NOT NULL,
        signature   TEXT    NOT NULL,
        received_at TEXT    NOT NULL,
        UNIQUE (tender_id, bidder))""")
    conn.execute("""CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        time TEXT, event TEXT, bidder TEXT, detail TEXT,
        prev_hash TEXT, hash TEXT)""")
    conn.execute("INSERT OR IGNORE INTO tender VALUES (?,?,?,?)",
                 (TENDER_ID, TENDER_TITLE, TENDER_DEADLINE, "OPEN"))
    conn.commit()
    return conn


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def entry_hash(prev_hash, t, event, bidder, detail):
    return hashlib.sha256(f"{prev_hash}|{t}|{event}|{bidder}|{detail}".encode()).hexdigest()


def audit(conn, event, bidder="-", detail=""):
    """Each log entry contains the hash of the previous one, so changing or
    deleting any old entry breaks the chain (checked by --show)."""
    row = conn.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    prev = row[0] if row else "0" * 64
    t = now()
    h = entry_hash(prev, t, event, bidder, detail)
    conn.execute("INSERT INTO audit_log (time,event,bidder,detail,prev_hash,hash) "
                 "VALUES (?,?,?,?,?,?)", (t, event, str(bidder), detail, prev, h))
    conn.commit()
    print(f"  [AUDIT] {t}  {event:<14} bidder={bidder}  {detail}")


# =====================================================================
#                           KEYS (public only)
# =====================================================================
def load_keys():
    with open(os.path.join(KEY_DIR, "paillier_public.json")) as f:
        n = int(json.load(f)["n"])
    with open(os.path.join(KEY_DIR, "registry.json")) as f:
        registry = json.load(f)
    bidder_keys = {}
    for b, info in registry["bidders"].items():
        with open(os.path.join(KEY_DIR, info["public_key_file"]), "rb") as f:
            bidder_keys[int(b)] = serialization.load_pem_public_key(f.read())
    return n, bidder_keys


# =====================================================================
#                           BID PROCESSING
# =====================================================================
def process_bid(conn, keys, line):
    """line: BID|tender|bidder|seq|cipher_hex|signature_hex
    Returns the reply string to send back to the ESP32."""
    n, bidder_keys = keys
    parts = line.strip().split("|")

    # 1. format
    if len(parts) != 6 or parts[0] != "BID":
        audit(conn, "REJECT", "-", "BAD_FORMAT")
        return "NAK|0|BAD_FORMAT"
    _, tender, bidder_s, seq_s, cipher_hex, sig_hex = parts
    try:
        bidder = int(bidder_s)
        seq = int(seq_s)
        cipher = int(cipher_hex, 16)
        signature = bytes.fromhex(sig_hex)
    except ValueError:
        audit(conn, "REJECT", bidder_s, "BAD_FORMAT")
        return f"NAK|{bidder_s}|BAD_FORMAT"

    def reject(reason):
        audit(conn, "REJECT", bidder, f"{reason} seq={seq}")
        return f"NAK|{bidder}|{reason}"

    # 2. tender
    if tender != TENDER_ID:
        return reject("BAD_TENDER")
    status = conn.execute("SELECT status FROM tender WHERE tender_id=?",
                          (tender,)).fetchone()[0]
    if status != "OPEN":
        return reject("TENDER_CLOSED")

    # 3. registered bidder
    if bidder not in bidder_keys:
        return reject("NOT_REGISTERED")

    # 4. valid Paillier ciphertext range
    if not (0 < cipher < n * n):
        return reject("BAD_CIPHERTEXT")

    # 5. signature over exactly what the ESP32 signed
    signed_msg = f"{tender}|{bidder_s}|{seq_s}|{cipher_hex}".encode()
    try:
        bidder_keys[bidder].verify(signature, signed_msg,
                                   padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        return reject("BAD_SIGNATURE")

    # 6 + 7. store (UNIQUE(tender,bidder) blocks duplicates and replays)
    try:
        cur = conn.execute(
            "INSERT INTO bids (tender_id,bidder,device_seq,ciphertext,signature,received_at) "
            "VALUES (?,?,?,?,?,?)", (tender, bidder, seq, cipher_hex, sig_hex, now()))
        conn.commit()
    except sqlite3.IntegrityError:
        return reject("DUPLICATE")

    receipt = cur.lastrowid
    audit(conn, "BID_ACCEPTED", bidder,
          f"receipt={receipt} seq={seq} cipher_sha256={hashlib.sha256(cipher_hex.encode()).hexdigest()[:16]}")
    return f"ACK|{bidder}|{receipt}"


def process_ping(conn, line):
    """PING|tender  ->  PONG|tender|status|number_of_stored_bids"""
    tender = line.split("|")[1] if "|" in line else ""
    row = conn.execute("SELECT status FROM tender WHERE tender_id=?", (tender,)).fetchone()
    status = row[0] if row else "UNKNOWN"
    count = conn.execute("SELECT COUNT(*) FROM bids WHERE tender_id=?", (tender,)).fetchone()[0]
    reply = f"PONG|{tender}|{status}|{count}"
    print(f"[PING] terminal connected -> {reply}")
    return reply


def handle_line(conn, keys, line):
    """Returns reply text to send to the ESP32, or None.
    The ESP32 prints unreadable start-up noise when it resets (e.g. when this
    server opens the port). Non-printable characters are removed, and noise
    glued in front of a real bid line is cut off."""
    clean = "".join(ch for ch in line if 32 <= ord(ch) < 127).strip()
    if not clean:
        return None
    p = clean.find("PING|")
    if p >= 0:
        return process_ping(conn, clean[p:])
    start = clean.find("BID|")
    if start >= 0:
        print("\n=== Bid received ===")
        if start > 0:
            print(f"  (ignored {start} characters of start-up noise before the bid)")
        bid_line = clean[start:]
        reply = process_bid(conn, keys, bid_line)
        if reply.startswith("NAK|0|"):
            print(f"  (unreadable line, {len(bid_line)} chars: {bid_line[:60]!r})")
        print("  REPLY ->", reply)
        return reply
    # show only the ESP32's own messages; anything else is start-up noise
    for tag in ("[PERF]", "[ERROR]", "Phase "):
        i = clean.find(tag)
        if i >= 0:
            print("[ESP32]", clean[i:])
            break
    return None


# =====================================================================
#                           SHOW / RESET
# =====================================================================
def show():
    conn = db_open()
    print("TENDER")
    for row in conn.execute("SELECT * FROM tender"):
        print("  ", row)
    print("\nSTORED BIDS (encrypted - the cloud cannot read the amounts)")
    rows = conn.execute("SELECT receipt,bidder,device_seq,received_at,ciphertext FROM bids "
                        "ORDER BY receipt").fetchall()
    for r in rows:
        print(f"  Receipt {r[0]:>3}  Bidder {r[1]}  seq={r[2]}  {r[3]}  cipher={r[4][:20]}...")
    print(f"  Total: {len(rows)} bid(s)")

    print("\nAUDIT LOG")
    ok, bad_ids = check_audit_chain(conn)
    for (i, t, ev, b, d, p, h) in conn.execute("SELECT * FROM audit_log ORDER BY id"):
        mark = "   <-- TAMPERED" if i in bad_ids else ""
        print(f"  {i:>3} {t}  {ev:<14} bidder={b:<2} {d}{mark}")
    print("\nAudit chain check:", "OK - log not modified" if ok else "FAILED - log was modified!")


def check_audit_chain(conn):
    """Returns (ok, list_of_bad_entry_ids)."""
    prev = "0" * 64
    bad = []
    for (i, t, ev, b, d, p, h) in conn.execute("SELECT * FROM audit_log ORDER BY id"):
        if p != prev or h != entry_hash(p, t, ev, b, d):
            bad.append(i)
        prev = h
    return (len(bad) == 0, bad)


def export_csv():
    import csv
    conn = db_open()
    out = os.path.join(HERE, "exports")
    os.makedirs(out, exist_ok=True)
    for table in ("bids", "audit_log"):
        cur = conn.execute(f"SELECT * FROM {table}")
        path = os.path.join(out, f"{table}.csv")
        with open(path, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow([c[0] for c in cur.description])
            w.writerows(cur.fetchall())
        print("Saved", path)


def reset():
    if input("Type YES to delete all stored bids and the audit log: ") == "YES":
        if os.path.exists(DB_FILE):
            os.remove(DB_FILE)
        print("Database deleted.")
    else:
        print("Cancelled.")


# =====================================================================
#                           SERIAL SERVER
# =====================================================================
def run(port):
    import serial
    conn = db_open()
    keys = load_keys()
    print(f"Cloud server: tender {TENDER_ID}, {len(keys[1])} registered bidders")
    print(f"Database: {DB_FILE}")
    audit(conn, "SERVER_START", "-", f"port={port}")
    try:
        while True:
            try:
                ser = serial.Serial()
                ser.port = port
                ser.baudrate = BAUD
                ser.timeout = 1
                ser.dtr = False      # try not to reset the ESP32 when opening
                ser.rts = False
                ser.open()
                print(f"Connected to {port}. Waiting for bids... (Ctrl+C to stop)")
                while True:
                    raw = ser.readline()
                    if not raw:
                        continue
                    reply = handle_line(conn, keys, raw.decode(errors="replace"))
                    if reply:
                        ser.write((reply + "\n").encode())
            except serial.SerialException as e:
                print(f"Serial problem: {e}")
                print("Check the cable / close Arduino Serial Monitor. Retrying in 3 s...")
                time.sleep(3)
    except KeyboardInterrupt:
        audit(conn, "SERVER_STOP")
        print("\nServer stopped.")


def main():
    args = sys.argv[1:]
    if args and args[0] == "--show":
        show()
    elif args and args[0] == "--reset":
        reset()
    elif args and args[0] == "--export":
        export_csv()
    elif args:
        run(args[0])
    else:
        import serial.tools.list_ports
        print("Available ports:")
        for p in serial.tools.list_ports.comports():
            print("  ", p.device, "-", p.description)
        print("Run again with the port, e.g.:  python cloud_server.py COM5")


if __name__ == "__main__":
    main()
