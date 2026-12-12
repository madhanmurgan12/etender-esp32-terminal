"""
etender_final.py
Secure and Privacy-Preserving E-Tender System
Using Homomorphic Encryption (Paillier) and Digital Signatures (RSA)

B.Tech project - laptop software (Key Management Center, Cloud, Authority)
All cryptography is written from first principles with the Python standard
library only (secrets, hashlib, json, math). pyserial is needed only for the
two hardware modes, matplotlib only for the performance charts.

HOW TO RUN
  Spyder : set MODE below and press F5
  Prompt : python etender_final.py <mode>        e.g.  python etender_final.py tests

MODES (Table 4.2 of the report)
  demo        complete nine-bidder tender in software, every step printed
  tests       18-case security and correctness test suite
  performance benchmarks at 512/1024/2048-bit keys and 2-9 bidders (CSV + charts)
  hardware    live tender with the ESP32; bidders type in a hidden pop-up,
              the ESP32 checks the code, encrypts and signs
  terminal    live tender on the ESP32 keypad terminal (final hardware);
              the laptop only receives ciphertexts and signatures
  all         demo + tests + performance

Outputs are written to the "output" folder next to this file.
"""

import csv
import hashlib
import json
import math
import os
import secrets
import sys
import time
from datetime import datetime

# =====================================================================
#                              SETTINGS
# =====================================================================
MODE = "demo"                 # demo | tests | performance | hardware | terminal | all
PORT = None                   # e.g. "COM5"; None = auto-detect the terminal (PING/PONG)
KEY_BITS = 1024               # Paillier modulus and laptop RSA key size
TERMINAL_RSA_BITS = 1024      # bidder RSA keys generated on the ESP32
NUM_BIDDERS = 9
TENDER_ID = "TND-2026-001"
TENDER_TITLE = "Road Repair Work"
TIME_LIMIT_S = 0              # live modes: close bidding after N seconds (0 = off)
PERF_REPEATS = 20             # repetitions per operation in performance mode
PERF_E2E_REPEATS = 5          # repetitions per bidder count (2-9 bidders)
TEST_RANDOM_TENDERS = 20      # random nine-bidder tenders in test 18
BAUD = 115200

# Bids used in the software demonstration (Table 4.4)
DEMO_BIDS = {1: 2613000, 2: 2568000, 3: 2630000, 4: 2586000, 5: 2701500,
             6: 2549000, 7: 2655000, 8: 2597500, 9: 2612000}

try:
    HERE = os.path.dirname(os.path.abspath(__file__))
except NameError:                       # running cell-by-cell in an IDE
    HERE = os.getcwd()
OUT_DIR = os.path.join(HERE, "output")


class SecurityError(Exception):
    """A signature or integrity check failed."""


class TenderError(Exception):
    """An action is not allowed in the current tender state."""


# =====================================================================
#                         NUMBER THEORY
# =====================================================================
def _small_primes(limit=2000):
    sieve = bytearray([1]) * limit
    sieve[0:2] = b"\x00\x00"
    for i in range(2, int(limit ** 0.5) + 1):
        if sieve[i]:
            sieve[i * i::i] = bytearray(len(sieve[i * i::i]))
    return [i for i in range(limit) if sieve[i]]


SMALL_PRIMES = _small_primes()


def is_probable_prime(n, rounds=40):
    """Trial division by small primes, then Miller-Rabin (error < 4^-rounds)."""
    if n < 2:
        return False
    for p in SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def random_prime(bits):
    """Random prime of exactly `bits` bits; top two bits forced to 1."""
    while True:
        candidate = secrets.randbits(bits) | (3 << (bits - 2)) | 1
        if is_probable_prime(candidate):
            return candidate


def lcm(a, b):
    return a // math.gcd(a, b) * b


def modinv(a, m):
    return pow(a, -1, m)


def sha256_hex(data):
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()


def canonical(obj):
    """Canonical JSON: sorted keys, no spaces. Used for every signed message."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


# =====================================================================
#                         PAILLIER CRYPTOSYSTEM
# =====================================================================
class PaillierPublicKey:
    def __init__(self, n):
        self.n = n
        self.g = n + 1
        self.nsquare = n * n
        self.max_int = n // 3          # values above n - n/3 decode as negative

    def encrypt(self, m, r=None):
        """c = g^m * r^n mod n^2, with g^m = 1 + m*n because g = n + 1."""
        m %= self.n
        while r is None:
            cand = secrets.randbelow(self.n)
            if cand > 1 and math.gcd(cand, self.n) == 1:
                r = cand
        gm = (1 + m * self.n) % self.nsquare
        return (gm * pow(r, self.n, self.nsquare)) % self.nsquare

    def add_encrypted(self, c1, c2):                       # E(m1 + m2)
        return (c1 * c2) % self.nsquare

    def subtract_encrypted(self, c1, c2):                  # E(m1 - m2)
        return (c1 * modinv(c2, self.nsquare)) % self.nsquare

    def multiply_by_constant(self, c, k):                  # E(k * m)
        return pow(c, k % self.n, self.nsquare)

    def add_constant(self, c, k):                          # E(m + k)
        return (c * (1 + (k % self.n) * self.n)) % self.nsquare

    def valid_ciphertext(self, c):
        return 0 < c < self.nsquare and math.gcd(c, self.n) == 1


class PaillierPrivateKey:
    def __init__(self, public_key, p, q):
        n = public_key.n
        if p * q != n:
            raise ValueError("p*q != n")
        self.public_key = public_key
        self.p, self.q = p, q
        self.lam = lcm(p - 1, q - 1)                                       # lambda
        self.mu = modinv((pow(public_key.g, self.lam, public_key.nsquare) - 1) // n, n)

    def decrypt(self, c):
        """m = L(c^lambda mod n^2) * mu mod n,   L(x) = (x - 1) / n"""
        pk = self.public_key
        x = pow(c, self.lam, pk.nsquare)
        m = ((x - 1) // pk.n * self.mu) % pk.n
        return m - pk.n if m > pk.n - pk.max_int else m


def generate_paillier_keypair(bits=KEY_BITS):
    while True:
        p = random_prime(bits // 2)
        q = random_prime(bits // 2)
        n = p * q
        if p != q and n.bit_length() == bits and math.gcd(n, (p - 1) * (q - 1)) == 1:
            pub = PaillierPublicKey(n)
            return pub, PaillierPrivateKey(pub, p, q)


# =====================================================================
#                    RSA (hash-then-sign with SHA-256)
# =====================================================================
def _hash_int(message):
    if isinstance(message, str):
        message = message.encode()
    return int.from_bytes(hashlib.sha256(message).digest(), "big")


class RSAPublicKey:
    def __init__(self, n, e=65537):
        self.n, self.e = n, e

    def verify(self, message, signature):
        """s^e mod N == SHA-256(message)"""
        if not (0 < signature < self.n):
            return False
        return pow(signature, self.e, self.n) == _hash_int(message) % self.n

    def fingerprint(self):
        return sha256_hex(format(self.n, "X"))[:16]


class RSAPrivateKey:
    def __init__(self, n, e, d):
        self.n, self.e, self.d = n, e, d
        self.public_key = RSAPublicKey(n, e)

    def sign(self, message):
        """s = SHA-256(message)^d mod N"""
        return pow(_hash_int(message) % self.n, self.d, self.n)


def generate_rsa_keypair(bits=KEY_BITS, e=65537):
    while True:
        p = random_prime(bits // 2)
        q = random_prime(bits // 2)
        n = p * q
        phi = (p - 1) * (q - 1)
        if p != q and n.bit_length() == bits and math.gcd(e, phi) == 1:
            return RSAPrivateKey(n, e, modinv(e, phi))


def bid_message(bidder_id, tender_id, cipher_hex):
    """Exactly what the bidder signs: {"bidder_id":..,"cipher":..,"tender_id":..}"""
    return canonical({"bidder_id": int(bidder_id), "cipher": cipher_hex,
                      "tender_id": tender_id}).encode()


# =====================================================================
#                         HASH-CHAINED AUDIT LOG
# =====================================================================
class AuditLog:
    def __init__(self, echo=False):
        self.entries = []
        self.echo = echo

    @staticmethod
    def _entry_hash(entry):
        body = {k: v for k, v in entry.items() if k != "hash"}
        return sha256_hex(canonical(body))

    def add(self, actor, event, detail=None):
        prev = self.entries[-1]["hash"] if self.entries else "0" * 64
        entry = {"index": len(self.entries),
                 "time": datetime.now().isoformat(timespec="milliseconds"),
                 "actor": actor, "event": event, "detail": detail or {},
                 "prev_hash": prev}
        entry["hash"] = self._entry_hash(entry)
        self.entries.append(entry)
        if self.echo:
            extra = " ".join(f"{k}={v}" for k, v in (detail or {}).items())
            print(f"   [AUDIT {entry['index']:>3}] {actor:<9} {event:<18} {extra}")

    def verify(self):
        """Returns (True, None) or (False, index of the first broken entry)."""
        prev = "0" * 64
        for e in self.entries:
            if e["prev_hash"] != prev or e["hash"] != self._entry_hash(e):
                return False, e["index"]
            prev = e["hash"]
        return True, None

    def save(self, path):
        with open(path, "w") as f:
            json.dump(self.entries, f, indent=2)


# =====================================================================
#                           THE FOUR ENTITIES
# =====================================================================
class KeyManagementCenter:
    """Entity 1: creates the tender's Paillier key pair, issues and registers
    RSA identities. The Paillier private key is handed only to the authority."""

    def __init__(self, audit):
        self.audit = audit
        self.registry = {}             # name -> RSAPublicKey
        self.paillier_public = {}      # tender id -> PaillierPublicKey

    def create_tender_keys(self, tender_id, bits=KEY_BITS):
        pub, priv = generate_paillier_keypair(bits)
        self.paillier_public[tender_id] = pub
        self.audit.add("KMC", "PAILLIER_KEYGEN", {"tender": tender_id, "bits": bits})
        return priv

    def issue_identity(self, name, bits=KEY_BITS):
        key = generate_rsa_keypair(bits)
        self.register(name, key.public_key)
        return key

    def register(self, name, public_key):
        self.registry[name] = public_key
        self.audit.add("KMC", "REGISTER_KEY", {"name": name,
                                               "fingerprint": public_key.fingerprint()})

    def public_key(self, name):
        return self.registry.get(name)


class UserSite:
    """Entity 2 in software (in the hardware modes the ESP32 plays this role)."""

    def __init__(self, bidder_id, rsa_private, paillier_public):
        self.bidder_id = bidder_id
        self.key = rsa_private
        self.pk = paillier_public

    def make_bid(self, tender_id, amount):
        cipher_hex = format(self.pk.encrypt(amount), "X")
        signature = self.key.sign(bid_message(self.bidder_id, tender_id, cipher_hex))
        return {"bidder_id": self.bidder_id, "tender_id": tender_id,
                "cipher": cipher_hex, "signature": format(signature, "X")}


class Cloud:
    """Entity 3: verifies, stores and evaluates bids on ciphertexts only.
    It never holds the Paillier private key."""

    def __init__(self, kmc, audit, rsa_private):
        self.kmc = kmc
        self.audit = audit
        self.key = rsa_private
        self.tenders = {}              # id -> tender dict + state
        self.bids = {}                 # id -> {bidder_id: record}
        self.receipt_counter = 0

    def _verify_authority(self, message_obj, signature):
        auth = self.kmc.public_key("authority")
        return auth is not None and auth.verify(canonical(message_obj), signature)

    def publish_tender(self, tender, signature):
        if not self._verify_authority(tender, signature):
            raise SecurityError("tender not signed by the authority")
        self.tenders[tender["tender_id"]] = dict(tender, state="OPEN")
        self.bids[tender["tender_id"]] = {}
        self.audit.add("CLOUD", "TENDER_PUBLISHED", {"tender": tender["tender_id"]})

    def submit_bid(self, bid, now=None):
        """Returns (True, receipt, receipt_signature) or (False, reason, None)."""
        now = time.time() if now is None else now
        tender_id = bid.get("tender_id")
        bidder_id = bid.get("bidder_id")

        def reject(reason):
            self.audit.add("CLOUD", "BID_REJECTED", {"bidder": bidder_id, "reason": reason})
            return False, reason, None

        tender = self.tenders.get(tender_id)
        if tender is None:
            return reject("UNKNOWN_TENDER")
        if tender["state"] != "OPEN":
            return reject("TENDER_CLOSED")
        if tender.get("deadline") and now > tender["deadline"]:
            return reject("LATE_BID")
        try:
            bidder_id = int(bidder_id)
        except (TypeError, ValueError):
            return reject("BAD_FORMAT")
        bidder_key = self.kmc.public_key(f"bidder-{bidder_id}")
        if bidder_key is None or not 1 <= bidder_id <= tender["num_bidders"]:
            return reject("NOT_REGISTERED")
        try:
            cipher = int(bid["cipher"], 16)
            signature = int(bid["signature"], 16)
        except (KeyError, TypeError, ValueError):
            return reject("BAD_FORMAT")
        if not self.kmc.paillier_public[tender_id].valid_ciphertext(cipher):
            return reject("BAD_CIPHERTEXT")
        # signature is checked BEFORE any processing of the ciphertext
        if not bidder_key.verify(bid_message(bidder_id, tender_id, bid["cipher"]), signature):
            return reject("BAD_SIGNATURE")
        if bidder_id in self.bids[tender_id]:
            return reject("DUPLICATE")
        if any(r["cipher_int"] == cipher for r in self.bids[tender_id].values()):
            return reject("COPIED_CIPHERTEXT")

        self.receipt_counter += 1
        record = {"bidder_id": bidder_id, "tender_id": tender_id, "cipher": bid["cipher"],
                  "cipher_int": cipher, "signature": bid["signature"],
                  "receipt": self.receipt_counter, "time": now}
        self.bids[tender_id][bidder_id] = record
        receipt = {"tender_id": tender_id, "bidder_id": bidder_id,
                   "receipt": self.receipt_counter, "cipher_sha256": sha256_hex(bid["cipher"]),
                   "time": round(now, 3)}
        receipt_sig = self.key.sign(canonical(receipt))
        self.audit.add("CLOUD", "BID_ACCEPTED", {"bidder": bidder_id,
                                                 "receipt": self.receipt_counter,
                                                 "cipher_sha256": receipt["cipher_sha256"][:16]})
        return True, receipt, receipt_sig

    def close(self, close_request, signature):
        if close_request.get("action") != "close" or not self._verify_authority(close_request, signature):
            self.audit.add("CLOUD", "CLOSE_REJECTED", {"reason": "bad authority signature"})
            raise SecurityError("forged tender-close request")
        tender = self.tenders[close_request["tender_id"]]
        tender["state"] = "CLOSED"
        self.audit.add("CLOUD", "TENDER_CLOSED", {"tender": close_request["tender_id"],
                                                  "bids": len(self.bids[close_request["tender_id"]])})

    def compute_result(self, tender_id):
        """Encrypted sum + randomly blinded pairwise differences, signed."""
        tender = self.tenders[tender_id]
        if tender["state"] not in ("CLOSED", "EVALUATED"):
            self.audit.add("CLOUD", "COMPUTE_REFUSED", {"reason": "bidding still open"})
            raise TenderError("result computation before the tender is closed")
        pk = self.kmc.paillier_public[tender_id]
        records = self.bids[tender_id]
        bidders = sorted(records)
        total = pk.encrypt(0, r=1)                              # E(0) = 1
        for b in bidders:
            total = pk.add_encrypted(total, records[b]["cipher_int"])
        comparisons = []
        for i, a in enumerate(bidders):
            for b in bidders[i + 1:]:
                r = secrets.randbelow(2 ** 64) + 1              # r >= 1
                r2 = secrets.randbelow(r)                       # 0 <= r' < r
                diff = pk.subtract_encrypted(records[a]["cipher_int"], records[b]["cipher_int"])
                blinded = pk.add_constant(pk.multiply_by_constant(diff, r), r2)
                comparisons.append({"a": a, "b": b, "cipher": format(blinded, "X")})
        package = {"tender_id": tender_id, "bidders": bidders, "sum": format(total, "X"),
                   "comparisons": comparisons,
                   "cipher_sha256": {str(b): sha256_hex(records[b]["cipher"]) for b in bidders}}
        signature = self.key.sign(canonical(package))
        tender["state"] = "EVALUATED"
        self.audit.add("CLOUD", "RESULT_COMPUTED", {"bidders": len(bidders),
                                                    "comparisons": len(comparisons)})
        return package, signature

    def release_winner(self, request, signature):
        """Releases ONLY the requested bid, and only on a signed authority request."""
        if request.get("action") != "release_winner" or not self._verify_authority(request, signature):
            self.audit.add("CLOUD", "RELEASE_REJECTED", {"reason": "bad authority signature"})
            raise SecurityError("forged winner-release request")
        tender_id = request["tender_id"]
        if self.tenders[tender_id]["state"] != "EVALUATED":
            raise TenderError("result not computed yet")
        record = self.bids[tender_id][int(request["bidder_id"])]
        self.audit.add("CLOUD", "WINNER_RELEASED", {"bidder": record["bidder_id"]})
        return {k: record[k] for k in ("bidder_id", "tender_id", "cipher", "signature")}


class AuthoritySite:
    """Entity 4: the only holder of the Paillier private key. Decrypts only
    comparison signs, the winning bid and the sum (for the average)."""

    def __init__(self, kmc, audit, rsa_private, paillier_private):
        self.kmc = kmc
        self.audit = audit
        self.key = rsa_private
        self.paillier = paillier_private

    def create_tender(self, tender_id, title, num_bidders, deadline=None):
        tender = {"tender_id": tender_id, "title": title, "num_bidders": num_bidders,
                  "deadline": deadline, "created": datetime.now().isoformat(timespec="seconds")}
        self.audit.add("AUTHORITY", "TENDER_CREATED", {"tender": tender_id})
        return tender, self.key.sign(canonical(tender))

    def close_request(self, tender_id, reason="authority"):
        request = {"action": "close", "tender_id": tender_id, "reason": reason,
                   "time": round(time.time(), 3)}
        self.audit.add("AUTHORITY", "CLOSE_REQUESTED", {"reason": reason})
        return request, self.key.sign(canonical(request))

    def evaluate(self, package, signature, cloud):
        cloud_key = self.kmc.public_key("cloud")
        if cloud_key is None or not cloud_key.verify(canonical(package), signature):
            self.audit.add("AUTHORITY", "RESULT_REJECTED", {"reason": "cloud signature invalid"})
            raise SecurityError("cloud result package signature invalid")
        bidders = package["bidders"]
        if not bidders:
            self.audit.add("AUTHORITY", "NO_BIDS")
            return {"tender_id": package["tender_id"], "winner": None, "ranking": [],
                    "amount": None, "average": None, "bids": 0}

        # 1. rank from the SIGNS of the blinded differences only
        lower_than = {b: 0 for b in bidders}
        for cmp in package["comparisons"]:
            v = self.paillier.decrypt(int(cmp["cipher"], 16))   # only the sign is meaningful
            if v < 0:
                lower_than[cmp["a"]] += 1
            else:
                lower_than[cmp["b"]] += 1
        ranking = sorted(bidders, key=lambda b: (-lower_than[b], b))
        winner = ranking[0]

        # 2. signed request for ONLY the winner's ciphertext
        request = {"action": "release_winner", "tender_id": package["tender_id"],
                   "bidder_id": winner}
        record = cloud.release_winner(request, self.key.sign(canonical(request)))

        # 3. integrity: same ciphertext as evaluated, and the winner's own signature
        if sha256_hex(record["cipher"]) != package["cipher_sha256"][str(winner)]:
            raise SecurityError("released ciphertext differs from the evaluated one")
        bidder_key = self.kmc.public_key(f"bidder-{winner}")
        if not bidder_key.verify(bid_message(winner, record["tender_id"], record["cipher"]),
                                 int(record["signature"], 16)):
            raise SecurityError("winner's signature invalid")

        # 4. decrypt only the winning bid and the sum
        amount = self.paillier.decrypt(int(record["cipher"], 16))
        total = self.paillier.decrypt(int(package["sum"], 16))
        result = {"tender_id": package["tender_id"], "winner": winner, "ranking": ranking,
                  "amount": amount, "average": total / len(bidders), "bids": len(bidders)}
        self.audit.add("AUTHORITY", "RESULT_DECLARED", {"winner": winner, "amount": amount,
                                                        "average": round(result["average"])})
        return result


# =====================================================================
#                         TENDER SET-UP HELPERS
# =====================================================================
class TenderSystem:
    """All four entities for one tender (software bidders)."""

    def __init__(self, num_bidders, bits=KEY_BITS, deadline_s=None, echo=False,
                 identities=None, software_bidders=True):
        self.audit = AuditLog(echo)
        self.kmc = KeyManagementCenter(self.audit)
        identities = identities or {}

        def identity(name):
            if name in identities:
                self.kmc.register(name, identities[name].public_key)
                return identities[name]
            return self.kmc.issue_identity(name, bits)

        paillier_priv = self.kmc.create_tender_keys(TENDER_ID, bits)
        self.cloud = Cloud(self.kmc, self.audit, identity("cloud"))
        self.authority = AuthoritySite(self.kmc, self.audit, identity("authority"), paillier_priv)
        self.users = {}
        if software_bidders:
            for i in range(1, num_bidders + 1):
                self.users[i] = UserSite(i, identity(f"bidder-{i}"),
                                         self.kmc.paillier_public[TENDER_ID])
        deadline = time.time() + deadline_s if deadline_s else None
        tender, sig = self.authority.create_tender(TENDER_ID, TENDER_TITLE, num_bidders, deadline)
        self.cloud.publish_tender(tender, sig)

    def close_and_evaluate(self):
        req, sig = self.authority.close_request(TENDER_ID)
        self.cloud.close(req, sig)
        package, psig = self.cloud.compute_result(TENDER_ID)
        return self.authority.evaluate(package, psig, self.cloud)


def run_software_tender(bids, bits=KEY_BITS, identities=None):
    system = TenderSystem(max(bids), bits, identities=identities)
    for i, amount in bids.items():
        ok, info, _ = system.cloud.submit_bid(system.users[i].make_bid(TENDER_ID, amount))
        if not ok:
            raise RuntimeError(f"bid {i} rejected: {info}")
    return system, system.close_and_evaluate()


def rupees(value):
    v = int(round(value))
    s = str(abs(v))
    if len(s) > 3:
        head, tail = s[:-3], s[-3:]
        groups = []
        while len(head) > 2:
            groups.insert(0, head[-2:])
            head = head[:-2]
        if head:
            groups.insert(0, head)
        s = ",".join(groups) + "," + tail
    return ("-" if v < 0 else "") + "Rs. " + s


def short(x, n=24):
    s = x if isinstance(x, str) else format(x, "X")
    return s[:n] + "..." if len(s) > n else s


def banner(title):
    print("\n" + "=" * 72)
    print(" " + title)
    print("=" * 72)


def ensure_out():
    os.makedirs(OUT_DIR, exist_ok=True)


# =====================================================================
#                              MODE: DEMO
# =====================================================================
def run_demo(bits=KEY_BITS):
    banner(f"DEMO - nine-bidder tender {TENDER_ID} ({bits}-bit keys)")
    t0 = time.perf_counter()
    system = TenderSystem(NUM_BIDDERS, bits, echo=False)
    pk = system.kmc.paillier_public[TENDER_ID]
    print("\n[1] KEY MANAGEMENT CENTER")
    print(f"    Paillier public key n ({pk.n.bit_length()} bits): {short(pk.n)}   g = n + 1")
    print("    Paillier private key (lambda, mu) -> given ONLY to the Tender Authority")
    for name, key in system.kmc.registry.items():
        print(f"    RSA identity {name:<10} N={short(key.n, 16)}  e={key.e}  fingerprint {key.fingerprint()}")
    print(f"    Keys ready in {(time.perf_counter() - t0) * 1000:.0f} ms")

    print("\n[2] USER SITES: encrypt with Paillier, sign with RSA  -> [3] CLOUD verifies")
    for i, amount in DEMO_BIDS.items():
        bid = system.users[i].make_bid(TENDER_ID, amount)
        ok, receipt, rsig = system.cloud.submit_bid(bid)
        print(f"    Bidder-{i}: C={short(bid['cipher'], 18)} (mod n², {2 * pk.n.bit_length()}-bit)"
              f" sig={short(bid['signature'], 12)} -> "
              + (f"ACCEPTED, receipt #{receipt['receipt']} (cloud-signed)" if ok else f"REJECTED {receipt}"))

    print("\n[4] AUTHORITY closes the tender (signed close request)")
    req, sig = system.authority.close_request(TENDER_ID)
    system.cloud.close(req, sig)

    print("\n[3] CLOUD computes on ciphertexts only")
    package, psig = system.cloud.compute_result(TENDER_ID)
    print(f"    E(SUM) = {short(package['sum'])}")
    print(f"    {len(package['comparisons'])} blinded comparisons E(r(Ba-Bb)+r'), e.g. "
          f"B{package['comparisons'][0]['a']} vs B{package['comparisons'][0]['b']}: "
          f"{short(package['comparisons'][0]['cipher'], 18)}")
    print(f"    Result package signed by the cloud: {short(format(psig, 'X'), 18)}")

    print("\n[4] AUTHORITY verifies, ranks from signs, decrypts only the winner")
    result = system.authority.evaluate(package, psig, system.cloud)
    print("    Ranking: " + ", ".join(f"L{k + 1}=Bidder-{b}" for k, b in enumerate(result["ranking"])))
    print(f"    WINNER (L1): Bidder-{result['winner']}   amount {rupees(result['amount'])}")
    print(f"    Average of all bids (from the homomorphic sum): {rupees(result['average'])}")
    print("    Losing bid amounts were never decrypted.")

    expected = sorted(DEMO_BIDS, key=lambda b: DEMO_BIDS[b])
    ok = (result["ranking"] == expected and result["amount"] == DEMO_BIDS[expected[0]]
          and abs(result["average"] - sum(DEMO_BIDS.values()) / len(DEMO_BIDS)) < 1e-6)
    print(f"\n    Demo-only cross-check against plaintext bids: {'CORRECT' if ok else 'WRONG'}")
    chain_ok, _ = system.audit.verify()
    print(f"    Audit log: {len(system.audit.entries)} entries, chain {'INTACT' if chain_ok else 'BROKEN'}")
    ensure_out()
    system.audit.save(os.path.join(OUT_DIR, "audit_log_demo.json"))
    print(f"    Saved output/audit_log_demo.json   (total {time.perf_counter() - t0:.2f} s)")
    return ok and chain_ok


# =====================================================================
#                              MODE: TESTS
# =====================================================================
def run_tests(bits=KEY_BITS):
    banner(f"SECURITY AND CORRECTNESS TEST SUITE ({bits}-bit keys)")
    import copy
    results = {}
    S = TenderSystem(NUM_BIDDERS, bits, deadline_s=3600)
    cloud, auth, kmc = S.cloud, S.authority, S.kmc
    pk = kmc.paillier_public[TENDER_ID]
    attacker = generate_rsa_keypair(bits)

    def reason(bid, now=None):
        ok, info, _ = cloud.submit_bid(bid, now)
        return "ACCEPTED" if ok else info

    b1 = S.users[1].make_bid(TENDER_ID, 2500000)

    t = dict(b1)
    last = t["cipher"][-1]
    t["cipher"] = t["cipher"][:-1] + ("0" if last != "0" else "1")
    results[1] = reason(t) == "BAD_SIGNATURE"

    t = dict(b1, cipher=format(pk.add_constant(int(b1["cipher"], 16), -100000), "X"))
    results[2] = reason(t) == "BAD_SIGNATURE"

    c = format(pk.encrypt(100), "X")
    forged = {"bidder_id": 2, "tender_id": TENDER_ID, "cipher": c,
              "signature": format(attacker.sign(bid_message(2, TENDER_ID, c)), "X")}
    results[3] = reason(forged) == "BAD_SIGNATURE"

    unreg = {"bidder_id": 10, "tender_id": TENDER_ID, "cipher": c,
             "signature": format(attacker.sign(bid_message(10, TENDER_ID, c)), "X")}
    results[4] = reason(unreg) == "NOT_REGISTERED"

    ok6, receipt, rsig = cloud.submit_bid(b1)
    results[6] = ok6

    stolen_same_sig = dict(b1, bidder_id=2)                     # bidder 2 claims bidder 1's bid
    stolen_resigned = {"bidder_id": 2, "tender_id": TENDER_ID, "cipher": b1["cipher"],
                       "signature": format(S.users[2].key.sign(
                           bid_message(2, TENDER_ID, b1["cipher"])), "X")}
    results[5] = (reason(stolen_same_sig) == "BAD_SIGNATURE"
                  and reason(stolen_resigned) == "COPIED_CIPHERTEXT")

    results[7] = ok6 and kmc.public_key("cloud").verify(canonical(receipt), rsig)
    results[8] = reason(b1) == "DUPLICATE"

    try:
        cloud.compute_result(TENDER_ID)
        results[9] = False
    except TenderError:
        results[9] = True

    fake_close = {"action": "close", "tender_id": TENDER_ID, "reason": "attacker", "time": 0}
    try:
        cloud.close(fake_close, attacker.sign(canonical(fake_close)))
        results[10] = False
    except SecurityError:
        results[10] = cloud.tenders[TENDER_ID]["state"] == "OPEN"

    late = S.users[3].make_bid(TENDER_ID, 2400000)
    results[11] = reason(late, now=cloud.tenders[TENDER_ID]["deadline"] + 1) == "LATE_BID"

    for i in range(2, NUM_BIDDERS + 1):
        cloud.submit_bid(S.users[i].make_bid(TENDER_ID, 2400000 + i * 1000))
    req, sig = auth.close_request(TENDER_ID)
    cloud.close(req, sig)
    package, psig = cloud.compute_result(TENDER_ID)

    tampered = copy.deepcopy(package)
    tampered["comparisons"][0]["cipher"] = format(pk.encrypt(-5), "X")
    try:
        auth.evaluate(tampered, psig, cloud)
        results[12] = False
    except SecurityError:
        results[12] = True

    fake_rel = {"action": "release_winner", "tender_id": TENDER_ID, "bidder_id": 5}
    try:
        cloud.release_winner(fake_rel, attacker.sign(canonical(fake_rel)))
        results[13] = False
    except SecurityError:
        results[13] = True

    results[14] = pk.encrypt(2500000) != pk.encrypt(2500000)

    def holds_private(obj, depth=0):
        if isinstance(obj, PaillierPrivateKey):
            return True
        if depth > 2 or not hasattr(obj, "__dict__"):
            return False
        return any(holds_private(v, depth + 1) for v in vars(obj).values())
    results[15] = not holds_private(cloud)

    result = auth.evaluate(package, psig, cloud)
    results[16] = S.audit.verify()[0]
    edited = copy.deepcopy(S.audit)
    edited.entries[3]["detail"]["reason"] = "edited by insider"
    ok17, bad = edited.verify()
    results[17] = (not ok17) and bad == 3

    print(f"    Running {TEST_RANDOM_TENDERS} random nine-bidder tenders ...")
    identities = {name: generate_rsa_keypair(bits)
                  for name in ["cloud", "authority"] + [f"bidder-{i}" for i in range(1, 10)]}
    all_ok = result["winner"] == 2           # 2400000+2000 is lowest among bidders 2..9; 1 bid 2500000
    for _ in range(TEST_RANDOM_TENDERS):
        amounts = {}
        while len(amounts) < 9:
            v = 1000000 + secrets.randbelow(9000000)
            if v not in amounts.values():
                amounts[len(amounts) + 1] = v
        _, res = run_software_tender(amounts, bits, identities)
        expected = sorted(amounts, key=lambda b: amounts[b])
        all_ok &= (res["winner"] == expected[0] and res["amount"] == amounts[expected[0]]
                   and res["ranking"] == expected
                   and abs(res["average"] - sum(amounts.values()) / 9) < 1e-6)
    results[18] = all_ok

    names = {
        1: ("Ciphertext tampered in transit", "Rejected: signature invalid"),
        2: ("Homomorphic modification (-Rs.1,00,000)", "Rejected: signature invalid"),
        3: ("Bid signed with attacker's key", "Rejected"),
        4: ("Unregistered bidder", "Rejected"),
        5: ("Another bidder's ciphertext under own name", "Rejected"),
        6: ("Genuine signed bid", "Accepted"),
        7: ("Cloud receipt signature", "Valid"),
        8: ("Replayed / duplicate bid", "Rejected"),
        9: ("Result computation before deadline", "Refused"),
        10: ("Forged tender-close request", "Rejected"),
        11: ("Bid after deadline", "Rejected"),
        12: ("Tampered cloud result package", "Rejected by authority"),
        13: ("Forged winner-release request", "Rejected by cloud"),
        14: ("Same amount encrypted twice", "Different ciphertexts"),
        15: ("Cloud holds Paillier private key?", "No"),
        16: ("Audit-log chain integrity", "Intact"),
        17: ("Audit-log entry edited by insider", "Detected"),
        18: (f"{TEST_RANDOM_TENDERS} random 9-bidder tenders", "Winner, amount, ranking, average correct"),
    }
    print(f"\n {'#':>2}  {'Test case (attack / check)':<44} {'Expected behaviour':<40} Result")
    rows = []
    for k in range(1, 19):
        status = "PASS" if results[k] else "FAIL"
        print(f" {k:>2}  {names[k][0]:<44} {names[k][1]:<40} {status}")
        rows.append([k, names[k][0], names[k][1], status])
    passed = sum(results.values())
    print(f"\n {passed}/18 tests passed")
    ensure_out()
    with open(os.path.join(OUT_DIR, "test_results.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["#", "Test case", "Expected", "Result"])
        w.writerows(rows)
    print(" Saved output/test_results.csv")
    return passed == 18


# =====================================================================
#                          MODE: PERFORMANCE
# =====================================================================
def _avg_ms(fn, repeats):
    t0 = time.perf_counter()
    for _ in range(repeats):
        fn()
    return (time.perf_counter() - t0) * 1000 / repeats


def run_performance():
    banner(f"PERFORMANCE ({PERF_REPEATS} repetitions per operation)")
    ensure_out()
    sizes = [512, 1024, 2048]
    ops = ["Paillier key generation", "RSA key generation", "Paillier encryption",
           "Paillier decryption", "Homomorphic addition", "Homomorphic scalar multiplication",
           "RSA signing", "RSA verification"]
    table = {op: {} for op in ops}
    for bits in sizes:
        print(f"    {bits}-bit ...")
        pub, priv = generate_paillier_keypair(bits)
        rsa_key = generate_rsa_keypair(bits)
        c1, c2 = pub.encrypt(2549000), pub.encrypt(2568000)
        k = secrets.randbits(64)
        msg = b'{"bidder_id":1,"cipher":"ABCDEF","tender_id":"TND-2026-001"}'
        s = rsa_key.sign(msg)
        table["Paillier key generation"][bits] = _avg_ms(lambda: generate_paillier_keypair(bits), PERF_REPEATS)
        table["RSA key generation"][bits] = _avg_ms(lambda: generate_rsa_keypair(bits), PERF_REPEATS)
        table["Paillier encryption"][bits] = _avg_ms(lambda: pub.encrypt(2549000), PERF_REPEATS)
        table["Paillier decryption"][bits] = _avg_ms(lambda: priv.decrypt(c1), PERF_REPEATS)
        table["Homomorphic addition"][bits] = _avg_ms(lambda: pub.add_encrypted(c1, c2), PERF_REPEATS * 50)
        table["Homomorphic scalar multiplication"][bits] = _avg_ms(lambda: pub.multiply_by_constant(c1, k), PERF_REPEATS)
        table["RSA signing"][bits] = _avg_ms(lambda: rsa_key.sign(msg), PERF_REPEATS)
        table["RSA verification"][bits] = _avg_ms(lambda: rsa_key.public_key.verify(msg, s), PERF_REPEATS * 10)

    print(f"\n    {'Operation':<36}" + "".join(f"{b:>10}-bit" for b in sizes))
    for op in ops:
        print(f"    {op:<36}" + "".join(f"{table[op][b]:>14.2f}" for b in sizes))
    with open(os.path.join(OUT_DIR, "performance_operations.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["Operation"] + [f"{b}-bit (ms)" for b in sizes])
        for op in ops:
            w.writerow([op] + [f"{table[op][b]:.3f}" for b in sizes])

    print(f"\n    End-to-end time vs number of bidders ({KEY_BITS}-bit keys, ms)")
    identities = {name: generate_rsa_keypair(KEY_BITS)
                  for name in ["cloud", "authority"] + [f"bidder-{i}" for i in range(1, 10)]}
    e2e = []
    for n in range(2, 10):
        acc = [0.0, 0.0, 0.0, 0.0]
        for _ in range(PERF_E2E_REPEATS):
            S = TenderSystem(n, KEY_BITS, identities=identities)
            amounts = {i: 2000000 + secrets.randbelow(1000000) for i in range(1, n + 1)}
            t0 = time.perf_counter()
            bids = [S.users[i].make_bid(TENDER_ID, amounts[i]) for i in amounts]
            user = (time.perf_counter() - t0) * 1000 / n
            t0 = time.perf_counter()
            for b in bids:
                S.cloud.submit_bid(b)
            verify = (time.perf_counter() - t0) * 1000
            req, sig = S.authority.close_request(TENDER_ID)
            S.cloud.close(req, sig)
            t0 = time.perf_counter()
            package, psig = S.cloud.compute_result(TENDER_ID)
            compute = (time.perf_counter() - t0) * 1000
            t0 = time.perf_counter()
            S.authority.evaluate(package, psig, S.cloud)
            authority = (time.perf_counter() - t0) * 1000
            for j, v in enumerate((user, verify, compute, authority)):
                acc[j] += v / PERF_E2E_REPEATS
        total = acc[0] * n + acc[1] + acc[2] + acc[3]
        e2e.append([n] + acc + [total])
    print(f"    {'Bidders':>7} {'User/bid':>10} {'Cloud verify':>13} {'Cloud compute':>14} {'Authority':>10} {'Total':>9}")
    for row in e2e:
        print(f"    {row[0]:>7} {row[1]:>10.1f} {row[2]:>13.1f} {row[3]:>14.1f} {row[4]:>10.1f} {row[5]:>9.1f}")
    with open(os.path.join(OUT_DIR, "performance_bidders.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["Bidders", "User site per bid (ms)", "Cloud verify all (ms)",
                    "Cloud compute (ms)", "Authority (ms)", "Total (ms)"])
        w.writerows([[r[0]] + [f"{v:.2f}" for v in r[1:]] for r in e2e])

    try:
        import matplotlib
        if "spyder" not in sys.modules and not os.environ.get("DISPLAY") and os.name != "nt":
            matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        fig, ax = plt.subplots(figsize=(9, 5))
        for op in ops:
            ax.plot(sizes, [max(table[op][b], 1e-3) for b in sizes], marker="o", label=op)
        ax.set_yscale("log")
        ax.set_xticks(sizes)
        ax.set_xlabel("Key size (bits)")
        ax.set_ylabel("Time per operation (ms, log scale)")
        ax.set_title("Cryptographic operation cost versus key size")
        ax.grid(True, which="both", alpha=0.3)
        ax.legend(fontsize=8)
        fig.tight_layout()
        fig.savefig(os.path.join(OUT_DIR, "chart_operations.png"), dpi=150)
        fig2, ax2 = plt.subplots(figsize=(9, 5))
        xs = [r[0] for r in e2e]
        for j, label in enumerate(["User site / bid", "Cloud verify (all)", "Cloud compute",
                                   "Authority", "Total"], start=1):
            ax2.plot(xs, [r[j] for r in e2e], marker="o", label=label)
        ax2.set_xlabel("Number of bidders")
        ax2.set_ylabel("Time (ms)")
        ax2.set_title(f"Scalability with the number of bidders ({KEY_BITS}-bit keys)")
        ax2.grid(True, alpha=0.3)
        ax2.legend()
        fig2.tight_layout()
        fig2.savefig(os.path.join(OUT_DIR, "chart_bidders.png"), dpi=150)
        if "spyder" in sys.modules:
            plt.show()
        plt.close("all")
        print("\n    Saved charts: output/chart_operations.png, output/chart_bidders.png")
    except ImportError:
        print("\n    matplotlib not installed - charts skipped (CSV files saved)")
    print("    Saved output/performance_operations.csv, output/performance_bidders.csv")
    return True


# =====================================================================
#                 HARDWARE / TERMINAL MODES (ESP32 over USB)
# =====================================================================
def code_hash(tender_id, who, code):
    """Secret codes are stored on the terminal only as SHA-256(tender:bidder:code)."""
    return sha256_hex(f"{tender_id}:{who}:{code}")


def hidden_input(prompt):
    """Hidden pop-up entry (falls back to a hidden console prompt)."""
    try:
        import tkinter as tk
        from tkinter import simpledialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        value = simpledialog.askstring("E-Tender", prompt, show="*", parent=root)
        root.destroy()
        return value or ""
    except Exception:
        import getpass
        return getpass.getpass(prompt + ": ")


class TerminalLink:
    def __init__(self, device):
        import serial
        self.device = device
        self.ser = serial.Serial()
        self.ser.port = device
        self.ser.baudrate = BAUD
        self.ser.timeout = 0.2
        self.ser.dtr = False
        self.ser.rts = False
        self.ser.open()

    def send(self, line):
        self.ser.write((line + "\n").encode())
        self.ser.flush()
        time.sleep(0.03)

    def read_line(self):
        """Next terminal message starting with '@', or None. Boot noise is ignored."""
        raw = self.ser.readline()
        if not raw:
            return None
        text = "".join(ch for ch in raw.decode(errors="replace") if 32 <= ord(ch) < 127).strip()
        at = text.find("@")
        return text[at:] if at >= 0 else None

    def ping(self, seconds=10):
        end = time.time() + seconds
        next_ping = 0
        while time.time() < end:
            if time.time() >= next_ping:
                self.send("PING")
                next_ping = time.time() + 1.0
            line = self.read_line()
            if line and line.startswith("@PONG etender-esp32"):
                self.version = line[6:]
                time.sleep(0.3)
                self.ser.reset_input_buffer()
                return True
        return False

    def close(self):
        try:
            self.ser.close()
        except Exception:
            pass


def find_terminal(port=PORT, quiet=False):
    import serial
    import serial.tools.list_ports
    devices = [port] if port else [p.device for p in serial.tools.list_ports.comports()]
    for dev in devices:
        try:
            link = TerminalLink(dev)
        except (serial.SerialException, OSError) as e:
            if not quiet:
                print(f"    {dev}: cannot open ({e})")
            continue
        if link.ping():
            if not quiet:
                print(f"    Terminal found on {dev}: {link.version}")
            return link
        link.close()
    return None


class LiveTender:
    """Runs a real tender with the ESP32 terminal as the User Site."""

    def __init__(self, mode):
        self.mode = mode
        self.audit = AuditLog(echo=True)
        self.kmc = KeyManagementCenter(self.audit)
        self.paillier_priv = self.kmc.create_tender_keys(TENDER_ID, KEY_BITS)
        self.cloud = Cloud(self.kmc, self.audit, self.kmc.issue_identity("cloud", KEY_BITS))
        self.authority = AuthoritySite(self.kmc, self.audit,
                                       self.kmc.issue_identity("authority", KEY_BITS),
                                       self.paillier_priv)
        self.codes = {i: f"{secrets.randbelow(10 ** 6):06d}" for i in range(1, NUM_BIDDERS + 1)}
        self.admin_code = f"{secrets.randbelow(10 ** 6):06d}"
        self.device_keys = None
        self.locked = set()
        self.terminal_ms = {}
        self.link = None
        self.closed = False
        self.start_time = None

    # ---------- provisioning ----------
    def provision(self, first):
        link = self.link
        print(f"    Requesting bidder keys (KEYS {TERMINAL_RSA_BITS} {NUM_BIDDERS}); "
              "the first time the ESP32 generates them, about 2 s each ...")
        link.send(f"KEYS {TERMINAL_RSA_BITS} {NUM_BIDDERS}")
        pubs, keytimes = {}, {}
        end = time.time() + 40 + 10 * NUM_BIDDERS
        while time.time() < end:
            line = link.read_line()
            if not line:
                continue
            p = line.split()
            if p[0] == "@KEYTIME" and len(p) == 3:
                keytimes[int(p[1])] = int(p[2])
                print(f"      Bidder-{p[1]}: RSA-{TERMINAL_RSA_BITS} key generated on-chip in {p[2]} ms")
            elif p[0] == "@PUB" and len(p) == 3:
                pubs[int(p[1])] = int(p[2], 16)
            elif p[0] == "@DONE":
                break
            elif p[0] == "@ERROR":
                print("      Terminal error:", line)
        if len(pubs) != NUM_BIDDERS:
            print("    Terminal did not report all public keys.")
            return False
        if first:
            for i, n in pubs.items():
                self.kmc.register(f"bidder-{i}", RSAPublicKey(n))
            self.device_keys = pubs
            if keytimes:
                ensure_out()
                with open(os.path.join(OUT_DIR, "esp32_keygen_times.csv"), "w", newline="") as f:
                    w = csv.writer(f)
                    w.writerow(["Bidder", "Time (ms)"])
                    for i in sorted(keytimes):
                        w.writerow([i, keytimes[i]])
                    w.writerow(["Average", round(sum(keytimes.values()) / len(keytimes))])
                print(f"      Average on-chip key generation: "
                      f"{sum(keytimes.values()) / len(keytimes):.0f} ms (saved esp32_keygen_times.csv)")
            else:
                print("      Keys loaded from the terminal's flash (generated earlier).")
        elif pubs != self.device_keys:
            self.audit.add("CLOUD", "DEVICE_REJECTED", {"reason": "public keys do not match"})
            print("    !!! DIFFERENT DEVICE - its RSA public keys do not match. Rejected.")
            return False
        else:
            self.audit.add("CLOUD", "DEVICE_VERIFIED", {"keys": len(pubs)})
            print("    Device identity verified: RSA public keys match the registered keys.")

        pk = self.kmc.paillier_public[TENDER_ID]
        link.send(f"TENDER {TENDER_ID} {format(pk.n, 'X')}")
        for i in range(1, NUM_BIDDERS + 1):
            link.send(f"CODE {i} {code_hash(TENDER_ID, i, self.codes[i])}")
        link.send(f"ADMIN {code_hash(TENDER_ID, 'AUTHORITY', self.admin_code)}")
        for b in self.cloud.bids.get(TENDER_ID, {}):
            link.send(f"MARKBID {b}")
        for b in self.locked:
            link.send(f"LOCK {b}")
        link.send(f"OPEN {NUM_BIDDERS}")
        return True

    def connect(self, first):
        if first:
            print("\n[1] Looking for the ESP32 terminal (PING / @PONG) ...")
            self.link = find_terminal(PORT)
            if not self.link:
                print("    Terminal not found. Close the Arduino Serial Monitor, check the cable"
                      " and PORT, then run again.")
                return False
            return self.provision(first=True)
        print("\n    USB disconnected. Accepted bids are kept at the cloud. Waiting for the terminal"
              " (Ctrl+C = close bidding) ...")
        self.audit.add("CLOUD", "DEVICE_DISCONNECTED")
        import serial
        while True:
            time.sleep(2)
            try:
                link = find_terminal(PORT, quiet=True)
                if not link:
                    continue
                self.link = link
                if self.provision(first=False):
                    print("    Reconnected; tender state restored (MARKBID / LOCK). Bidding continues.")
                    return True
                link.close()
            except (serial.SerialException, OSError):
                try:
                    self.link.close()
                except Exception:
                    pass          # unplugged again during the check: keep waiting

    def write_codes(self):
        ensure_out()
        path = os.path.join(OUT_DIR, "secret_codes.txt")
        lines = [f"TENDER {TENDER_ID} - {TENDER_TITLE}",
                 f"Created {datetime.now().isoformat(timespec='seconds')}",
                 "SECRET CODES - give each bidder only their own slip", ""]
        lines += [f"  Bidder {i} : {self.codes[i]}" for i in range(1, NUM_BIDDERS + 1)]
        lines += ["", f"  AUTHORITY CLOSE CODE (key D on the terminal): {self.admin_code}"]
        with open(path, "w") as f:
            f.write("\n".join(lines) + "\n")
        print("\n[2] SECRET CODES (shown once, also saved to output/secret_codes.txt)")
        for line in lines[3:]:
            print("   " + line)

    # ---------- messages from the terminal ----------
    def handle_terminal_line(self, line):
        """Handles one terminal message. Returns 'close' when the authority closed bidding."""
        p = line.split()
        tag = p[0]
        if tag == "@BID" and len(p) >= 4:
            bidder = int(p[1])
            if len(p) >= 5:
                self.terminal_ms[bidder] = int(p[4])
            bid = {"bidder_id": bidder, "tender_id": TENDER_ID, "cipher": p[2], "signature": p[3]}
            ok, info, rsig = self.cloud.submit_bid(bid)
            if ok:
                self.link.send(f"ACK {bidder} OK {info['receipt']}")
                print(f"    Bidder-{bidder}: ACCEPTED, receipt #{info['receipt']} "
                      f"(cloud receipt signature {short(format(rsig, 'X'), 12)}); "
                      f"terminal encrypt+sign {p[4] if len(p) >= 5 else '?'} ms")
            else:
                self.link.send(f"ACK {bidder} FAIL {info}")
                print(f"    Bidder-{bidder}: REJECTED ({info})")
        elif tag == "@AUTHFAIL" and len(p) == 3:
            self.audit.add("TERMINAL", "WRONG_CODE", {"bidder": p[1], "tries_left": p[2]})
        elif tag == "@LOCKED" and len(p) == 2:
            self.locked.add(int(p[1]))
            self.audit.add("TERMINAL", "BIDDER_LOCKED", {"bidder": p[1]})
        elif tag == "@ADMINFAIL":
            self.audit.add("TERMINAL", "WRONG_AUTHORITY_CODE", {"tries_left": p[1] if len(p) > 1 else "?"})
        elif tag == "@CLOSEREQ":
            print("\n    Authority close code accepted on the terminal (key D).")
            return "close"
        elif tag == "@ERROR":
            print("    Terminal:", line)
        return None

    def wait_for(self, prefixes, timeout):
        end = time.time() + timeout
        while time.time() < end:
            line = self.link.read_line()
            if not line:
                continue
            if line.split()[0] in prefixes:
                return line
            self.handle_terminal_line(line)
        return None

    # ---------- closing and result ----------
    def close_and_publish(self, reason):
        if self.closed:
            return
        self.closed = True
        banner(f"CLOSING BIDDING ({reason})")
        req, sig = self.authority.close_request(TENDER_ID, reason)
        self.cloud.close(req, sig)
        try:
            self.link.send("CLOSE")
        except Exception:
            pass
        package, psig = self.cloud.compute_result(TENDER_ID)
        print(f"    Cloud: encrypted sum + {len(package['comparisons'])} blinded comparisons, package signed")
        result = self.authority.evaluate(package, psig, self.cloud)
        banner("TENDER RESULT")
        if result["winner"] is None:
            print("    No valid bids were received.")
            msg = "RESULT 0 0"
        else:
            print("    Ranking: " + ", ".join(f"L{k + 1}=Bidder-{b}" for k, b in enumerate(result["ranking"])))
            print(f"    WINNER (L1): Bidder-{result['winner']}   {rupees(result['amount'])}")
            print(f"    Average bid: {rupees(result['average'])}   ({result['bids']} bids)")
            print("    Losing bid amounts were never decrypted.")
            msg = f"RESULT {result['winner']} {result['amount']}"
        try:
            self.link.send(msg)
        except Exception:
            pass
        chain_ok, _ = self.audit.verify()
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        ensure_out()
        self.audit.save(os.path.join(OUT_DIR, f"audit_log_{self.mode}_{stamp}.json"))
        with open(os.path.join(OUT_DIR, f"result_{self.mode}_{stamp}.json"), "w") as f:
            json.dump({"result": result, "terminal_encrypt_sign_ms": self.terminal_ms}, f, indent=2)
        print(f"    Audit chain {'INTACT' if chain_ok else 'BROKEN'}; saved output/audit_log_{self.mode}_{stamp}.json"
              f" and result_{self.mode}_{stamp}.json")
        return result

    # ---------- main loops ----------
    def time_up(self):
        return TIME_LIMIT_S and time.time() - self.start_time > TIME_LIMIT_S

    def run(self):
        import serial
        banner(f"LIVE TENDER - {self.mode.upper()} MODE - {TENDER_ID}")
        if not self.connect(first=True):
            return None
        tender, sig = self.authority.create_tender(TENDER_ID, TENDER_TITLE, NUM_BIDDERS,
                                                   time.time() + TIME_LIMIT_S if TIME_LIMIT_S else None)
        self.cloud.publish_tender(tender, sig)
        self.write_codes()
        self.start_time = time.time()
        banner("BIDDING OPEN")
        if self.mode == "terminal":
            print("    Bidders use the keypad: bidder no. #, code #, amount #, amount #, #")
            print("    Close: key D + authority code on the terminal"
                  + (f", or after {TIME_LIMIT_S} s" if TIME_LIMIT_S else "") + ", or Ctrl+C here.")
        else:
            print("    Bidders type in the hidden pop-up; the ESP32 checks the code, encrypts and signs.")
            print("    Leave the bidder number empty to close bidding.")
        try:
            while not self.closed:
                try:
                    if self.mode == "terminal":
                        if self.time_up():
                            return self.close_and_publish("time limit")
                        line = self.link.read_line()
                        if line and self.handle_terminal_line(line) == "close":
                            return self.close_and_publish("authority code on terminal")
                    else:
                        if self.hardware_round() == "close":
                            return self.close_and_publish("authority (laptop)")
                except (serial.SerialException, OSError):
                    self.link.close()
                    self.connect(first=False)
        except KeyboardInterrupt:
            return self.close_and_publish("Ctrl+C on laptop")

    def hardware_round(self):
        if self.time_up():
            return "close"
        b = input("\n  Bidder number (1-9, Enter = close bidding): ").strip()
        if b == "":
            return "close"
        if not b.isdigit() or not 1 <= int(b) <= NUM_BIDDERS:
            print("    Invalid bidder number.")
            return None
        if int(b) in self.cloud.bids.get(TENDER_ID, {}):
            print(f"    Bidder {b} has already submitted a bid.")
            return None
        if int(b) in self.locked:
            print(f"    Bidder {b} is LOCKED.")
            return None
        code = hidden_input(f"Bidder {b}: secret code")
        self.link.send(f"AUTH {b} {code}")
        reply = self.wait_for(("@AUTHOK", "@AUTHFAIL", "@LOCKED", "@ERROR"), 5)
        if not reply or not reply.startswith("@AUTHOK"):
            if reply and reply.startswith("@AUTHFAIL"):
                self.handle_terminal_line(reply)
                print(f"    Wrong code. Tries left: {reply.split()[2]}")
            elif reply and reply.startswith("@LOCKED"):
                self.handle_terminal_line(reply)
                print(f"    Bidder {b} is LOCKED.")
            else:
                print("    Terminal refused:", reply or "no answer")
            return None
        a1 = hidden_input(f"Bidder {b}: bid amount (Rs.)").strip()
        a2 = hidden_input(f"Bidder {b}: confirm amount").strip()
        if a1 != a2 or not a1.isdigit() or int(a1) <= 0 or len(a1) > 8:
            print("    Amounts do not match / invalid (1 to 8 digits). Not sent.")
            self.link.send("CANCEL")
            return None
        self.link.send(f"BID {b} {a1}")
        line = self.wait_for(("@BID", "@ERROR"), 15)
        if line and line.startswith("@BID"):
            self.handle_terminal_line(line)
        else:
            print("    Terminal did not send the bid:", line)
        return None


def run_live(mode):
    try:
        import serial  # noqa: F401
    except ImportError:
        print("pyserial is not installed. Run:  pip install pyserial   (Spyder: %pip install pyserial)")
        return False
    return LiveTender(mode).run() is not None


# =====================================================================
#                                MAIN
# =====================================================================
def main(mode=None):
    mode = (mode or MODE).lower()
    print(f"Secure E-Tender System  |  mode = {mode}  |  {datetime.now():%Y-%m-%d %H:%M:%S}")
    if mode == "demo":
        return run_demo()
    if mode == "tests":
        return run_tests()
    if mode == "performance":
        return run_performance()
    if mode in ("hardware", "terminal"):
        return run_live(mode)
    if mode == "all":
        ok = run_demo()
        ok = run_tests() and ok
        run_performance()
        return ok
    print("Unknown MODE. Use demo, tests, performance, hardware, terminal or all.")
    return False


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].startswith("-") else None)
