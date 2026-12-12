# Testing

## A. 18-case security and correctness suite: `MODE = "tests"` (report Table 4.6)
Result before delivery: **18/18 PASS** (1024-bit keys, 20 random nine-bidder tenders).

| # | Test case | Expected | Result |
|---|---|---|---|
| 1 | Ciphertext tampered in transit | Rejected: signature invalid | PASS |
| 2 | Homomorphic modification (−Rs. 1,00,000 added) | Rejected: signature invalid | PASS |
| 3 | Bid signed with attacker's key | Rejected | PASS |
| 4 | Unregistered bidder | Rejected | PASS |
| 5 | Another bidder's ciphertext under own name | Rejected | PASS |
| 6 | Genuine signed bid | Accepted | PASS |
| 7 | Cloud receipt signature | Valid | PASS |
| 8 | Replayed / duplicate bid | Rejected | PASS |
| 9 | Result computation before deadline | Refused | PASS |
| 10 | Forged tender-close request | Rejected | PASS |
| 11 | Bid after deadline | Rejected | PASS |
| 12 | Tampered cloud result package | Rejected by authority | PASS |
| 13 | Forged winner-release request | Rejected by cloud | PASS |
| 14 | Same amount encrypted twice | Different ciphertexts | PASS |
| 15 | Cloud holds Paillier private key? | No | PASS |
| 16 | Audit-log chain integrity | Intact | PASS |
| 17 | Audit-log entry edited by insider | Detected | PASS |
| 18 | 20 random 9-bidder tenders | Winner, amount, ranking, average correct | PASS |

## B. Demo: `MODE = "demo"` (report Table 4.4)
Ranking L1 = Bidder-6, L2 = Bidder-2, L3 = Bidder-4, L4 = Bidder-8, L5 = Bidder-9, L6 = Bidder-1, L7 = Bidder-3, L8 = Bidder-7, L9 = Bidder-5.
Winner **Rs. 25,49,000**, average **Rs. 26,12,444**. Cross-check CORRECT, audit chain INTACT.

## C. Firmware + laptop checked together before delivery
The real `etender_terminal.ino` was compiled on a PC against the real mbedTLS library (with stand-ins for the LCD, keypad and flash), connected to `etender_final.py` over a virtual serial port, and driven by scripted key presses:

| Check | Result |
|---|---|
| PING/@PONG discovery, on-chip key generation, @PUB registration | PASS |
| Keys loaded from flash on restart (no new generation) | PASS |
| Bids from bidders 1, 2, 3, 6 encrypted, signed, verified, ACCEPTED on the LCD | PASS |
| Bidder 4: 3 wrong codes → LOCKED, reported to the audit log | PASS |
| Amount mismatch → MISMATCH, then accepted | PASS |
| Cable unplugged → same device reconnected → identity verified, state restored (BID EXISTS / ACCESS DENIED) | PASS |
| Different device plugged in → rejected, never opened for bidding | PASS |
| D + authority code → close → LCD "L1: BIDDER 6 / Rs 2549000", correct ranking and average | PASS |
| Hardware (pop-up) mode: accepted bid, wrong codes → locked, mismatch not sent, close | PASS |

## D. Hardware checklist: fill in during your demo
| # | Action | Expected | Result |
|---|---|---|---|
| 1 | First run in terminal mode | KEY GENERATION 1/9 … 9/9, times printed | |
| 2 | Run again | keys load instantly (no generation) | |
| 3 | Bidder with correct code, amount twice, send | ✓ BID ACCEPTED, Receipt #n | |
| 4 | Same bidder again | ✗ BID EXISTS | |
| 5 | 3 wrong codes | 🔒 LOCKED | |
| 6 | Different amount on the confirm step | ✗ MISMATCH | |
| 7 | A during entry | CANCELLED | |
| 8 | 45 s without keys mid-entry | SESSION TIMEOUT | |
| 9 | Unplug USB mid-tender, plug back | bidding continues, earlier bids kept | |
| 10 | D + wrong authority code | WRONG CODE, tries left | |
| 11 | D + correct authority code | BIDDING CLOSED → L1: BIDDER n / Rs … | |
| 12 | Laptop console | ranking, winner, average, audit chain INTACT | |
