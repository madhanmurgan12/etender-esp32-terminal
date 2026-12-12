# Secure and Privacy-Preserving E-Tender System
### Homomorphic Encryption (Paillier) + Digital Signatures (RSA) + ESP32 bidding terminal
B.Tech final-year project. This version follows the Phase I report.

**Team:** Chinmay Shetty U, Madhan V Murgan, Manjunatha P, Shubham Jadhav
**Guide:** Mr. Ramachandra H. N., Assistant Professor Gd. I
**Department:** Electronics & Communication Engineering (Advanced Communication Technology), NMAM Institute of Technology, Nitte (2026-2027)
**Report:** [Phase I project report (PDF)](docs/Phase1_Project_Report_Secure_E-Tender.pdf)

> This repository is the **ESP32 hardware-terminal version** of the project and is kept separate from the `secure-etender` repository.

---

## 1. What it does
Each bidder uses the **ESP32 keypad terminal**. The terminal checks the bidder's secret code, **encrypts** the amount with the tender's **Paillier** public key, and **signs** it with the bidder's **RSA** private key. That key was generated inside the ESP32 and never leaves it. Only the ciphertext and the signature go to the laptop.

The laptop runs **`etender_final.py`**, which plays the **Key Management Center**, the **Cloud** and the **Tender Authority**:
- The Cloud verifies every signature and stores **only ciphertexts**. After closing, it computes the **encrypted sum** and a **randomly blinded comparison** `E(r(Ba−Bb)+r′)` for every pair of bidders, then signs this result package.
- The Authority (the only holder of the Paillier private key) verifies the package, decrypts **only the signs** to rank the bidders, re-checks the winner's signature, and decrypts **only the winning bid and the average**.
- **Losing bids are never decrypted by anyone.** Every event goes into a hash-chained audit log.

![Architecture](docs/system_architecture.png)

---

## 2. Folder contents
```
etender-esp32-terminal/
├── README.md                    <- this guide (README.html = same, opens in a browser)
├── firmware/etender_terminal/
│   └── etender_terminal.ino     ESP32 terminal (User Site)
├── software/
│   ├── etender_final.py         KMC + Cloud + Authority, all modes
│   └── requirements.txt         pyserial, matplotlib
├── docs/
│   ├── connection_diagram.png/.svg
│   ├── system_architecture.png/.svg
│   ├── Phase1_Project_Report_Secure_E-Tender.pdf   Phase I report
│   ├── REPORT_CORRECTIONS.md    text to change in the report (LCD, no LEDs, your pins)
│   └── TESTING.md               test results and the hardware test checklist
└── old_versions/                earlier Phase 3-5 builds (for reference only)
```

---

## 3. Hardware and wiring (unchanged from your build)
| Part | Pin | ESP32 |
|---|---|---|
| 16x2 LCD with I2C backpack (0x27) | SDA / SCL | GPIO 21 / GPIO 22 |
| | VCC / GND | as wired and tested in Phase 1 (normally VIN 5 V / GND) |
| Keypad rows R1–R4 | | GPIO 13, 12, 14, 27 |
| Keypad columns C1–C4 | | GPIO 26, 25, 33, 32 |
| Buzzer | + / − | GPIO 23 / GND |
| Laptop | USB | power + serial, 115200 baud |

No LEDs. Pass/fail feedback is given on the LCD and the buzzer.
GPIO 12 is a boot-strapping pin: **don't hold any keypad key while powering on or resetting** the ESP32.

![Wiring](docs/connection_diagram.png)

---

## 4. One-time software setup
**Arduino IDE**
1. Boards Manager: install **esp32 by Espressif Systems**.
2. Library Manager: install **Keypad** (Mark Stanley) and **LiquidCrystal I2C** (Frank de Brabander).
3. `Preferences` and `mbedTLS` are already part of the ESP32 board package.

**Python (Anaconda)**
- Spyder console: `%pip install pyserial` and then restart the kernel. matplotlib is already included in Anaconda.
- Or in Anaconda Prompt: `pip install -r requirements.txt`

---

## 5. Run it

### A. Software only (no hardware needed)
Open `software/etender_final.py` in Spyder, set `MODE` at the top and press **F5**.
Or in Anaconda Prompt: `cd software` then `python etender_final.py <mode>`.

| MODE | What you get |
|---|---|
| `demo` | the nine-bidder tender of Table 4.4: L1 = Bidder-6, Rs. 25,49,000, average Rs. 26,12,444 |
| `tests` | the 18 security and correctness tests of Table 4.6 → `output/test_results.csv` |
| `performance` | Tables 4.7 and 4.8 + charts (Figs. 4.11 and 4.12) → `output/*.csv`, `output/chart_*.png` (takes about 1–2 min) |
| `all` | demo + tests + performance |

### B. Live tender on the keypad terminal (`MODE = "terminal"`)
1. **Upload the firmware:** Arduino IDE → open `firmware/etender_terminal/etender_terminal.ino` → board **ESP32 Dev Module** (or DOIT ESP32 DEVKIT V1) → your COM port → **Upload**. Then **close Arduino IDE** (it blocks the COM port).
2. The LCD shows **WAITING LAPTOP**.
3. In `etender_final.py` set `MODE = "terminal"` (keep `PORT = None` to auto-detect, or set e.g. `"COM5"`) and press **F5**.
4. **First run only:** the ESP32 generates 9 RSA-1024 key pairs on-chip, about 1–3 s each. The LCD shows **KEY GENERATION Bidder i/9**. After that the keys load instantly from flash.
5. The laptop prints the **secret codes** (also saved in `output/secret_codes.txt`) and the **authority close code**. New codes are made for every tender.
6. The LCD shows **BIDDING OPEN**, then **1/5 BIDDER NO.**
7. Each bidder presses: `bidder no. #` → `code #` → `amount #` → `amount again #` → `#` to send.
   The LCD shows ENCRYPTING → SIGNING → SENT TO CLOUD → **✓ BID ACCEPTED, Receipt #n**.
8. **Close bidding** using one of these:
   - press **D**, enter the authority close code, then **#**
   - set `TIME_LIMIT_S` (for example 300) before starting
   - press **Ctrl+C** in Spyder or the Prompt
9. The laptop evaluates and prints the ranking, the winner and the average. The LCD shows **L1: BIDDER n / Rs amount**. The audit log and result are saved in `output/`.

### C. Laptop-keyboard mode (`MODE = "hardware"`)
Same as B, but bidders type their code and amount in a **hidden pop-up** on the laptop. The ESP32 still checks the code, encrypts and signs. Leave the bidder number empty to close bidding.
(In this mode the code and amount travel over USB before encryption, as noted in report 4.5.)

### Unplugging the cable during bidding
Accepted bids stay at the cloud. Plug the terminal back in: the laptop compares the device's RSA public keys with the registered ones. A **different device is rejected**. The genuine one gets its state restored (bids already made, locked bidders) and bidding continues.

---

## 6. Keypad
| Key | Function |
|---|---|
| 0–9 | digits (code shown as `*`, amount always as a fixed `********`) |
| # | OK / next / send |
| * | delete last digit |
| A | cancel (nothing is sent) |
| B | status: tender, open/closed, bids, locked bidders |
| C | key guide |
| D | authority menu: close bidding with the authority code (from screen 1) |

3 wrong codes **lock** the bidder (3 wrong authority codes lock the D menu). A half-typed entry clears after **45 s**.

---

## 7. Serial protocol (report Table 3.2, 115200 baud, one text line per message)
| Message | Direction | Meaning |
|---|---|---|
| `PING` / `@PONG etender-esp32 2.0` | L→T / T→L | discover the terminal |
| `KEYS <bits> <count>` / `@KEYTIME i ms`, `@PUB i N`, `@DONE` | L→T / T→L | generate (first run) or load the keys, report public keys |
| `TENDER <id> <n>` | L→T | Paillier public key of the tender |
| `CODE <i> <hash>`, `ADMIN <hash>` | L→T | SHA-256 hashes of the secret codes |
| `OPEN <count>` | L→T | open bidding |
| `@BID <i> <C> <s> <ms>` | T→L | encrypted, signed bid (the only bid data that leaves the terminal) |
| `ACK <i> OK <receipt>` / `ACK <i> FAIL <reason>` | L→T | cloud verdict on the LCD |
| `@AUTHFAIL <i> <left>`, `@LOCKED <i>`, `@ADMINFAIL <left>` | T→L | wrong-code events for the audit log |
| `@CLOSEREQ` / `CLOSE` | T→L / L→T | authority closes bidding |
| `RESULT <winner> <amount>` | L→T | result on the LCD |
| `MARKBID i`, `LOCK i` | L→T | restore state after reconnection |
| `AUTH i code`, `BID i amount`, `CANCEL` | L→T | laptop-keyboard (hardware) mode |
| `RESETKEYS` | L→T | erase the keys in flash (new device identity) |

Signed bid message (canonical JSON, sorted keys): `{"bidder_id":i,"cipher":"<C>","tender_id":"TND-2026-001"}`
Code hash: `SHA-256(tender_id:bidder_id:code)`; authority code hash: `SHA-256(tender_id:AUTHORITY:code)`

---

## 8. Settings at the top of `etender_final.py`
| Setting | Default | Meaning |
|---|---|---|
| `MODE` | `"demo"` | demo / tests / performance / hardware / terminal / all |
| `PORT` | `None` | `None` = auto-detect, or `"COM5"` |
| `KEY_BITS` | 1024 | Paillier and laptop RSA key size |
| `TERMINAL_RSA_BITS` | 1024 | bidder keys generated on the ESP32 |
| `NUM_BIDDERS` | 9 | bidders in the tender |
| `TIME_LIMIT_S` | 0 | auto-close after N seconds (0 = off) |
| `PERF_REPEATS` | 20 | repetitions per operation in performance mode |

---

## 9. Troubleshooting
| Problem | Fix |
|---|---|
| "Terminal not found" | close the Arduino IDE / Serial Monitor, check the cable, set `PORT = "COM5"` |
| `Access is denied` / port busy | another program has the COM port open: close it, or restart the Spyder kernel |
| LCD stays on WAITING LAPTOP | run `etender_final.py` in terminal or hardware mode |
| LCD shows NOT REGISTERED | bidding was opened before keys/codes were loaded: restart `etender_final.py` |
| LCD shows NO RESPONSE | the laptop program stopped: start it again (accepted bids are kept only while it runs) |
| ESP32 won't boot / upload | don't hold a keypad key during reset (GPIO 12); hold BOOT if stuck on "Connecting…" |
| Want new bidder keys | send `RESETKEYS` (or erase flash), then run again |
| `pyserial is not installed` | `%pip install pyserial` in Spyder, then restart the kernel |
