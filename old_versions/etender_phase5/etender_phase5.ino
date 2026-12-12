/*
  Secure E-Tender Terminal - PHASE 5 (ESP32 <-> Laptop Backend)
  Keypad + 16x2 I2C LCD + Buzzer + Paillier encryption + RSA signatures
  + two-way USB serial protocol with the Python cloud server (cloud_server.py)

  NEW IN PHASE 5
    ESP32 -> laptop :  BID|tender|bidder|seq|ciphertext_hex|signature_hex
    laptop -> ESP32 :  ACK|bidder|receipt          (bid stored by the server)
                       NAK|bidder|REASON           (bid rejected)
    REASON = DUPLICATE, BAD_SIGNATURE, BAD_TENDER, NOT_REGISTERED,
             TENDER_CLOSED, BAD_FORMAT, BAD_CIPHERTEXT
    The receipt number now comes from the server. If the server does not
    answer within 5 s the bid is NOT counted and the bidder can try again.

  Wiring (unchanged):
    LCD SDA -> GPIO21, LCD SCL -> GPIO22 (I2C address 0x27)
    Keypad rows    -> GPIO 13, 12, 14, 27
    Keypad columns -> GPIO 26, 25, 33, 32
    Buzzer         -> GPIO23

  Keys:
    0-9 digits | # OK | * delete | A cancel
    B tender info + status | C key guide | D reset test data (step 1 only)

  Flow: 1 Bidder no. -> 2 Secret code -> (tender info) -> 3 Bid amount
        -> 4 Confirm amount -> 5 Review & send
        -> ENCRYPT (Paillier) -> SIGN (RSA) -> send to laptop -> Bid submitted

  TEST secret codes: bidder N's code = digit N repeated 6 times
    (Bidder 1 = 111111, Bidder 2 = 222222, ... Bidder 9 = 999999)

  NEW IN PHASE 4
    - Bid amount is encrypted with the Paillier PUBLIC key from the KMC.
      The plain amount is never sent and is no longer stored on the ESP32.
    - The bidder's RSA private key signs: tender|bidder|receipt|ciphertext
    - Serial line sent to laptop:
        BID|tender|bidder|receipt|ciphertext_hex|signature_hex
    - Timing printed as:  [PERF] encrypt_ms=.. sign_ms=..

  bidder_keys.h is created by kmc.py and must be in this sketch folder.
*/

#include <Wire.h>
#include <LiquidCrystal_I2C.h>
#include <Keypad.h>

#include "mbedtls/version.h"
#include "mbedtls/bignum.h"
#include "mbedtls/pk.h"
#include "mbedtls/md.h"
#if __has_include("esp_random.h")
#include "esp_random.h"
#endif

#include "bidder_keys.h"

// ---------- Settings ----------
#define LCD_ADDR     0x27
#define BUZZER_PIN   23
#define BUZZER_ON    HIGH   // change to LOW if your buzzer module is active-low
#define BUZZER_OFF   LOW

// ---------- Tender information (EDIT THESE, max 16 characters each) ----------
const char* TENDER_ID      = KMC_TENDER_ID;        // comes from kmc.py
const char* TENDER_TITLE   = "Road Repair Work";
const char* TENDER_CLOSING = "Close 31-12-2026";
// Show the amount in clear text on the final review screen? (true/false)
const bool SHOW_AMOUNT_ON_REVIEW = true;

const int NUM_BIDDERS = KMC_NUM_BIDDERS;           // comes from kmc.py (9)
const int CODE_LEN = 6;
const int MAX_AMOUNT_DIGITS = 8;
const int MAX_ATTEMPTS = 3;
const unsigned long IDLE_TIMEOUT_MS = 45000;   // 45 seconds
const unsigned long SERVER_TIMEOUT_MS = 5000;  // wait for ACK/NAK from laptop

// ---------- Keypad ----------
const byte ROWS = 4;
const byte COLS = 4;
char keys[ROWS][COLS] = {
  {'1', '2', '3', 'A'},
  {'4', '5', '6', 'B'},
  {'7', '8', '9', 'C'},
  {'*', '0', '#', 'D'}
};
byte rowPins[ROWS] = {13, 12, 14, 27};
byte colPins[COLS] = {26, 25, 33, 32};
Keypad keypad = Keypad(makeKeymap(keys), rowPins, colPins, ROWS, COLS);

// ---------- LCD and custom icons ----------
LiquidCrystal_I2C lcd(LCD_ADDR, 16, 2);

const char CH_OK = 1;     // tick
const char CH_X = 2;      // cross
const char CH_LOCK = 3;   // padlock
const char CH_BLOCK = 4;  // full block (loading bar)

byte iconOk[8]    = {0x00, 0x01, 0x03, 0x16, 0x1C, 0x08, 0x00, 0x00};
byte iconX[8]     = {0x00, 0x1B, 0x0E, 0x04, 0x0E, 0x1B, 0x00, 0x00};
byte iconLock[8]  = {0x0E, 0x11, 0x11, 0x1F, 0x1B, 0x1B, 0x1F, 0x00};
byte iconBlock[8] = {0x1F, 0x1F, 0x1F, 0x1F, 0x1F, 0x1F, 0x1F, 0x1F};

// ---------- State ----------
enum State { ST_BIDDER, ST_CODE, ST_AMOUNT, ST_CONFIRM, ST_REVIEW };
State state = ST_BIDDER;

String entry = "";          // what the user is typing now
String firstAmount = "";    // first amount typed (compared with the second)
int currentBidder = 0;
int attemptsLeft[NUM_BIDDERS + 1];
bool locked[NUM_BIDDERS + 1];
bool bidDone[NUM_BIDDERS + 1];
int  receiptNo[NUM_BIDDERS + 1];     // server receipt number of each accepted bid
int  submissionCount = 0;            // sequence number of send attempts (signed)
unsigned long lastActivity = 0;

// ---------- Crypto buffers (global, so they don't use the small task stack) ----------
static char cipherHex[1200];          // Paillier ciphertext (hex), up to n = 2048 bits
static unsigned char sigBuf[512];     // RSA signature bytes
static char sigHex[1100];             // RSA signature (hex)

// Server status (filled by pingServer)
bool serverOnline = false;
String serverTenderStatus = "";
int serverBidCount = 0;

// Forward declarations (Phase 5 helpers are defined after submitBid)
String waitForServer(unsigned long timeoutMs);
String waitForLine(unsigned long timeoutMs, bool wantPong);
bool pingServer();
String field(const String& s, int idx);
void handleServerReply(const String& reply);

// ---------- Buzzer ----------
void buzz(int ms) {
  digitalWrite(BUZZER_PIN, BUZZER_ON);
  delay(ms);
  digitalWrite(BUZZER_PIN, BUZZER_OFF);
}
void beepKey()   { buzz(30); }
void beepOk()    { buzz(80); delay(80); buzz(80); }
void beepError() { buzz(500); }
void beepLock()  { buzz(300); delay(100); buzz(300); delay(100); buzz(300); }

// ---------- LCD helpers ----------
String sym(char c) {
  String s = "";
  s += c;
  return s;
}

void printLine(int row, String text) {
  if (text.length() > 16) text = text.substring(0, 16);
  while (text.length() < 16) text += ' ';
  lcd.setCursor(0, row);
  lcd.print(text);
}

void printCenter(int row, String text) {
  if (text.length() > 16) text = text.substring(0, 16);
  int pad = (16 - text.length()) / 2;
  String s = "";
  for (int i = 0; i < pad; i++) s += ' ';
  s += text;
  printLine(row, s);
}

void showMessage(String l0, String l1, int ms) {
  printCenter(0, l0);
  printCenter(1, l1);
  delay(ms);
}

// =====================================================================
//                       CRYPTOGRAPHY (Phase 4)
// =====================================================================

// Random number generator for mbedTLS, using the ESP32 hardware RNG
static int hwRandom(void* ctx, unsigned char* buf, size_t len) {
  (void)ctx;
  while (len > 0) {
    uint32_t r = esp_random();
    size_t n = (len < 4) ? len : 4;
    memcpy(buf, &r, n);
    buf += n;
    len -= n;
  }
  return 0;
}

// Paillier encryption with g = n + 1:
//   c = (1 + m*n) * r^n  mod n^2,   r random, 0 < r < n, gcd(r, n) = 1
// Result written as hex into cipherHex. Returns true on success.
bool paillierEncrypt(uint32_t m) {
  mbedtls_mpi n, n2, r, g, rn, mm, c;
  mbedtls_mpi_init(&n);  mbedtls_mpi_init(&n2); mbedtls_mpi_init(&r);
  mbedtls_mpi_init(&g);  mbedtls_mpi_init(&rn); mbedtls_mpi_init(&mm);
  mbedtls_mpi_init(&c);

  int ret = mbedtls_mpi_read_string(&n, 16, PAILLIER_N_HEX);
  if (ret == 0) ret = mbedtls_mpi_mul_mpi(&n2, &n, &n);

  // pick random r
  size_t nBytes = mbedtls_mpi_size(&n);
  for (int tries = 0; ret == 0 && tries < 20; tries++) {
    ret = mbedtls_mpi_fill_random(&r, nBytes, hwRandom, NULL);
    if (ret == 0) ret = mbedtls_mpi_mod_mpi(&r, &r, &n);
    if (ret == 0 && mbedtls_mpi_cmp_int(&r, 0) == 0) continue;
    if (ret == 0) ret = mbedtls_mpi_gcd(&g, &r, &n);
    if (ret == 0 && mbedtls_mpi_cmp_int(&g, 1) == 0) break;   // good r
  }

  if (ret == 0) ret = mbedtls_mpi_exp_mod(&rn, &r, &n, &n2, NULL);      // r^n mod n^2
  if (ret == 0) ret = mbedtls_mpi_mul_int(&mm, &n, (mbedtls_mpi_uint)m); // m*n
  if (ret == 0) ret = mbedtls_mpi_add_int(&mm, &mm, 1);                  // 1 + m*n
  if (ret == 0) ret = mbedtls_mpi_mul_mpi(&c, &mm, &rn);
  if (ret == 0) ret = mbedtls_mpi_mod_mpi(&c, &c, &n2);

  size_t olen = 0;
  if (ret == 0) ret = mbedtls_mpi_write_string(&c, 16, cipherHex, sizeof(cipherHex), &olen);

  mbedtls_mpi_free(&n);  mbedtls_mpi_free(&n2); mbedtls_mpi_free(&r);
  mbedtls_mpi_free(&g);  mbedtls_mpi_free(&rn); mbedtls_mpi_free(&mm);
  mbedtls_mpi_free(&c);

  if (ret != 0) {
    Serial.print("[ERROR] Paillier encrypt failed, code -0x");
    Serial.println(-ret, HEX);
    return false;
  }
  return true;
}

// RSA signature (PKCS#1 v1.5, SHA-256) with the bidder's private key.
// Result written as hex into sigHex. Returns true on success.
bool rsaSign(int bidder, const String& message) {
  unsigned char hash[32];
  const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  int ret = mbedtls_md(md, (const unsigned char*)message.c_str(), message.length(), hash);

  mbedtls_pk_context pk;
  mbedtls_pk_init(&pk);
  const char* pem = BIDDER_KEY_PEM[bidder];
  size_t sigLen = 0;

  if (ret == 0) {
#if MBEDTLS_VERSION_MAJOR >= 3
    ret = mbedtls_pk_parse_key(&pk, (const unsigned char*)pem, strlen(pem) + 1,
                               NULL, 0, hwRandom, NULL);
#else
    ret = mbedtls_pk_parse_key(&pk, (const unsigned char*)pem, strlen(pem) + 1, NULL, 0);
#endif
  }
  if (ret == 0) {
#if MBEDTLS_VERSION_MAJOR >= 3
    ret = mbedtls_pk_sign(&pk, MBEDTLS_MD_SHA256, hash, sizeof(hash),
                          sigBuf, sizeof(sigBuf), &sigLen, hwRandom, NULL);
#else
    ret = mbedtls_pk_sign(&pk, MBEDTLS_MD_SHA256, hash, sizeof(hash),
                          sigBuf, &sigLen, hwRandom, NULL);
#endif
  }
  mbedtls_pk_free(&pk);

  if (ret != 0) {
    Serial.print("[ERROR] RSA sign failed, code -0x");
    Serial.println(-ret, HEX);
    return false;
  }
  for (size_t i = 0; i < sigLen; i++) sprintf(&sigHex[i * 2], "%02x", sigBuf[i]);
  sigHex[sigLen * 2] = '\0';
  return true;
}

// =====================================================================

// ---------- Screen drawing ----------
void updateEntryDisplay() {
  String line = "";
  switch (state) {
    case ST_BIDDER:
      line = "No> " + entry + "_";
      break;
    case ST_CODE:
      line = "B" + String(currentBidder) + "> ";
      for (unsigned int i = 0; i < entry.length(); i++) line += '*';
      line += "_";
      break;
    case ST_AMOUNT:
    case ST_CONFIRM:
      if (entry.length() > 0) line = "Rs> ********";   // fixed-length mask
      else line = "Rs> _";
      break;
    case ST_REVIEW:
      if (SHOW_AMOUNT_ON_REVIEW) line = "Rs" + firstAmount + " #=OK";
      else line = "Hidden #=Send";
      break;
  }
  printLine(1, line);
}

void redrawScreen() {
  switch (state) {
    case ST_BIDDER:  printLine(0, "1/5 BIDDER NO.");  break;
    case ST_CODE:    printLine(0, "2/5 SECRET CODE"); break;
    case ST_AMOUNT:  printLine(0, "3/5 BID AMOUNT");  break;
    case ST_CONFIRM: printLine(0, "4/5 CONFIRM AMT"); break;
    case ST_REVIEW:  printLine(0, "5/5 SEND BID?");   break;
  }
  updateEntryDisplay();
}

// ---------- Flow helpers ----------
String testCode(int bidder) {
  String s = "";
  for (int i = 0; i < CODE_LEN; i++) s += char('0' + bidder);
  return s;
}

void resetAllData() {
  for (int i = 0; i <= NUM_BIDDERS; i++) {
    attemptsLeft[i] = MAX_ATTEMPTS;
    locked[i] = false;
    bidDone[i] = false;
    receiptNo[i] = 0;
  }
  submissionCount = 0;
}

void goToBidder() {
  entry = "";
  firstAmount = "";
  currentBidder = 0;
  state = ST_BIDDER;
  redrawScreen();
}

// Tender information screens
void showTenderInfo() {
  showMessage("TENDER ID", String(TENDER_ID), 1800);
  showMessage("WORK", String(TENDER_TITLE), 1800);
  showMessage("DEADLINE", String(TENDER_CLOSING), 1800);
}

void showStatus() {
  showTenderInfo();
  int done = 0, lk = 0;
  for (int i = 1; i <= NUM_BIDDERS; i++) {
    if (bidDone[i]) done++;
    if (locked[i]) lk++;
  }
  showMessage("STATUS", "Bids:" + String(done) + " Locked:" + String(lk), 2000);
  printCenter(0, "CHECKING SERVER");
  printLine(1, "");
  if (pingServer()) {
    showMessage(sym(CH_OK) + " SERVER ONLINE",
                serverTenderStatus + " Bids:" + String(serverBidCount), 2200);
  } else {
    beepError();
    showMessage(sym(CH_X) + " SERVER OFFLINE", "Start laptop app", 2200);
  }
  redrawScreen();
}

void showHelp() {
  showMessage("KEY GUIDE 1/4", "0-9 Digits #=OK", 1400);
  showMessage("KEY GUIDE 2/4", "*=Del  A=Cancel", 1400);
  showMessage("KEY GUIDE 3/4", "B=Info  C=Help", 1400);
  showMessage("KEY GUIDE 4/4", "D=Reset (test)", 1400);
  redrawScreen();
}

// ---------- Handlers for the OK (#) key ----------
void confirmBidder() {
  int b = entry.toInt();
  entry = "";
  if (b < 1 || b > NUM_BIDDERS) {
    beepError();
    showMessage(sym(CH_X) + " INVALID NUMBER", "Use 1 to " + String(NUM_BIDDERS), 1400);
  } else if (locked[b]) {
    beepError();
    showMessage(sym(CH_LOCK) + " ACCESS DENIED", "Bidder " + String(b) + " locked", 1600);
  } else if (bidDone[b]) {
    beepError();
    showMessage(sym(CH_X) + " BID EXISTS", "Bidder " + String(b) + " has bid", 1600);
  } else {
    beepOk();
    currentBidder = b;
    state = ST_CODE;
  }
  redrawScreen();
}

void confirmCode() {
  if ((int)entry.length() < CODE_LEN) {
    beepError();
    showMessage(sym(CH_X) + " CODE TOO SHORT", "Need " + String(CODE_LEN) + " digits", 1400);
    redrawScreen();
    return;
  }
  if (entry == testCode(currentBidder)) {
    beepOk();
    attemptsLeft[currentBidder] = MAX_ATTEMPTS;
    entry = "";
    showMessage(sym(CH_OK) + " CODE ACCEPTED", "Tender details", 1100);
    showTenderInfo();
    state = ST_AMOUNT;
    redrawScreen();
  } else {
    attemptsLeft[currentBidder]--;
    entry = "";
    if (attemptsLeft[currentBidder] <= 0) {
      locked[currentBidder] = true;
      beepLock();
      showMessage(sym(CH_LOCK) + " LOCKED", "Too many tries", 2200);
      goToBidder();
    } else {
      beepError();
      showMessage(sym(CH_X) + " WRONG CODE", "Tries left: " + String(attemptsLeft[currentBidder]), 1600);
      redrawScreen();
    }
  }
}

void confirmAmount() {
  if (entry.toInt() <= 0) {
    beepError();
    entry = "";
    showMessage(sym(CH_X) + " INVALID AMOUNT", "Must be above 0", 1400);
    redrawScreen();
    return;
  }
  beepOk();
  firstAmount = entry;
  entry = "";
  state = ST_CONFIRM;
  redrawScreen();
}

void confirmSecondAmount() {
  if (entry == firstAmount && entry.length() > 0) {
    beepOk();
    showMessage(sym(CH_OK) + " AMOUNT MATCH", "Check & send", 1500);
    entry = "";
    state = ST_REVIEW;
    redrawScreen();
  } else {
    beepError();
    entry = "";
    firstAmount = "";
    showMessage(sym(CH_X) + " MISMATCH", "Type amt again", 1600);
    state = ST_AMOUNT;
    redrawScreen();
  }
}

// Phase 4: encrypt + sign + send
void submitBid() {
  // Safety checks (duplicate / invalid)
  if (currentBidder < 1 || currentBidder > NUM_BIDDERS || firstAmount.length() == 0) {
    beepError();
    showMessage(sym(CH_X) + " SUBMIT FAILED", "Try again", 1600);
    goToBidder();
    return;
  }
  if (bidDone[currentBidder]) {
    beepError();
    showMessage(sym(CH_X) + " DUPLICATE BID", "Not submitted", 1800);
    goToBidder();
    return;
  }

  uint32_t amount = (uint32_t)firstAmount.toInt();
  int receipt = submissionCount + 1;

  // 1) Encrypt the amount (Paillier)
  printCenter(0, sym(CH_LOCK) + " ENCRYPTING...");
  printLine(1, "Paillier");
  unsigned long t0 = millis();
  bool ok = paillierEncrypt(amount);
  unsigned long encMs = millis() - t0;
  amount = 0;            // forget the plain amount
  firstAmount = "";

  // 2) Sign tender|bidder|receipt|ciphertext (RSA)
  String signedMsg = String(TENDER_ID) + "|" + String(currentBidder) + "|" +
                     String(receipt) + "|" + String(cipherHex);
  unsigned long signMs = 0;
  if (ok) {
    printCenter(0, "SIGNING...");
    printLine(1, "RSA-2048");
    t0 = millis();
    ok = rsaSign(currentBidder, signedMsg);
    signMs = millis() - t0;
  }

  if (!ok) {
    beepError();
    showMessage(sym(CH_X) + " CRYPTO ERROR", "Bid not sent", 2000);
    goToBidder();
    return;
  }

  // 3) Send to the laptop and wait for its answer
  submissionCount = receipt;           // sequence number used even if rejected
  printCenter(0, "SENDING...");
  printLine(1, "");
  for (int i = 0; i < 16; i++) {
    lcd.setCursor(i, 1);
    lcd.write((uint8_t)CH_BLOCK);
    delay(25);
  }
  Serial.print("[PERF] encrypt_ms=");
  Serial.print(encMs);
  Serial.print(" sign_ms=");
  Serial.println(signMs);

  while (Serial.available()) Serial.read();   // drop any old input
  Serial.print("BID|");
  Serial.print(signedMsg);
  Serial.print("|");
  Serial.println(sigHex);

  printCenter(0, "WAITING SERVER");
  printLine(1, "");
  unsigned long t1 = millis();
  String reply = waitForServer(SERVER_TIMEOUT_MS);
  Serial.print("[PERF] server_reply_ms=");
  Serial.println(millis() - t1);

  handleServerReply(reply);
  goToBidder();
}

// Read lines from the laptop until an ACK or NAK for this bidder arrives.
// Returns the reply line, or "" if nothing arrived in time.
String waitForServer(unsigned long timeoutMs) {
  return waitForLine(timeoutMs, false);
}

// wantPong = true  : wait for "PONG|..."
// wantPong = false : wait for "ACK|bidder|.." / "NAK|bidder|.." of currentBidder
String waitForLine(unsigned long timeoutMs, bool wantPong) {
  String line = "";
  unsigned long start = millis();
  while (millis() - start < timeoutMs) {
    while (Serial.available()) {
      char ch = (char)Serial.read();
      if (ch == '\n') {
        line.trim();
        if (wantPong) {
          if (line.startsWith("PONG|")) return line;
        } else if ((line.startsWith("ACK|") || line.startsWith("NAK|")) &&
                   field(line, 1).toInt() == currentBidder) {
          return line;               // reply meant for THIS bidder
        }
        line = "";
      } else if (ch != '\r' && line.length() < 80) {
        line += ch;
      }
    }
    delay(5);
  }
  return "";
}

// Ask the laptop server if it is running: PING|tender -> PONG|tender|status|bids
bool pingServer() {
  while (Serial.available()) Serial.read();
  Serial.print("PING|");
  Serial.println(TENDER_ID);
  String reply = waitForLine(2000, true);
  serverOnline = (reply.length() > 0 && field(reply, 1) == String(TENDER_ID));
  if (serverOnline) {
    serverTenderStatus = field(reply, 2);
    serverBidCount = field(reply, 3).toInt();
  }
  return serverOnline;
}

// Get field number idx (0 = first) from a "A|B|C" line
String field(const String& s, int idx) {
  int start = 0;
  for (int i = 0; i < idx; i++) {
    start = s.indexOf('|', start);
    if (start < 0) return "";
    start++;
  }
  int end = s.indexOf('|', start);
  if (end < 0) end = s.length();
  return s.substring(start, end);
}

// Show the server's decision on the LCD
void handleServerReply(const String& reply) {
  if (reply.length() == 0) {
    beepError();
    showMessage(sym(CH_X) + " NO SERVER", "Bid not saved", 2200);
    return;
  }
  String type = field(reply, 0);
  int bidder = field(reply, 1).toInt();
  if (bidder != currentBidder) {
    beepError();
    showMessage(sym(CH_X) + " BAD REPLY", "Bid not saved", 2200);
    return;
  }

  if (type == "ACK") {
    int serverReceipt = field(reply, 2).toInt();
    receiptNo[currentBidder] = serverReceipt;
    bidDone[currentBidder] = true;
    beepOk();
    showMessage(sym(CH_OK) + " BID ACCEPTED", "Receipt #" + String(serverReceipt), 2500);
    return;
  }

  // NAK: rejected by the server
  String reason = field(reply, 2);
  beepError();
  if (reason == "DUPLICATE") {
    bidDone[currentBidder] = true;     // server already has this bidder's bid
    showMessage(sym(CH_X) + " DUPLICATE BID", "Already received", 2500);
  } else if (reason == "BAD_SIGNATURE") {
    showMessage(sym(CH_X) + " SIGN REJECTED", "Bid not accepted", 2500);
  } else if (reason == "TENDER_CLOSED") {
    showMessage(sym(CH_LOCK) + " TENDER CLOSED", "Bid not accepted", 2500);
  } else if (reason == "NOT_REGISTERED") {
    showMessage(sym(CH_X) + " NOT REGISTERED", "Contact KMC", 2500);
  } else if (reason == "BAD_TENDER") {
    showMessage(sym(CH_X) + " WRONG TENDER", "Bid not accepted", 2500);
  } else {
    showMessage(sym(CH_X) + " REJECTED", reason, 2500);
  }
}

// ---------- Key handling ----------
void handleKey(char k) {
  lastActivity = millis();

  // A = cancel at any time (bid is NOT stored if cancelled)
  if (k == 'A') {
    beepKey();
    showMessage("CANCELLED", "Back to start", 1000);
    goToBidder();
    return;
  }

  // digits
  if (k >= '0' && k <= '9') {
    int maxLen = 0;
    if (state == ST_BIDDER) maxLen = 1;
    else if (state == ST_CODE) maxLen = CODE_LEN;
    else if (state == ST_REVIEW) maxLen = 0;      // no typing on review screen
    else maxLen = MAX_AMOUNT_DIGITS;

    if ((int)entry.length() < maxLen) {
      entry += k;
      beepKey();
      updateEntryDisplay();
    } else {
      beepError();
    }
    return;
  }

  // * = delete last digit
  if (k == '*') {
    if (entry.length() > 0) entry.remove(entry.length() - 1);
    beepKey();
    updateEntryDisplay();
    return;
  }

  // # = OK
  if (k == '#') {
    beepKey();
    switch (state) {
      case ST_BIDDER:  confirmBidder();       break;
      case ST_CODE:    confirmCode();         break;
      case ST_AMOUNT:  confirmAmount();       break;
      case ST_CONFIRM: confirmSecondAmount(); break;
      case ST_REVIEW:  submitBid();           break;
    }
    return;
  }

  // B = tender info + status, C = key guide (any screen)
  if (k == 'B') { beepKey(); showStatus(); return; }
  if (k == 'C') { beepKey(); showHelp();   return; }

  // D = reset test data (step 1, nothing typed)
  if (k == 'D' && state == ST_BIDDER && entry.length() == 0) {
    beepKey();
    resetAllData();
    showMessage(sym(CH_OK) + " DATA RESET", "Test data clear", 1400);
    redrawScreen();
  }
}

// ---------- Boot screen ----------
void bootScreen() {
  printCenter(0, "SECURE E-TENDER");
  printLine(1, "");
  for (int i = 0; i < 16; i++) {
    lcd.setCursor(i, 1);
    lcd.write((uint8_t)CH_BLOCK);
    delay(90);
  }
  delay(200);
  showMessage("TERMINAL v5.0", "Phase 5 Backend", 1300);
  showTenderInfo();
  printCenter(0, "CHECKING SERVER");
  printLine(1, "");
  if (pingServer()) {
    showMessage(sym(CH_OK) + " SERVER ONLINE",
                serverTenderStatus + " Bids:" + String(serverBidCount), 1500);
  } else {
    showMessage(sym(CH_X) + " SERVER OFFLINE", "Start laptop app", 1800);
  }
  showMessage(sym(CH_OK) + " SYSTEM READY", "Press C for help", 1500);
  buzz(150);
}

// ---------- Setup and loop ----------
void setup() {
  Serial.begin(115200);
  pinMode(BUZZER_PIN, OUTPUT);
  digitalWrite(BUZZER_PIN, BUZZER_OFF);

  Wire.begin(21, 22);
  lcd.init();
  lcd.backlight();
  lcd.createChar(CH_OK, iconOk);
  lcd.createChar(CH_X, iconX);
  lcd.createChar(CH_LOCK, iconLock);
  lcd.createChar(CH_BLOCK, iconBlock);

  resetAllData();
  bootScreen();
  goToBidder();
  lastActivity = millis();
  Serial.println("Phase 5 ready");
}

void loop() {
  char k = keypad.getKey();
  if (k) {
    handleKey(k);
  }

  // idle timeout: clear half-typed entry after 45 s
  if ((state != ST_BIDDER || entry.length() > 0) &&
      millis() - lastActivity > IDLE_TIMEOUT_MS) {
    showMessage("SESSION TIMEOUT", "Back to start", 1500);
    goToBidder();
    lastActivity = millis();
  }
}
