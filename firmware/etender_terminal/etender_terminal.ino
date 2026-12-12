/*
  etender_terminal.ino  -  Secure E-Tender bidding terminal (User Site)
  Firmware for the report "Secure and Privacy-Preserving E-Tender System
  Using Homomorphic Encryption and Digital Signatures".
  Works with the laptop program etender_final.py (MODE = "terminal" or "hardware").

  HARDWARE (your wiring - unchanged)
    16x2 I2C LCD (0x27) : SDA -> GPIO21, SCL -> GPIO22
    4x4 keypad rows     : R1..R4 -> GPIO 13, 12, 14, 27
    4x4 keypad columns  : C1..C4 -> GPIO 26, 25, 33, 32
    Buzzer              : + -> GPIO23, - -> GND        (no LEDs)
    USB                 : laptop, 115200 baud

  WHAT THE TERMINAL DOES (report 3.3, 3.4, 4.2(b))
    - Generates each bidder's RSA-1024 key pair ON-CHIP (mbedtls_rsa_gen_key,
      CTR-DRBG seeded from the ESP32 hardware RNG). N and d are kept in flash
      (NVS / Preferences); only N is sent to the laptop.
    - Secret codes are stored only as SHA-256(tender_id:bidder_id:code);
      3 wrong codes lock the bidder.
    - Paillier encryption  C = (1 + m*n) * r^n mod n^2  (fresh random r).
    - RSA signature  s = SHA-256(msg)^d mod N  over the canonical JSON
      {"bidder_id":i,"cipher":"<C>","tender_id":"<id>"}.
    - Only the ciphertext and the signature leave the device.

  SERIAL PROTOCOL (report Table 3.2; L = laptop, T = terminal)
    L->T  PING                       T->L  @PONG etender-esp32 2.0
    L->T  KEYS <bits> <count>        T->L  @KEYTIME i ms (only when generated)
                                           @PUB i <N hex> ... @DONE
    L->T  TENDER <id> <n hex>        load the tender's Paillier public key
    L->T  CODE <i> <hash>            secret-code hash of bidder i
    L->T  ADMIN <hash>               authority close-code hash
    L->T  OPEN <count>               open bidding on the keypad
    T->L  @BID <i> <C> <s> <ms>      encrypted, signed bid
    L->T  ACK <i> OK <receipt>  |  ACK <i> FAIL <reason>
    T->L  @AUTHFAIL <i> <left>, @LOCKED <i>, @ADMINFAIL <left>
    T->L  @CLOSEREQ                  L->T  CLOSE
    L->T  RESULT <winner> <amount>   result on the LCD
    L->T  MARKBID <i>, LOCK <i>      restore state after reconnection
    L->T  AUTH <i> <code>, BID <i> <amount>, CANCEL   (hardware mode: laptop keyboard)
    L->T  RESETKEYS                  erase the stored bidder keys (new device identity)

  KEYS ON THE KEYPAD
    0-9 digits | # OK | * delete | A cancel | B status | C help | D authority menu
*/

#include <Wire.h>
#include <LiquidCrystal_I2C.h>
#include <Keypad.h>
#include <Preferences.h>

#include "mbedtls/version.h"
#include "mbedtls/bignum.h"
#include "mbedtls/rsa.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/md.h"
#if __has_include("esp_random.h")
#include "esp_random.h"
#endif

// ---------- Settings ----------
#define FW_ID        "etender-esp32 2.0"
#define LCD_ADDR     0x27
#define BUZZER_PIN   23
#define BUZZER_ON    HIGH   // change to LOW if your buzzer module is active-low
#define BUZZER_OFF   LOW

const int MAX_BIDDERS = 9;
const int CODE_LEN = 6;
const int MAX_AMOUNT_DIGITS = 8;
const int MAX_ATTEMPTS = 3;
const unsigned long IDLE_TIMEOUT_MS = 45000;    // clear half-typed entry
const unsigned long REPLY_TIMEOUT_MS = 8000;    // wait for ACK / CLOSE from laptop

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
const char CH_BLOCK = 4;  // full block
byte iconOk[8]    = {0x00, 0x01, 0x03, 0x16, 0x1C, 0x08, 0x00, 0x00};
byte iconX[8]     = {0x00, 0x1B, 0x0E, 0x04, 0x0E, 0x1B, 0x00, 0x00};
byte iconLock[8]  = {0x0E, 0x11, 0x11, 0x1F, 0x1B, 0x1B, 0x1F, 0x00};
byte iconBlock[8] = {0x1F, 0x1F, 0x1F, 0x1F, 0x1F, 0x1F, 0x1F, 0x1F};

// ---------- Terminal state ----------
enum State { ST_WAIT, ST_BIDDER, ST_CODE, ST_AMOUNT, ST_CONFIRM, ST_REVIEW,
             ST_SENDING, ST_ADMIN, ST_CLOSING, ST_CLOSED, ST_RESULT };
State state = ST_WAIT;

String entry = "";
String firstAmount = "";
int currentBidder = 0;
int attemptsLeft[MAX_BIDDERS + 1];
bool locked[MAX_BIDDERS + 1];
bool bidDone[MAX_BIDDERS + 1];
int adminAttempts = MAX_ATTEMPTS;
bool adminLocked = false;
bool biddingOpen = false;
bool tenderClosed = false;
int numBidders = 0;
int authBidder = 0;                 // hardware mode: bidder authenticated by AUTH
unsigned long lastActivity = 0;
unsigned long waitStart = 0;
String resultLine0 = "", resultLine1 = "";

// tender data loaded from the laptop
String tenderId = "";
String codeHash[MAX_BIDDERS + 1];
String adminHash = "";

// ---------- Crypto state ----------
Preferences prefs;
mbedtls_ctr_drbg_context drbg;
mbedtls_mpi rsaN[MAX_BIDDERS + 1];
mbedtls_mpi rsaD[MAX_BIDDERS + 1];
bool haveKey[MAX_BIDDERS + 1];
int keyCount = 0;
mbedtls_mpi paiN;
bool havePaillier = false;

static char cipherHex[1100];        // Paillier ciphertext, hex
static char sigHex[600];            // RSA signature, hex
static char tmpHex[1100];           // scratch for N / d
String rxLine = "";

// forward declarations
void redrawScreen();
void goToBidder();
void updateEntryDisplay();

// =====================================================================
//                         BUZZER AND LCD HELPERS
// =====================================================================
void buzz(int ms) {
  digitalWrite(BUZZER_PIN, BUZZER_ON);
  delay(ms);
  digitalWrite(BUZZER_PIN, BUZZER_OFF);
}
void beepKey()   { buzz(30); }
void beepOk()    { buzz(80); delay(80); buzz(80); }
void beepError() { buzz(500); }
void beepLock()  { buzz(300); delay(100); buzz(300); delay(100); buzz(300); }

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
//                           CRYPTOGRAPHY
// =====================================================================
// Entropy source for CTR-DRBG: the ESP32 hardware random number generator
static int hwEntropy(void* ctx, unsigned char* buf, size_t len) {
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

String sha256Hex(const String& s) {
  unsigned char h[32];
  mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
             (const unsigned char*)s.c_str(), s.length(), h);
  char out[65];
  for (int i = 0; i < 32; i++) sprintf(out + 2 * i, "%02x", h[i]);
  out[64] = '\0';
  return String(out);
}

bool mpiHex(const mbedtls_mpi* x, char* buf, size_t len) {
  size_t olen = 0;
  return mbedtls_mpi_write_string(x, 16, buf, len, &olen) == 0;
}

String keyName(char kind, int i) {
  String s = "";
  s += kind;
  s += String(i);
  return s;
}

// Load bidder i's key pair from flash. Returns false if missing / other size.
bool loadKey(int i, int bits) {
  if (prefs.getInt("bits", 0) != bits) return false;
  String n = prefs.getString(keyName('n', i).c_str(), "");
  String d = prefs.getString(keyName('d', i).c_str(), "");
  if (n.length() == 0 || d.length() == 0) return false;
  if (mbedtls_mpi_read_string(&rsaN[i], 16, n.c_str()) != 0) return false;
  if (mbedtls_mpi_read_string(&rsaD[i], 16, d.c_str()) != 0) return false;
  return (int)mbedtls_mpi_bitlen(&rsaN[i]) == bits;
}

// Generate bidder i's RSA key pair on-chip and store N, d in flash.
bool genKey(int i, int bits) {
  mbedtls_rsa_context rsa;
#if MBEDTLS_VERSION_MAJOR >= 3
  mbedtls_rsa_init(&rsa);
#else
  mbedtls_rsa_init(&rsa, MBEDTLS_RSA_PKCS_V15, 0);
#endif
  int ret = mbedtls_rsa_gen_key(&rsa, mbedtls_ctr_drbg_random, &drbg, bits, 65537);
  if (ret == 0) ret = mbedtls_rsa_export(&rsa, &rsaN[i], NULL, NULL, &rsaD[i], NULL);
  mbedtls_rsa_free(&rsa);
  if (ret != 0) return false;
  if (!mpiHex(&rsaN[i], tmpHex, sizeof(tmpHex))) return false;
  prefs.putString(keyName('n', i).c_str(), tmpHex);
  if (!mpiHex(&rsaD[i], tmpHex, sizeof(tmpHex))) return false;
  prefs.putString(keyName('d', i).c_str(), tmpHex);
  return true;
}

// KEYS <bits> <count>: load or generate, then report the public keys
void doKeys(int bits, int count) {
  if (bits < 512 || bits > 2048 || count < 1 || count > MAX_BIDDERS) {
    Serial.println("@ERROR KEYS bad arguments");
    return;
  }
  if (prefs.getInt("bits", 0) != bits) {        // other key size: start fresh
    prefs.clear();
    prefs.putInt("bits", bits);
  }
  for (int i = 1; i <= count; i++) {
    haveKey[i] = loadKey(i, bits);
    if (!haveKey[i]) {
      printCenter(0, "KEY GENERATION");
      printCenter(1, "Bidder " + String(i) + "/" + String(count));
      unsigned long t0 = millis();
      haveKey[i] = genKey(i, bits);
      unsigned long ms = millis() - t0;
      if (!haveKey[i]) {
        Serial.print("@ERROR keygen ");
        Serial.println(i);
        continue;
      }
      Serial.print("@KEYTIME ");
      Serial.print(i);
      Serial.print(" ");
      Serial.println(ms);
    }
    mpiHex(&rsaN[i], tmpHex, sizeof(tmpHex));
    Serial.print("@PUB ");
    Serial.print(i);
    Serial.print(" ");
    Serial.println(tmpHex);
    delay(1);
  }
  keyCount = count;
  Serial.println("@DONE");
  showMessage(sym(CH_OK) + " KEYS READY", String(count) + " bidders", 700);
  redrawScreen();
}

// Paillier: C = (1 + m*n) * r^n mod n^2, r random with gcd(r, n) = 1
bool paillierEncrypt(uint32_t m, char* out, size_t outLen) {
  mbedtls_mpi n2, r, g, tmp, c;
  mbedtls_mpi_init(&n2); mbedtls_mpi_init(&r); mbedtls_mpi_init(&g);
  mbedtls_mpi_init(&tmp); mbedtls_mpi_init(&c);
  size_t nbytes = mbedtls_mpi_size(&paiN);
  int ret = mbedtls_mpi_mul_mpi(&n2, &paiN, &paiN);
  for (int tries = 0; ret == 0 && tries < 50; tries++) {
    ret = mbedtls_mpi_fill_random(&r, nbytes, mbedtls_ctr_drbg_random, &drbg);
    if (ret == 0) ret = mbedtls_mpi_mod_mpi(&r, &r, &paiN);
    if (ret == 0) ret = mbedtls_mpi_gcd(&g, &r, &paiN);
    if (ret == 0 && mbedtls_mpi_cmp_int(&r, 1) > 0 && mbedtls_mpi_cmp_int(&g, 1) == 0) break;
  }
  if (ret == 0) ret = mbedtls_mpi_mul_int(&tmp, &paiN, (mbedtls_mpi_uint)m);  // m*n
  if (ret == 0) ret = mbedtls_mpi_add_int(&tmp, &tmp, 1);                     // 1 + m*n
  if (ret == 0) ret = mbedtls_mpi_exp_mod(&c, &r, &paiN, &n2, NULL);          // r^n mod n^2
  if (ret == 0) ret = mbedtls_mpi_mul_mpi(&c, &c, &tmp);
  if (ret == 0) ret = mbedtls_mpi_mod_mpi(&c, &c, &n2);
  if (ret == 0) ret = mpiHex(&c, out, outLen) ? 0 : -1;
  mbedtls_mpi_free(&n2); mbedtls_mpi_free(&r); mbedtls_mpi_free(&g);
  mbedtls_mpi_free(&tmp); mbedtls_mpi_free(&c);
  return ret == 0;
}

// RSA hash-then-sign: s = SHA-256(msg)^d mod N, msg = canonical JSON
bool signBid(int b, const char* cipher, char* out, size_t outLen) {
  String msg = "{\"bidder_id\":" + String(b) + ",\"cipher\":\"" + String(cipher) +
               "\",\"tender_id\":\"" + tenderId + "\"}";
  unsigned char hash[32];
  int ret = mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                       (const unsigned char*)msg.c_str(), msg.length(), hash);
  mbedtls_mpi h, s;
  mbedtls_mpi_init(&h);
  mbedtls_mpi_init(&s);
  if (ret == 0) ret = mbedtls_mpi_read_binary(&h, hash, 32);
  if (ret == 0) ret = mbedtls_mpi_exp_mod(&s, &h, &rsaD[b], &rsaN[b], NULL);
  if (ret == 0) ret = mpiHex(&s, out, outLen) ? 0 : -1;
  mbedtls_mpi_free(&h);
  mbedtls_mpi_free(&s);
  return ret == 0;
}

// Secret-code check: 1 = correct, 0 = wrong (tries left), -1 = now locked
int checkCode(int b, const String& code) {
  if (sha256Hex(tenderId + ":" + String(b) + ":" + code) == codeHash[b]) {
    attemptsLeft[b] = MAX_ATTEMPTS;
    return 1;
  }
  attemptsLeft[b]--;
  if (attemptsLeft[b] <= 0) {
    locked[b] = true;
    Serial.print("@LOCKED ");
    Serial.println(b);
    return -1;
  }
  Serial.print("@AUTHFAIL ");
  Serial.print(b);
  Serial.print(" ");
  Serial.println(attemptsLeft[b]);
  return 0;
}

// Encrypt, sign and send one bid; then wait (non-blocking) for ACK
void sendBid(int b, uint32_t amount) {
  printCenter(0, sym(CH_LOCK) + " ENCRYPTING");
  printLine(1, "Paillier");
  unsigned long t0 = millis();
  bool ok = paillierEncrypt(amount, cipherHex, sizeof(cipherHex));
  amount = 0;                       // wipe the plaintext
  firstAmount = "";
  entry = "";
  if (ok) {
    printCenter(0, "SIGNING");
    printLine(1, "RSA SHA-256");
    ok = signBid(b, cipherHex, sigHex, sizeof(sigHex));
  }
  unsigned long ms = millis() - t0;
  if (!ok) {
    beepError();
    showMessage(sym(CH_X) + " CRYPTO ERROR", "Bid not sent", 2000);
    authBidder = 0;
    goToBidder();
    return;
  }
  Serial.print("@BID ");
  Serial.print(b);
  Serial.print(" ");
  Serial.print(cipherHex);
  Serial.print(" ");
  Serial.print(sigHex);
  Serial.print(" ");
  Serial.println(ms);
  currentBidder = b;
  state = ST_SENDING;
  waitStart = millis();
  printCenter(0, "SENT TO CLOUD");
  printCenter(1, "Please wait...");
}

// =====================================================================
//                              SCREENS
// =====================================================================
void updateEntryDisplay() {
  String line = "";
  switch (state) {
    case ST_BIDDER:
      line = "No> " + entry + "_";
      break;
    case ST_CODE:
    case ST_ADMIN:
      if (state == ST_CODE) line = "B" + String(currentBidder) + "> ";
      else line = "AU> ";
      for (unsigned int i = 0; i < entry.length(); i++) line += '*';
      line += "_";
      break;
    case ST_AMOUNT:
    case ST_CONFIRM:
      line = (entry.length() > 0) ? "Rs> ********" : "Rs> _";   // fixed 8-star mask
      break;
    case ST_REVIEW:
      line = "# SEND  A CANCEL";
      break;
    default:
      return;
  }
  printLine(1, line);
}

void redrawScreen() {
  switch (state) {
    case ST_WAIT:
      printCenter(0, "WAITING LAPTOP");
      if (tenderId.length()) printCenter(1, tenderId);
      else printCenter(1, "Start laptop app");
      return;
    case ST_BIDDER:  printLine(0, "1/5 BIDDER NO.");   break;
    case ST_CODE:    printLine(0, "2/5 SECRET CODE");  break;
    case ST_AMOUNT:  printLine(0, "3/5 BID AMOUNT");   break;
    case ST_CONFIRM: printLine(0, "4/5 CONFIRM AMT");  break;
    case ST_REVIEW:  printLine(0, "5/5 SEND BID?");    break;
    case ST_ADMIN:   printLine(0, "AUTHORITY CODE");   break;
    case ST_CLOSED:
      printCenter(0, "BIDDING CLOSED");
      printCenter(1, "Evaluating...");
      return;
    case ST_RESULT:
      printCenter(0, resultLine0);
      printCenter(1, resultLine1);
      return;
    default:
      return;
  }
  updateEntryDisplay();
}

void goToBidder() {
  entry = "";
  firstAmount = "";
  currentBidder = 0;
  if (biddingOpen) state = ST_BIDDER;
  else if (tenderClosed) state = (resultLine0.length() ? ST_RESULT : ST_CLOSED);
  else state = ST_WAIT;
  redrawScreen();
}

void showStatus() {
  int done = 0, lk = 0;
  for (int i = 1; i <= numBidders; i++) {
    if (bidDone[i]) done++;
    if (locked[i]) lk++;
  }
  if (tenderId.length()) showMessage("TENDER", tenderId, 1500);
  else showMessage("TENDER", "not loaded", 1500);
  String st = biddingOpen ? "BIDDING OPEN" : (tenderClosed ? "BIDDING CLOSED" : "NOT OPEN");
  showMessage(st, "Bids:" + String(done) + " Locked:" + String(lk), 2000);
  redrawScreen();
}

void showHelp() {
  showMessage("KEY GUIDE 1/4", "0-9 Digits #=OK", 1400);
  showMessage("KEY GUIDE 2/4", "*=Del  A=Cancel", 1400);
  showMessage("KEY GUIDE 3/4", "B=Status C=Help", 1400);
  showMessage("KEY GUIDE 4/4", "D=Authority", 1400);
  redrawScreen();
}

// =====================================================================
//                         KEYPAD HANDLERS
// =====================================================================
void confirmBidder() {
  int b = entry.toInt();
  entry = "";
  if (b < 1 || b > numBidders) {
    beepError();
    showMessage(sym(CH_X) + " INVALID NUMBER", "Use 1 to " + String(numBidders), 1400);
  } else if (locked[b]) {
    beepError();
    showMessage(sym(CH_LOCK) + " ACCESS DENIED", "Bidder " + String(b) + " locked", 1600);
  } else if (bidDone[b]) {
    beepError();
    showMessage(sym(CH_X) + " BID EXISTS", "Bidder " + String(b) + " has bid", 1600);
  } else if (codeHash[b].length() == 0 || !haveKey[b]) {
    beepError();
    showMessage(sym(CH_X) + " NOT REGISTERED", "Bidder " + String(b), 1600);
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
  int r = checkCode(currentBidder, entry);
  entry = "";
  if (r == 1) {
    beepOk();
    showMessage(sym(CH_OK) + " CODE ACCEPTED", tenderId, 1500);
    state = ST_AMOUNT;
    redrawScreen();
  } else if (r == 0) {
    beepError();
    showMessage(sym(CH_X) + " WRONG CODE", "Tries left: " + String(attemptsLeft[currentBidder]), 1600);
    redrawScreen();
  } else {
    beepLock();
    showMessage(sym(CH_LOCK) + " LOCKED", "Too many tries", 2200);
    goToBidder();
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
    entry = "";
    state = ST_REVIEW;
    showMessage(sym(CH_OK) + " AMOUNT MATCH", "Check & send", 1200);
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

void confirmAdmin() {
  if ((int)entry.length() < CODE_LEN) {
    beepError();
    showMessage(sym(CH_X) + " CODE TOO SHORT", "Need 6 digits", 1400);
    redrawScreen();
    return;
  }
  bool ok = adminHash.length() > 0 &&
            sha256Hex(tenderId + ":AUTHORITY:" + entry) == adminHash;
  entry = "";
  if (ok) {
    adminAttempts = MAX_ATTEMPTS;
    beepOk();
    Serial.println("@CLOSEREQ");
    state = ST_CLOSING;
    waitStart = millis();
    printCenter(0, "CLOSE REQUESTED");
    printCenter(1, "Waiting laptop");
    return;
  }
  adminAttempts--;
  Serial.print("@ADMINFAIL ");
  Serial.println(adminAttempts);
  if (adminAttempts <= 0) {
    adminLocked = true;
    beepLock();
    showMessage(sym(CH_LOCK) + " ADMIN LOCKED", "Close on laptop", 2200);
  } else {
    beepError();
    showMessage(sym(CH_X) + " WRONG CODE", "Tries left: " + String(adminAttempts), 1600);
  }
  goToBidder();
}

void handleKey(char k) {
  lastActivity = millis();
  if (state == ST_SENDING || state == ST_CLOSING) return;   // busy, wait for laptop

  if (state == ST_WAIT || state == ST_CLOSED || state == ST_RESULT) {
    if (k == 'B') { beepKey(); showStatus(); }
    else if (k == 'C') { beepKey(); showHelp(); }
    else beepError();
    return;
  }

  if (k == 'A') {                     // cancel: nothing is stored or sent
    beepKey();
    showMessage("CANCELLED", "Back to start", 1000);
    authBidder = 0;
    goToBidder();
    return;
  }

  if (k >= '0' && k <= '9') {
    int maxLen = MAX_AMOUNT_DIGITS;
    if (state == ST_BIDDER) maxLen = 1;
    else if (state == ST_CODE || state == ST_ADMIN) maxLen = CODE_LEN;
    else if (state == ST_REVIEW) maxLen = 0;
    if ((int)entry.length() < maxLen) {
      entry += k;
      beepKey();
      updateEntryDisplay();
    } else {
      beepError();
    }
    return;
  }

  if (k == '*') {
    if (entry.length() > 0) entry.remove(entry.length() - 1);
    beepKey();
    updateEntryDisplay();
    return;
  }

  if (k == '#') {
    beepKey();
    switch (state) {
      case ST_BIDDER:  confirmBidder();       break;
      case ST_CODE:    confirmCode();         break;
      case ST_AMOUNT:  confirmAmount();       break;
      case ST_CONFIRM: confirmSecondAmount(); break;
      case ST_REVIEW:  sendBid(currentBidder, (uint32_t)firstAmount.toInt()); break;
      case ST_ADMIN:   confirmAdmin();        break;
      default: break;
    }
    return;
  }

  if (k == 'B') { beepKey(); showStatus(); return; }
  if (k == 'C') { beepKey(); showHelp();   return; }

  if (k == 'D') {                     // authority menu (only from screen 1)
    if (state == ST_BIDDER && entry.length() == 0 && !adminLocked) {
      beepKey();
      state = ST_ADMIN;
      redrawScreen();
    } else {
      beepError();
    }
  }
}

// =====================================================================
//                       COMMANDS FROM THE LAPTOP
// =====================================================================
String tok(const String& s, int idx) {
  int start = 0;
  for (int i = 0; i < idx; i++) {
    start = s.indexOf(' ', start);
    if (start < 0) return "";
    start++;
  }
  int end = s.indexOf(' ', start);
  if (end < 0) end = s.length();
  return s.substring(start, end);
}

void resetTenderState() {
  for (int i = 0; i <= MAX_BIDDERS; i++) {
    attemptsLeft[i] = MAX_ATTEMPTS;
    locked[i] = false;
    bidDone[i] = false;
    codeHash[i] = "";
  }
  adminHash = "";
  adminAttempts = MAX_ATTEMPTS;
  adminLocked = false;
  biddingOpen = false;
  tenderClosed = false;
  authBidder = 0;
  resultLine0 = "";
  resultLine1 = "";
}

void handleAck(int b, const String& status, const String& info) {
  if (state != ST_SENDING || b != currentBidder) return;
  authBidder = 0;
  if (status == "OK") {
    bidDone[b] = true;
    beepOk();
    showMessage(sym(CH_OK) + " BID ACCEPTED", "Receipt #" + info, 2500);
  } else {
    if (info == "DUPLICATE") bidDone[b] = true;
    beepError();
    showMessage(sym(CH_X) + " BID REJECTED", info, 2500);
  }
  goToBidder();
}

void handleCommand(const String& line) {
  String cmd = tok(line, 0);

  if (cmd == "PING") {
    Serial.println("@PONG " FW_ID);
  } else if (cmd == "KEYS") {
    doKeys(tok(line, 1).toInt(), tok(line, 2).toInt());
  } else if (cmd == "RESETKEYS") {
    prefs.clear();
    for (int i = 0; i <= MAX_BIDDERS; i++) haveKey[i] = false;
    Serial.println("@OK RESETKEYS");
  } else if (cmd == "TENDER") {
    resetTenderState();
    tenderId = tok(line, 1);
    havePaillier = (mbedtls_mpi_read_string(&paiN, 16, tok(line, 2).c_str()) == 0) &&
                   mbedtls_mpi_bitlen(&paiN) >= 256;
    if (!havePaillier) Serial.println("@ERROR TENDER bad key");
    state = ST_WAIT;
    redrawScreen();
  } else if (cmd == "CODE") {
    int b = tok(line, 1).toInt();
    if (b >= 1 && b <= MAX_BIDDERS) codeHash[b] = tok(line, 2);
  } else if (cmd == "ADMIN") {
    adminHash = tok(line, 1);
  } else if (cmd == "MARKBID") {
    int b = tok(line, 1).toInt();
    if (b >= 1 && b <= MAX_BIDDERS) bidDone[b] = true;
  } else if (cmd == "LOCK") {
    int b = tok(line, 1).toInt();
    if (b >= 1 && b <= MAX_BIDDERS) locked[b] = true;
  } else if (cmd == "OPEN") {
    int count = tok(line, 1).toInt();
    if (!havePaillier || tenderId.length() == 0 || count < 1 || count > keyCount) {
      Serial.println("@ERROR OPEN not ready");
      return;
    }
    numBidders = count;
    biddingOpen = true;
    tenderClosed = false;
    beepOk();
    showMessage(sym(CH_OK) + " BIDDING OPEN", tenderId, 1500);
    goToBidder();
  } else if (cmd == "ACK") {
    handleAck(tok(line, 1).toInt(), tok(line, 2), tok(line, 3));
  } else if (cmd == "CLOSE") {
    biddingOpen = false;
    tenderClosed = true;
    authBidder = 0;
    state = ST_CLOSED;
    beepLock();
    redrawScreen();
  } else if (cmd == "RESULT") {
    int w = tok(line, 1).toInt();
    String amount = tok(line, 2);
    tenderClosed = true;
    biddingOpen = false;
    if (w > 0) {
      resultLine0 = "L1: BIDDER " + String(w);
      resultLine1 = "Rs " + amount;
    } else {
      resultLine0 = "NO VALID BIDS";
      resultLine1 = tenderId;
    }
    state = ST_RESULT;
    beepOk();
    delay(150);
    beepOk();
    redrawScreen();
  } else if (cmd == "AUTH") {                       // hardware mode
    int b = tok(line, 1).toInt();
    if (!biddingOpen || state != ST_BIDDER) { Serial.println("@ERROR terminal busy"); return; }
    if (b < 1 || b > numBidders || !haveKey[b]) { Serial.println("@ERROR bad bidder"); return; }
    if (locked[b]) { Serial.print("@LOCKED "); Serial.println(b); return; }
    if (bidDone[b]) { Serial.println("@ERROR already bid"); return; }
    int r = checkCode(b, tok(line, 2));
    if (r == 1) {
      authBidder = b;
      Serial.print("@AUTHOK ");
      Serial.println(b);
      beepOk();
      printCenter(0, "BIDDER " + String(b) + " OK");
      printCenter(1, "Laptop entry...");
    } else if (r == 0) {
      beepError();
      showMessage(sym(CH_X) + " WRONG CODE", "Tries left: " + String(attemptsLeft[b]), 1500);
      redrawScreen();
    } else {
      beepLock();
      showMessage(sym(CH_LOCK) + " LOCKED", "Bidder " + String(b), 1800);
      redrawScreen();
    }
  } else if (cmd == "BID") {                        // hardware mode
    int b = tok(line, 1).toInt();
    String amt = tok(line, 2);
    long value = amt.toInt();
    if (!biddingOpen || authBidder != b || b == 0) { Serial.println("@ERROR not authenticated"); return; }
    if (value <= 0 || (int)amt.length() > MAX_AMOUNT_DIGITS) { Serial.println("@ERROR bad amount"); return; }
    sendBid(b, (uint32_t)value);
  } else if (cmd == "CANCEL") {
    authBidder = 0;
    if (state == ST_BIDDER) redrawScreen();
  } else {
    Serial.print("@ERROR unknown ");
    Serial.println(cmd);
  }
}

void pollSerial() {
  while (Serial.available()) {
    char c = (char)Serial.read();
    if (c == '\n') {
      rxLine.trim();
      if (rxLine.length() > 0) handleCommand(rxLine);
      rxLine = "";
    } else if (c != '\r') {
      if (rxLine.length() < 900) rxLine += c;
      else rxLine = "";               // overlong line: drop it
    }
  }
}

// =====================================================================
//                            SETUP AND LOOP
// =====================================================================
void setup() {
  Serial.setRxBufferSize(2048);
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

  for (int i = 0; i <= MAX_BIDDERS; i++) {
    mbedtls_mpi_init(&rsaN[i]);
    mbedtls_mpi_init(&rsaD[i]);
    haveKey[i] = false;
  }
  mbedtls_mpi_init(&paiN);
  mbedtls_ctr_drbg_init(&drbg);
  mbedtls_ctr_drbg_seed(&drbg, hwEntropy, NULL, (const unsigned char*)"etender", 7);
  prefs.begin("etkeys", false);
  resetTenderState();

  printCenter(0, "SECURE E-TENDER");
  printLine(1, "");
  for (int i = 0; i < 16; i++) {
    lcd.setCursor(i, 1);
    lcd.write((uint8_t)CH_BLOCK);
    delay(40);
  }
  showMessage("BIDDING TERMINAL", "Firmware 2.0", 800);
  buzz(120);
  state = ST_WAIT;
  redrawScreen();
  lastActivity = millis();
}

void loop() {
  pollSerial();

  char k = keypad.getKey();
  if (k) handleKey(k);

  if ((state == ST_SENDING || state == ST_CLOSING) && millis() - waitStart > REPLY_TIMEOUT_MS) {
    beepError();
    showMessage(sym(CH_X) + " NO RESPONSE",
                state == ST_SENDING ? "Bid not saved" : "Not closed", 2000);
    authBidder = 0;
    goToBidder();
  }

  bool typing = (state == ST_CODE || state == ST_AMOUNT || state == ST_CONFIRM ||
                 state == ST_REVIEW || state == ST_ADMIN ||
                 (state == ST_BIDDER && entry.length() > 0));
  if (typing && millis() - lastActivity > IDLE_TIMEOUT_MS) {
    showMessage("SESSION TIMEOUT", "Back to start", 1500);
    goToBidder();
    lastActivity = millis();
  }
}
