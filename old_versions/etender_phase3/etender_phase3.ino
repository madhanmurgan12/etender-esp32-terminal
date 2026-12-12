/*
  Secure E-Tender Terminal - PHASE 3 (Tender & Bid Submission)
  Keypad + 16x2 I2C LCD + Buzzer (no cryptography yet)

  Wiring (unchanged):
    LCD SDA -> GPIO21, LCD SCL -> GPIO22 (I2C address 0x27)
    Keypad rows    -> GPIO 13, 12, 14, 27
    Keypad columns -> GPIO 26, 25, 33, 32
    Buzzer         -> GPIO23

  Keys:
    0-9 digits | # OK | * delete | A cancel
    B tender info + status | C key guide | D reset test data (step 1 only)

  Flow: 1 Bidder no. -> 2 Secret code -> (tender info) -> 3 Bid amount
        -> 4 Confirm amount -> 5 Review & send -> Bid submitted

  TEST secret codes: bidder N's code = digit N repeated 6 times
    (Bidder 1 = 111111, Bidder 2 = 222222, ... Bidder 9 = 999999)
*/

#include <Wire.h>
#include <LiquidCrystal_I2C.h>
#include <Keypad.h>

// ---------- Settings ----------
#define LCD_ADDR     0x27
#define BUZZER_PIN   23
#define BUZZER_ON    HIGH   // change to LOW if your buzzer module is active-low
#define BUZZER_OFF   LOW

// ---------- Tender information (EDIT THESE, max 16 characters each) ----------
const char* TENDER_ID      = "TND-2026-001";
const char* TENDER_TITLE   = "Road Repair Work";
const char* TENDER_CLOSING = "Closes 31-12-2026";   // shown as 16 chars max
// Show the amount in clear text on the final review screen? (true/false)
const bool SHOW_AMOUNT_ON_REVIEW = true;

const int NUM_BIDDERS = 9;
const int CODE_LEN = 6;
const int MAX_AMOUNT_DIGITS = 8;
const int MAX_ATTEMPTS = 3;
const unsigned long IDLE_TIMEOUT_MS = 45000;   // 45 seconds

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
long bidAmount[NUM_BIDDERS + 1];     // Phase 3: submitted bids stored in ESP32 memory
int  receiptNo[NUM_BIDDERS + 1];     // Phase 3: receipt number of each submitted bid
int  submissionCount = 0;
unsigned long lastActivity = 0;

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
      else line = "Amount hidden #=OK";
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
    bidAmount[i] = 0;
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

// Phase 3: tender information screens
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
    showMessage(sym(CH_X) + " INVALID NUMBER", "Use 1 to 9", 1400);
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
    showTenderInfo();                       // Phase 3: show tender before bidding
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
    state = ST_REVIEW;                      // Phase 3: go to review screen
    redrawScreen();
  } else {
    beepError();
    entry = "";
    firstAmount = "";
    showMessage(sym(CH_X) + " MISMATCH", "Enter amount again", 1600);
    state = ST_AMOUNT;
    redrawScreen();
  }
}

// Phase 3: final submission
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

  // Progress bar
  printCenter(0, "SUBMITTING...");
  printLine(1, "");
  for (int i = 0; i < 16; i++) {
    lcd.setCursor(i, 1);
    lcd.write((uint8_t)CH_BLOCK);
    delay(60);
  }

  // Store bid in ESP32 memory
  long amount = firstAmount.toInt();
  submissionCount++;
  bidAmount[currentBidder] = amount;
  receiptNo[currentBidder] = submissionCount;
  bidDone[currentBidder] = true;

  // Placeholder "submission" line for the laptop (plain text; Phase 4 will encrypt)
  Serial.print("[SUBMIT] Tender=");
  Serial.print(TENDER_ID);
  Serial.print(" Bidder=");
  Serial.print(currentBidder);
  Serial.print(" Amount=");
  Serial.print(amount);
  Serial.print(" Receipt=");
  Serial.println(submissionCount);

  beepOk();
  showMessage(sym(CH_OK) + " BID SUBMITTED", "Receipt #" + String(submissionCount), 2200);
  goToBidder();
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
    showMessage(sym(CH_OK) + " DATA RESET", "Test data cleared", 1400);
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
  showMessage("TERMINAL v3.0", "Phase 3 - Bidding", 1300);
  showTenderInfo();                          // Phase 3: tender info at start-up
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
  Serial.println("Phase 3 ready");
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