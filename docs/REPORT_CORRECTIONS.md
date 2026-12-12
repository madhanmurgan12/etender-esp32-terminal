# Report corrections: make the report match your real hardware

The **software and protocol now follow the report**. Only the **hardware** is different: a 16x2 I2C LCD instead of the OLED, no LEDs, and different keypad and buzzer pins. Change these places in the report. Suggested replacement text is given in the right-hand column.

## Abstract
| Find | Replace with |
|---|---|
| "a 4x4 keypad, a 0.96-inch OLED display, status LEDs and a buzzer" | "a 4x4 keypad, a 16x2 I2C LCD and a buzzer" |

## 1.4 Objectives, item 5
| Find | Replace with |
|---|---|
| "with keypad, OLED, LEDs and buzzer" | "with keypad, 16x2 LCD and buzzer" |

## Table 3.2 (serial protocol)
| Find | Replace with |
|---|---|
| "Cloud verdict shown on OLED/LEDs" | "Cloud verdict shown on the LCD with buzzer feedback" |
| "Display result on the OLED" | "Display result on the LCD" |

Optionally add these rows (they exist in the firmware): `@ADMINFAIL <left>` (T→L, wrong authority code), `AUTH / BID / CANCEL` (L→T, laptop-keyboard mode), `RESETKEYS` (L→T, erase stored keys).

## 3.3(c) Terminal user-interface design
Add: "C = key guide." Replace "OLED" with "LCD" where it appears.

## Table 3.3 Hardware components
| Row | Replace with |
|---|---|
| 0.96-inch OLED, SSD1306, 128 x 64, I2C (0x3C), 3.3 V | **16x2 character LCD with PCF8574 I2C backpack**, HD44780 controller, I2C address 0x27, 5 V, 1, "Prompts, masked entry, result display" |
| Active buzzer module 3-pin, 3.3–5 V | Buzzer, 2-pin (+ to GPIO 23, − to GND), 1, Audible feedback |
| LEDs + resistors | **delete this row** |

## Table 3.4 Software tools
| Find | Replace with |
|---|---|
| "Keypad, Adafruit SSD1306/GFX — Keypad scanning, OLED driver" | "Keypad, LiquidCrystal I2C (Frank de Brabander) — keypad scanning, LCD driver" |
| — | add: "Preferences (ESP32 core) — NVS storage of on-chip bidder keys" |

## Table 3.5 Bill of materials
- Replace row 3 with: **16x2 LCD with I2C backpack (PCF8574)**, qty 1, about Rs. 150–250.
- **Delete** row 9 (LEDs) and row 10 (220 Ω resistors).
- Recalculate the total.

## 4.2(b) Firmware implementation, user-interface bullet
Replace with:
> "User interface: the Keypad library scans the 4x4 matrix and the LiquidCrystal_I2C library drives the 16x2 LCD over I2C (address 0x27). Custom LCD characters (tick, cross, padlock) and buzzer patterns give pass/fail feedback; no LEDs are used."

Also update "about 28% of program flash (370 KB of 1.31 MB) and 6.8% of dynamic memory" and "about 560 lines". **Copy the real numbers from the Arduino IDE output after you compile `etender_terminal.ino`** (the file is about 900 lines).

## 4.2(c) Hardware implementation, Table 4.3 Pin connections
Replace the whole table:

| ESP32 pin | Connected to | Function |
|---|---|---|
| GPIO 13, 12, 14, 27 | Keypad pins 1–4 (R1–R4) | Keypad rows |
| GPIO 26, 25, 33, 32 | Keypad pins 5–8 (C1–C4) | Keypad columns |
| GPIO 21 / GPIO 22 | LCD backpack SDA / SCL | I2C bus |
| GPIO 23 | Buzzer + | Audible feedback |
| VIN (5 V) / GND | LCD backpack VCC / GND | LCD supply (as wired) |
| GND | Buzzer − | Common ground |
| Micro-USB | Laptop | Power + serial 115200 baud |

Replace the sentence about strapping pins with:
> "GPIO pins avoid the USB serial pins (GPIO 1, 3), the input-only pins (GPIO 34–39) and GPIO 0, 2, 5 and 15. GPIO 12 (a strapping pin) is used as keypad row R2. It is left floating by the keypad at power-on, so no key must be held while the board resets."

**Fig. 4.2:** replace it with `docs/connection_diagram.png`.
**Fig. 4.3** (PCB placement): redraw it if your PCB layout changed (LCD header instead of OLED, no LEDs).

## 4.2(d) Enclosure
The enclosure in the report has an OLED window and LED holes. For the LCD, the lid needs a window of about **65 x 15 mm** (16x2 viewing area) on a module of about **80 x 36 mm**, and no LED holes. Either update the enclosure model, or write: "The enclosure will be revised for the 16x2 LCD in Phase II."

## 4.2(e) Operating procedure
| Step | Change |
|---|---|
| 1 | "install the 'Keypad' and 'LiquidCrystal I2C' libraries" |
| 2 | board "ESP32 Dev Module (DOIT ESP32 DEVKIT V1)" |
| 6 | "...watches for BID ACCEPTED on the LCD and the double beep" (no green LED) |
| 8 | "if the LCD is blank, adjust the contrast potentiometer on the I2C backpack and check the address (0x27)" |

## 4.3(b) Hardware results
The figure placeholders say "(c) BID ACCEPTED with green LED, (d) result on the OLED". Change them to "(c) BID ACCEPTED on the LCD, (d) result on the LCD". Replace Table 4.5 with **your own** on-chip key-generation times: the laptop saves them to `output/esp32_keygen_times.csv` on the first terminal run.

## Table 4.9 Attacks and defences
"Masked OLED entry" → "Masked LCD entry".

## Table 4.11 Challenges
GPIO row: "Keypad, LCD and buzzer mapped to safe GPIOs; GPIO 12 used only as a keypad row input (Table 4.3)."

## 5.2 Phase II, item 1 and 5.4 Deliverables
"keypad/OLED/LED/buzzer interface" → "keypad/LCD/buzzer interface"
"ESP32 bidding terminal with keypad, OLED, LEDs and buzzer" → "...with keypad, 16x2 LCD and buzzer"

## References
Replace [23] and [24] with:
- Hitachi, "HD44780U (LCD-II) Dot Matrix Liquid Crystal Display Controller/Driver," datasheet.
- NXP Semiconductors, "PCF8574 Remote 8-bit I/O expander for I2C-bus," datasheet.

## Numbers to re-measure on your hardware
Run `MODE = "performance"` on your laptop and copy the new **Tables 4.7 and 4.8** and **Figs. 4.11 and 4.12** from `output/`. Run `MODE = "tests"` for Table 4.6 / Fig. 4.10, and the first terminal run for Table 4.5.
