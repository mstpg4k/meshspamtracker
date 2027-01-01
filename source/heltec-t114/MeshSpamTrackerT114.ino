// MeshSpamTracker for the Heltec Mesh Node T114 (nRF52840 + SX1262 + 1.14" TFT) with the L76K GPS module,
// and, when BOARD_WIO_L1 is defined, for the Seeed Wio Tracker L1 / L1 Pro (nRF52840 + SX1262 + 1.3" OLED
// + L76K GPS + joystick). One source for both boards; the L1 parts are inside #ifdef BOARD_WIO_L1.
// Receive-only MeshCore logger that counts a chosen kind of traffic (spam channels, bot names, keywords)
// and helps to walk towards its transmitter. Same detection rules as the Heltec V3 version; here the
// position comes from the on-board GPS, so no phone is needed in the field. Settings and downloads go
// over the USB cable (setup page in Chrome/Edge on a computer, or any serial terminal: type "help"),
// or over Bluetooth from Chrome on an Android phone once Bluetooth is switched on at the board (screen 6).
//
// The radio never transmits: output power is set to the minimum and transmit() is never called.

#include <Arduino.h>
#include <Adafruit_TinyUSB.h>
#include <SPI.h>
#include <Adafruit_LittleFS.h>
#include <InternalFileSystem.h>
#include <bluefruit.h>
#include "flash/flash_nrf5x.h"
#include <RadioLib.h>
#include <Adafruit_GFX.h>
#ifdef BOARD_WIO_L1
#include <Wire.h>
#include <Adafruit_SH110X.h>
#else
#include <Adafruit_ST7789.h>
#endif
#include <time.h>
#define MST_GFX_LETTERS
#include "mst_lang.h"
#include "mst_crypto.h"
#include "mst_nav.h"
#include "mst_watch.h"
#include "mst_radio.h"

using namespace Adafruit_LittleFS_Namespace;

#define FW_VERSION "3.8.5"
#define FW_NAME "MeshSpamTracker"

#ifdef BOARD_WIO_L1
// ---- Seeed Wio Tracker L1 pins (Arduino pin numbers of the board's variant) ----
#define BOARD_NAME "L1"
#define LORA_NSS 4
#define LORA_DIO1 1
#define LORA_RST 2
#define LORA_BUSY 3
#define LORA_RXEN 5      // HIGH = antenna switch on receive (this firmware only receives)
#define OLED_ADDR 0x3D   // SH1106 on the first I2C bus (pins 14/15)
#define GPS_WAKE 0       // HIGH = awake
#define GPS_RX_A 7       // GPS data towards the CPU
#define GPS_TX_UNUSED 6  // the port needs a transmit pin; nothing is ever sent
#define BAT_ADC 16
#define BAT_CTL 30       // HIGH = divider on
#define LED_GRN 11
#define LED_ON HIGH
#define LED_OFF LOW
#define BTN_PIN 13       // LOW = pressed (user button)
#define JOY_UP 25        // joystick, LOW = pressed
#define JOY_DOWN 26
#define JOY_LEFT 27
#define JOY_RIGHT 28
#define JOY_PRESS 29
#define BUZZER_PIN 12
#else
// ---- Heltec T114 pins (P0.x = x, P1.x = 32 + x) ----
#define LORA_NSS 24
#define LORA_DIO1 20
#define LORA_RST 25
#define LORA_BUSY 17
#define TFT_CS 11
#define TFT_DC 12
#define TFT_RST 2
#define TFT_VDD_CTL 3    // LOW = display powered
#define TFT_LEDA_CTL 15  // LOW = backlight on
#define GPS_VEXT 21      // HIGH = GPS powered
#define GPS_RST 38       // LOW = reset
#define GPS_WAKE 34      // HIGH = awake
#define GPS_RX_A 37      // GPS data towards the CPU (P1.05)
#define GPS_RX_B 39      // also listened to, in case the module talks on this one
#define BAT_ADC 4
#define BAT_CTL 6        // HIGH = divider on
#define LED_GRN 35       // LOW = on
#define BTN_PIN 42       // LOW = pressed
#define BOARD_NAME "T114"
#define GPS_TX_UNUSED 0
#define LED_ON LOW
#define LED_OFF HIGH
#endif

// ---- storage ----
#define CFG_PATH "/mst_cfg.bin"
#define STOPS_PATH "/mst_stops.bin"
#define CFG_MAGIC 0x4D535443UL
#define STOPS_MAGIC 0x4D535433UL
#define LEVELS_MAGIC 0x4D4C5631UL
// The packet log is a ring of flash pages above the program, written directly (no file system),
// so the newest data is always kept and the oldest page is dropped when it wraps.
#define LOGR_START 0xAD000UL
#define LOGR_PAGES 64
#define LOGR_PG 4096UL
#define LOGR_MAGIC 0x4C54534DUL

SX1262 radio = new Module(LORA_NSS, LORA_DIO1, LORA_RST, LORA_BUSY);
#ifdef BOARD_WIO_L1
// The screens are laid out for the T114's 240 x 135 colour display. On the L1's 128 x 64 one-colour
// OLED the same drawing calls go through this wrapper, which scales every coordinate by 64/135 and
// maps the text sizes (2 -> 1, 5 -> 2, 7 -> 3), so both boards show the same seven screens.
Adafruit_SH1106G oled(128, 64, &Wire, -1);
struct Scr {
  static int k(int v) { return v >= 0 ? (v * 64 + 67) / 135 : -((-v * 64 + 67) / 135); }
  static int k1(int v) { int r = k(v); return r < 1 ? 1 : r; }
  void setTextWrap(bool w) { oled.setTextWrap(w); }
  void fillScreen(uint16_t) { oled.clearDisplay(); }
  void setTextSize(uint8_t sz) { oled.setTextSize(sz >= 7 ? 3 : sz == 5 ? 2 : 1); }
  void setTextColor(uint16_t c) { oled.setTextColor(c ? 1 : 0); }
  void setCursor(int x, int y) { oled.setCursor(k(x), k(y)); }
  void print(const char* t) { oled.print(t); }
  void fillRect(int x, int y, int w, int h, uint16_t c) { if (c != 0x4208) oled.fillRect(k(x), k(y), k1(w), k1(h), c ? 1 : 0); }  // 0x4208: the header bar, left out
  void drawRect(int x, int y, int w, int h, uint16_t c) { oled.drawRect(k(x), k(y), k1(w), k1(h), c ? 1 : 0); }
  void fillCircle(int x, int y, int r, uint16_t c) { oled.fillCircle(k(x), k(y), k1(r), c ? 1 : 0); }
  void drawCircle(int x, int y, int r, uint16_t c) { oled.drawCircle(k(x), k(y), k1(r), c ? 1 : 0); }
  void drawLine(int x0, int y0, int x1, int y1, uint16_t c) { oled.drawLine(k(x0), k(y0), k(x1), k(y1), c ? 1 : 0); }
  void fillTriangle(int x0, int y0, int x1, int y1, int x2, int y2, uint16_t c) { oled.fillTriangle(k(x0), k(y0), k(x1), k(y1), k(x2), k(y2), c ? 1 : 0); }
} cv;
// the L1 has one GPS port; the second one the T114 listens to is a stand-in that never has data
struct NoSerial { int available() { return 0; } int read() { return -1; } void begin(long) {} void setPins(int, int) {} } mstNoSerial;
#define Serial2 mstNoSerial
#define GPS_RX_B 0
#else
Adafruit_ST7789 tft(&SPI1, TFT_CS, TFT_DC, TFT_RST);
GFXcanvas16 cv(240, 135);
#endif
BLEUart bleuart(1024);

// ---------------- Settings ----------------
struct Cfg {
  uint32_t magic;
  float freq, bw;
  uint8_t sf, cr, hs, flip, logAll, btAuto; // btAuto: 1 = Bluetooth on from power-up, no idle switch-off
  uint16_t autoM;  // new stop every this many metres (0 = off)
  uint16_t winMin; // compass uses readings of the last N minutes
  char chans[82], lens[82], bot[122], kw[122], ign[82], xkey[50];
};
Cfg cfg;
bool radioConfigured = false;
int bandMhz = 0;

#define MAX_NAMES 8
uint8_t spamChans[16];
int nSpamChans = 0;
uint16_t spamLens[8];
int nSpamLens = 0;
String botNames[MAX_NAMES];
int nBotNames = 0;
String keywords[MAX_NAMES];
int nKeywords = 0;
uint8_t extraKey[16];
uint8_t extraChan = 0;
bool hasExtraKey = false;
bool ignoreHash[256];

const uint8_t PUBLIC_KEY[16] = {0x8b, 0x33, 0x87, 0xe9, 0xc5, 0xcd, 0xea, 0x6a, 0xc9, 0xe5, 0xed, 0xba, 0xa1, 0x15, 0xcd, 0x72};
#define PUBLIC_CHAN 0x11
mst::Aes128 aesPublic, aesExtra;

// ---------------- State ----------------
volatile bool rxFlag = false;
void onRx() { rxFlag = true; }

uint8_t timeSource = 0;  // 0 none, 1 mesh packets, 2 computer (USB), 3 GPS
int64_t syncEpochMs = 0;
uint32_t syncMillis = 0;
bool timeSynced = false;
int64_t nowEpochMs() {
  if (!timeSynced) return 0;
  return syncEpochMs + (int64_t)(uint32_t)(millis() - syncMillis);
}

uint32_t pktTotal = 0, pktCrc = 0, pktBad = 0, spamFirstTotal = 0, spamAllTotal = 0;
bool radioOk = false;
int radioErr = 0;
bool fsOk = false;

struct Stop {
  char label[32];
  int64_t epoch;
  uint32_t startMs;
  uint32_t spamFirst;
  uint32_t spamAll;
  int32_t rssiSumFirst;
  int16_t rssiMax;
  float snrMax;
  uint8_t minHops;
  uint32_t botFirst;
  int16_t botRssiMax;
  float botSnrMax;
  uint32_t spamDirect;
  int32_t rssiSumDirect;
  int16_t rssiMaxDirect;
  float snrMaxDirect;
  uint32_t botDirect;
  int16_t botRssiMaxDirect;
  float lat, lon;  // 0/0 = unknown
  uint32_t spamProb;   // looked direct, no repeater copy confirmed it and none contradicted it
  int16_t rssiMaxProb;
  uint32_t spamAimed;  // first copies of the kind the arrow follows: the "of n" beside the direct count
};
#define MAX_STOPS 100
Stop stops[MAX_STOPS];
mst::Levels stopLv[MAX_STOPS];  // the last direct levels of every stop, for its middle value
mst::RadioId radioId;            // the frequency offset of the sender's own radio
int curStop = 0;   // the stop in use
int lastStop = 0;  // the newest one: coming back to a place goes on with its old stop
int leftStop = -1;  // the stop the board left by itself, for a GPS that jumps away and comes back
uint32_t leftMs = 0;
bool stopsDirty = false;
uint32_t stopsSavedAt = 0;

struct Seen {
  uint8_t key[12];
  uint32_t ms;
  uint16_t copies;
  uint8_t minHops;
  int16_t firstRssi;
  bool used;
  uint8_t firstPath[32];
  uint8_t firstPathLen;
  uint8_t firstHashSize;
};
#define SEEN_N 128
Seen seen[SEEN_N];
int seenIdx = 0;

bool relayHash[256];
uint8_t legitCount[256];
int16_t legitSeenIdx[256];
// Last hop of earlier tracked messages: a hash that delivers a second tracked message within
// 15 minutes is a repeater, because a packet heard straight from the sender ends in a made-up hop.
// A first copy that looks direct waits here a few seconds. It counts as direct only when a
// repeater's copy of the same message follows that is the same path plus one hop, and no copy
// shows that the last hop of the first path was itself a repeater.
struct Pend {
  bool used, bot, hasPos, ext, relay, alone;  // alone: its offset says direct, its path does not
  uint8_t contra;  // 1 = another message came through the same last hop, 2 = its own copies show a repeater
  int32_t foff;
  uint8_t si, stop, hop, hops;
  uint8_t key[12];
  uint32_t ms;
  int64_t epoch;
  int16_t rssi;
  float snr;
  double lat, lon;
  int16_t wasMax;  // the strongest of its stop before it came in, for when it moves to a stop of its own
  float wasSnr;
  uint8_t wasHops;
  float hdop;  // of the GPS when it came in
  uint8_t sats;
};
#define PEND_N 6
#define MST_STOP_ENOUGH 10  // followed messages a stop needs before its direct count means much
#define PEND_MS 8000UL
Pend pend[PEND_N];
#define DIRECT_WARMUP_MS 180000UL  // listen this long after power-on before calling anything direct

int16_t lastRssi = 0;
float lastSnr = 0;
uint8_t lastHops = 0;
uint32_t lastSpamMs = 0;
uint32_t botTotal = 0, lastBotMs = 0;
int16_t lastBotRssi = 0;
char lastBotName[24] = "";
uint32_t ledOffAt = 0;
uint16_t hopSpam[256], hopSpamLast[256];
uint32_t hopPkts = 0;
uint32_t lastDirMs = 0;
int16_t lastDirRssi = 0;
bool lastDirBot = false;
uint32_t dirCount = 0;
int16_t dirBest = -200;
uint16_t batMv = 0;
uint8_t batPct = 0;
uint32_t batReadAt = 0;
bool monitor = false;
uint8_t live = 0;  // live readings wanted: bit 0 = USB, bit 1 = Bluetooth
uint32_t livePosAt = 0;
// Bluetooth: off until switched on at the board (screen 6, hold the button). It switches itself off
// after 10 minutes without a connection, so the board does not announce itself while tracking.
bool bleOk = false, btOn = false, outBle = false;
uint32_t btIdleSince = 0;
char btName[16] = BOARD_NAME;
// Pairing: a phone or computer has to type the six digits shown on this screen, once. Without that it can
// neither read nor send anything. Every pairing gets new random digits; a paired phone reconnects without them.
// The callbacks run in another task, so they only leave notes here; btTick() acts on them.
char pairCode[8] = "";
volatile bool pairNew = false;
volatile uint8_t pairDone = 0;  // 1 = paired, 2 = failed
uint32_t pairAt = 0;            // code on the screen since (0 = none)
uint32_t btConnAt = 0;
bool btSecure() {
  if (!Bluefruit.connected()) return false;
  BLEConnection* c = Bluefruit.Connection(Bluefruit.connHandle());
  if (!c) return false;
  ble_gap_conn_sec_mode_t m = c->getSecureMode();
  return m.sm == 1 && m.lv >= 3;  // encrypted, and the code was typed
}
bool onPairCode(uint16_t, uint8_t const code[6], bool match) {
  memcpy(pairCode, code, 3);
  pairCode[3] = ' ';
  memcpy(pairCode + 4, code + 3, 3);
  pairNew = true;
  return !match;  // comparing numbers is never offered, so never confirm one
}
void onPairDone(uint16_t h, uint8_t status) {
  BLEConnection* c = Bluefruit.Connection(h);
  bool ok = status == BLE_GAP_SEC_STATUS_SUCCESS && c && c->getSecureMode().lv >= 3;
  if (!ok && c) {
    // paired without the code: do not keep its key
    if (status == BLE_GAP_SEC_STATUS_SUCCESS) c->removeBondKey();
    c->disconnect();
  }
  pairDone = ok ? 1 : 2;
}

#define N_SCREENS 8
uint8_t screen = 0;
uint32_t flashUntil = 0;
uint32_t lastDraw = 0;
char flashMsg[22] = "";

// ---------------- GPS + compass ----------------
mst::Gps gps;
mst::Gps gpsAlt;
bool gpsUseB = false;
uint32_t gpsBytesA = 0, gpsBytesB = 0;
uint32_t gpsBaud = 9600;
#define PTS_MAX 300
mst::Pt pts[PTS_MAX];
int nPts = 0;
mst::Pt selPts[PTS_MAX];
mst::Solve sol;
uint32_t solAt = 0;
bool haveAnchor = false;
double anchorLat = 0, anchorLon = 0;

bool gpsFresh() { return gps.fix && millis() - gps.fixMs < 5000UL; }
bool gpsGood() { return gpsFresh() && gps.hdop < 6.0f; }
bool gpsAlive() { return gps.sentences && millis() - gps.lastMs < 5000UL; }
int gpsCourse() { return (gps.course >= 0 && millis() - gps.courseMs < 6000UL) ? (int)(gps.course + 0.5f) % 360 : -1; }

// ---------------- Helpers ----------------
String fmtEpoch(int64_t e) {
  // newlib-nano has no 64-bit printf
  char b[24];
  if (e <= 0) return String("0");
  uint32_t hi = (uint32_t)(e / 1000000000LL), lo = (uint32_t)(e % 1000000000LL);
  if (hi) snprintf(b, sizeof(b), "%lu%09lu", (unsigned long)hi, (unsigned long)lo);
  else snprintf(b, sizeof(b), "%lu", (unsigned long)lo);
  return String(b);
}

void hexOf(const uint8_t* b, int n, char* out) {
  static const char* H = "0123456789abcdef";
  for (int i = 0; i < n; i++) {
    out[i * 2] = H[b[i] >> 4];
    out[i * 2 + 1] = H[b[i] & 15];
  }
  out[n * 2] = 0;
}

void parseList(const String& s, bool hex, int& n, int maxN, uint8_t* out8, uint16_t* out16) {
  n = 0;
  int start = 0;
  while (start <= (int)s.length() && n < maxN) {
    int comma = s.indexOf(',', start);
    if (comma < 0) comma = s.length();
    String t = s.substring(start, comma);
    t.trim();
    if (t.length()) {
      long v = strtol(t.c_str(), nullptr, hex ? 16 : 10);
      if (out8) out8[n++] = (uint8_t)v;
      else out16[n++] = (uint16_t)v;
    }
    start = comma + 1;
  }
}

// Folds a UTF-8 name to plain lowercase ASCII, mapping common lookalike letters
// (Cyrillic, Greek, small capitals, Roman numerals, full-width) to Latin ones.
String foldName(const String& in) {
  String o;
  const uint8_t* b = (const uint8_t*)in.c_str();
  int n = in.length();
  for (int i = 0; i < n;) {
    uint32_t cp;
    int l = 1;
    if (b[i] < 0x80) cp = b[i];
    else if ((b[i] & 0xE0) == 0xC0 && i + 1 < n) { cp = ((b[i] & 0x1F) << 6) | (b[i + 1] & 0x3F); l = 2; }
    else if ((b[i] & 0xF0) == 0xE0 && i + 2 < n) { cp = ((b[i] & 0x0F) << 12) | ((b[i + 1] & 0x3F) << 6) | (b[i + 2] & 0x3F); l = 3; }
    else if ((b[i] & 0xF8) == 0xF0 && i + 3 < n) { cp = 0x1F000; l = 4; }
    else { cp = '?'; }
    i += l;
    char c = 0;
    if (cp < 0x80) c = (char)tolower((int)cp);
    else if (cp >= 0xFF21 && cp <= 0xFF3A) c = 'a' + (cp - 0xFF21);
    else if (cp >= 0xFF41 && cp <= 0xFF5A) c = 'a' + (cp - 0xFF41);
    else switch (cp) {
      case 0x430: case 0x410: case 0x3B1: case 0x391: case 0x1D00: c = 'a'; break;
      case 0x432: case 0x3BD: case 0x2174: case 0x2164: case 0x1D20: c = 'v'; break;
      case 0x456: case 0x406: case 0x3B9: case 0x399: case 0x2170: case 0x2160: case 0x131: case 0x26A: c = 'i'; break;
      case 0x455: case 0x405: case 0xA731: case 0x1E61: c = 's'; break;
      case 0x43E: case 0x41E: case 0x3BF: case 0x39F: case 0x1D0F: case 0xF2: case 0xF3: case 0xF6: c = 'o'; break;
      case 0xE0: case 0xE1: case 0xE2: case 0xE3: c = 'a'; break;
      case 0xED: case 0xEC: c = 'i'; break;
      default: c = 0;
    }
    if (c) o += c;
  }
  o.trim();
  return o;
}

void splitFolded(const String& in, String* out, int& n) {
  n = 0;
  int start = 0;
  while (start <= (int)in.length() && n < MAX_NAMES) {
    int comma = in.indexOf(',', start);
    if (comma < 0) comma = in.length();
    String f = foldName(in.substring(start, comma));
    if (f.length()) out[n++] = f;
    start = comma + 1;
  }
}

// Channel key: 32 hex characters or base64 (as shown in the MeshCore app).
bool parseKey(const String& in, uint8_t* key) {
  String t = in;
  t.trim();
  if (t.length() == 32) {
    bool hex = true;
    for (size_t i = 0; i < 32; i++) hex &= isxdigit((unsigned char)t[i]) != 0;
    if (hex) {
      for (int i = 0; i < 16; i++) key[i] = (uint8_t)strtol(t.substring(i * 2, i * 2 + 2).c_str(), nullptr, 16);
      return true;
    }
  }
  uint8_t buf[48];
  int n = mst::base64Decode(t.c_str(), t.length(), buf, sizeof(buf));
  if (n != 16) return false;
  memcpy(key, buf, 16);
  return true;
}

void applySettings() {
  mstLang = (cfg.logAll >> 3) & 7;
  if (mstLang >= MST_LANGS) mstLang = 0;
  parseList(String(cfg.chans), true, nSpamChans, 16, spamChans, nullptr);
  parseList(String(cfg.lens), false, nSpamLens, 8, nullptr, spamLens);
  if (cfg.hs > 3) cfg.hs = 0;
  splitFolded(String(cfg.bot), botNames, nBotNames);
  splitFolded(String(cfg.kw), keywords, nKeywords);
  uint8_t ig[32];
  int nIg = 0;
  parseList(String(cfg.ign), true, nIg, 32, ig, nullptr);
  memset(ignoreHash, 0, sizeof(ignoreHash));
  for (int i = 0; i < nIg; i++) ignoreHash[ig[i]] = true;
  aesPublic.setKey(PUBLIC_KEY);
  hasExtraKey = cfg.xkey[0] && parseKey(String(cfg.xkey), extraKey);
  if (hasExtraKey) {
    uint8_t h[32];
    mst::sha256Short(extraKey, 16, h);
    extraChan = h[0];
    aesExtra.setKey(extraKey);
  }
  bandMhz = (int)cfg.freq;
  radioConfigured = cfg.freq > 0.0f;
}

void cfgDefaults() {
  memset(&cfg, 0, sizeof(cfg));
  cfg.magic = CFG_MAGIC;
  cfg.btAuto = 1; // new boards: Bluetooth on from power-up (settings saved by older firmware keep 0 = off)
  cfg.freq = 0;
  cfg.bw = 62.5f;
  cfg.sf = 7;
  cfg.cr = 5;
  cfg.winMin = 240;
}

// Which tracked messages the direct figures, the compass and the map readings follow:
// 0 = all, 1 = bot posts only, 2 = spam only, other = spam messages of exactly this length. Kept in the upper
// bits of cfg.flip so settings saved by older firmware stay valid.
// Bits 3 to 5 of cfg.logAll hold the language of the screen (0 = English).
int aimVal() {
  int c = cfg.flip >> 1;
  return c <= 2 ? c : c * 2;
}
bool aimOk(int ctLen, bool bot) {
  int a = aimVal();
  if (!a) return true;
  if (a == 1) return bot;
  if (a == 2) return !bot;
  return !bot && ctLen == a;
}

bool loadCfg() {
  File f(InternalFS);
  if (!f.open(CFG_PATH, FILE_O_READ)) return false;
  Cfg c;
  bool ok = f.read((uint8_t*)&c, sizeof(c)) == (int)sizeof(c) && c.magic == CFG_MAGIC;
  f.close();
  if (!ok) return false;
  cfg = c;
  cfg.chans[sizeof(cfg.chans) - 1] = cfg.lens[sizeof(cfg.lens) - 1] = cfg.bot[sizeof(cfg.bot) - 1] = 0;
  cfg.kw[sizeof(cfg.kw) - 1] = cfg.ign[sizeof(cfg.ign) - 1] = cfg.xkey[sizeof(cfg.xkey) - 1] = 0;
  return true;
}

bool saveCfg() {
  InternalFS.remove(CFG_PATH);
  File f(InternalFS);
  if (!f.open(CFG_PATH, FILE_O_WRITE)) return false;
  bool ok = f.write((const uint8_t*)&cfg, sizeof(cfg)) == sizeof(cfg);
  f.close();
  return ok;
}

// keep only digits (hex digits if hex) and commas
void listOnly(const char* in, bool hex, char* out, size_t outSz) {
  size_t o = 0;
  for (size_t i = 0; in[i] && o < outSz - 1 && o < 80; i++) {
    char c = in[i];
    if (c == ',' || isdigit((unsigned char)c) || (hex && isxdigit((unsigned char)c))) out[o++] = (char)tolower(c);
  }
  out[o] = 0;
}

// free text list typed by the user: drop quotes, backslashes and control characters
void listText(const char* in, char* out, size_t outSz) {
  size_t o = 0;
  for (size_t i = 0; in[i] && o < outSz - 1; i++) {
    char c = in[i];
    out[o++] = (c == '"' || c == '\\' || ((unsigned char)c < 0x20)) ? ' ' : c;
  }
  out[o] = 0;
}

String csvName(const String& in) {
  String o;
  for (size_t i = 0; i < in.length() && o.length() < 40; i++) {
    char c = in[i];
    if (c == ',' || c == '"' || c == '\\' || c == '\n' || c == '\r' || ((unsigned char)c < 0x20)) o += ' ';
    else o += c;
  }
  return o;
}

String sanitize(const String& in, size_t maxLen) {
  String o;
  for (size_t i = 0; i < in.length() && o.length() < maxLen; i++) {
    char c = in[i];
    if (isalnum((unsigned char)c) || c == ' ' || c == '-' || c == '_' || c == '.' || c == '/' || c == ':') o += c;
    else if ((unsigned char)c >= 0x80) o += c;
    else o += ' ';
  }
  return o;
}

// ---------------- Log ring in flash ----------------
uint32_t lrPage = 0, lrOff = 8, lrSeq = 1;
bool lrReady = false;

static inline const uint32_t* lrW(uint32_t page) { return (const uint32_t*)(LOGR_START + page * LOGR_PG); }
// All writes go through the core's flash layer, which is safe while Bluetooth is running. It keeps
// the page being written in memory; lrFlushTick() stores it at most every 10 s.
bool lrDirty = false;
uint32_t lrDirtyAt = 0;
// The settings, stops and paired phones are files that share the core's single page buffer with this log, and
// pairing writes from another task. So every flash call here takes the file system's lock.
struct FlashLock {
  FlashLock() { InternalFS._lockFS(); }
  ~FlashLock() { InternalFS._unlockFS(); }
};
void flFlush() { FlashLock k; flash_nrf5x_flush(); }
void flErase(uint32_t a) { FlashLock k; flash_nrf5x_erase(a); }
void flWrite(uint32_t a, const void* b, uint32_t n) { FlashLock k; flash_nrf5x_write(a, b, n); }
void lrFlush() {
  flFlush();
  lrDirty = false;
}
void lrFlushTick() {
  if (lrDirty && millis() - lrDirtyAt > 10000UL) lrFlush();
}
bool lrValid(uint32_t page) {
  const uint32_t* w = lrW(page);
  return w[0] == LOGR_MAGIC && w[1] != 0xFFFFFFFFUL;
}
bool lrBlank(uint32_t page) {
  const uint32_t* w = lrW(page);
  for (uint32_t i = 0; i < LOGR_PG / 4; i++)
    if (w[i] != 0xFFFFFFFFUL) return false;
  return true;
}
void lrStartPage(uint32_t page, uint32_t seq) {
  lrFlush();
  if (!lrBlank(page)) flErase(LOGR_START + page * LOGR_PG);
  uint32_t hdr[2] = {LOGR_MAGIC, seq};
  flWrite(LOGR_START + page * LOGR_PG, hdr, 8);
  lrFlush();
  lrPage = page;
  lrSeq = seq;
  lrOff = 8;
}
void lrInit() {
  int best = -1;
  uint32_t bestSeq = 0;
  for (uint32_t p = 0; p < LOGR_PAGES; p++)
    if (lrValid(p) && (best < 0 || lrW(p)[1] > bestSeq)) {
      best = (int)p;
      bestSeq = lrW(p)[1];
    }
  if (best < 0) {
    lrStartPage(0, 1);
  } else {
    lrPage = (uint32_t)best;
    lrSeq = bestSeq;
    const uint32_t* w = lrW(lrPage);
    uint32_t i = 2;
    while (i < LOGR_PG / 4 && w[i] != 0xFFFFFFFFUL) i++;
    // after a power cut in the middle of a line there may be data further on: skip past it
    for (uint32_t j = LOGR_PG / 4 - 1; j > i; j--)
      if (w[j] != 0xFFFFFFFFUL) {
        i = j + 1;
        break;
      }
    lrOff = i * 4;
  }
  lrReady = true;
}
// Appends one text line (ending in '\n'). It is padded with spaces to whole 4-byte words so every
// lines stay word-aligned in flash.
void lrWrite(const char* s, int n) {
  if (!lrReady || n <= 0) return;
  static uint32_t wbuf[72];
  char* b = (char*)wbuf;
  if (n > 280) n = 280;
  memcpy(b, s, n);
  if (b[n - 1] == '\n') n--;
  while ((n + 1) % 4) b[n++] = ' ';
  b[n++] = '\n';
  if (lrOff + (uint32_t)n > LOGR_PG) lrStartPage((lrPage + 1) % LOGR_PAGES, lrSeq + 1);
  flWrite(LOGR_START + lrPage * LOGR_PG + lrOff, wbuf, n);
  lrOff += n;
  if (!lrDirty) lrDirtyAt = millis();
  lrDirty = true;
}
int lrUsedPct() {
  int v = 0;
  for (uint32_t p = 0; p < LOGR_PAGES; p++)
    if (lrValid(p)) v++;
  return v * 100 / LOGR_PAGES;
}
void lrClear() {
  lrFlush();
  for (uint32_t p = 0; p < LOGR_PAGES; p++)
    if (!lrBlank(p)) {
      flErase(LOGR_START + p * LOGR_PG);
      yield();
    }
  lrStartPage(0, 1);
}

void pollGps();
// Sends over Bluetooth in whole packets. Gives up if the phone stops taking data for 3 s.
void bleWrite(const char* s, size_t n) {
  uint32_t stuckAt = millis();
  while (n && btSecure()) {
    uint16_t mtu = Bluefruit.Connection(Bluefruit.connHandle()) ? Bluefruit.Connection(Bluefruit.connHandle())->getMtu() : 23;
    size_t chunk = mtu > 23 ? (size_t)(mtu - 3) : 20;
    if (chunk > 244) chunk = 244;
    if (chunk > n) chunk = n;
    if (bleuart.write((const uint8_t*)s, chunk) == chunk) {
      s += chunk;
      n -= chunk;
      stuckAt = millis();
    } else {
      if (millis() - stuckAt > 3000UL) return;
      delay(5);
    }
    pollGps();
  }
}

void usbWrite(const char* s, size_t n) {
  if (outBle) {
    bleWrite(s, n);
    return;
  }
  uint32_t stuckAt = millis();
  while (n && Serial) {
    size_t w = Serial.write((const uint8_t*)s, n > 256 ? 256 : n);
    if (!w) {
      if (millis() - stuckAt > 2000UL) return;  // the computer stopped reading: give up on this output
      Serial.flush();
      delay(1);
      continue;
    }
    stuckAt = millis();
    s += w;
    n -= w;
  }
}
void usbPrint(const String& s) { usbWrite(s.c_str(), s.length()); }
// Live lines go to whoever asked for them, whatever command is running.
void liveOut(const String& s) {
  bool was = outBle;
  if (live & 1) { outBle = false; usbWrite(s.c_str(), s.length()); }
  if ((live & 2) && Bluefruit.connected()) { outBle = true; usbWrite(s.c_str(), s.length()); }
  outBle = was;
}

void lrDump() {
  lrFlush();
  for (uint32_t k = 1; k <= LOGR_PAGES; k++) {
    uint32_t p = (lrPage + k) % LOGR_PAGES;  // oldest first, the current page last
    if (!lrValid(p)) continue;
    const char* d = (const char*)lrW(p) + 8;
    uint32_t len = 0;
    while (len < LOGR_PG - 8 && (uint8_t)d[len] != 0xFF) len++;
    usbWrite(d, len);
    Serial.flush();
  }
}

void logLine(const String& line) { lrWrite(line.c_str(), line.length()); }

// Unit id: the same four hex digits as in the Bluetooth name, so files from two boards of the same kind can be told apart
static const char* unitId() {
  static char id[6] = "";
  if (!id[0]) {
#ifdef NRF_FICR
    snprintf(id, sizeof(id), "%04X", (unsigned)(NRF_FICR->DEVICEADDR[0] & 0xFFFF));
#else
    strcpy(id, "0000");
#endif
  }
  return id;
}
#define LOG_HEADER "epoch_ms,uptime_ms,stop,band,rssi,snr,len,route,ptype,hash_size,hops,path,transport1,channel,ct_len,spam,first_copy,copies,key,sender,bot,direct,lat,lon,foff_hz\n"

// ---------------- Stops ----------------
void initStop(Stop& s, const String& label, int64_t epoch) {
  memset(&s, 0, sizeof(s));
  String l = sanitize(label, 30);
  strncpy(s.label, l.c_str(), sizeof(s.label) - 1);
  s.epoch = epoch;
  s.startMs = millis();
  s.rssiMax = -200;
  s.snrMax = -99;
  s.minHops = 255;
  s.botRssiMax = -200;
  s.botSnrMax = -99;
  s.rssiMaxDirect = -200;
  s.rssiMaxProb = -200;
  s.snrMaxDirect = -99;
  s.botRssiMaxDirect = -200;
  memset(&stopLv[&s - stops], 0, sizeof(mst::Levels));
}

void saveStops() {
  stopsDirty = false;
  stopsSavedAt = millis();
  if (!fsOk) return;
  InternalFS.remove(STOPS_PATH);
  File f(InternalFS);
  if (!f.open(STOPS_PATH, FILE_O_WRITE)) return;
  uint32_t hdr[3] = {STOPS_MAGIC, (uint32_t)sizeof(Stop), (uint32_t)lastStop};
  f.write((const uint8_t*)hdr, sizeof(hdr));
  f.write((const uint8_t*)stops, sizeof(Stop) * (lastStop + 1));
  uint32_t lm = LEVELS_MAGIC;  // behind the stops, where older firmware does not look
  f.write((const uint8_t*)&lm, sizeof(lm));
  f.write((const uint8_t*)stopLv, sizeof(mst::Levels) * (lastStop + 1));
  f.close();
}

bool loadStops() {
  if (!fsOk) return false;
  File f(InternalFS);
  if (!f.open(STOPS_PATH, FILE_O_READ)) return false;
  uint32_t hdr[3];
  bool ok = f.read((uint8_t*)hdr, sizeof(hdr)) == (int)sizeof(hdr) && hdr[0] == STOPS_MAGIC && hdr[1] == sizeof(Stop) &&
            hdr[2] < MAX_STOPS;
  if (ok) ok = f.read((uint8_t*)stops, sizeof(Stop) * (hdr[2] + 1)) == (int)(sizeof(Stop) * (hdr[2] + 1));
  memset(stopLv, 0, sizeof(stopLv));
  uint32_t lm = 0;
  if (ok && f.read((uint8_t*)&lm, sizeof(lm)) == (int)sizeof(lm) && lm == LEVELS_MAGIC)
    f.read((uint8_t*)stopLv, sizeof(mst::Levels) * (hdr[2] + 1));
  for (int i = 0; i < MAX_STOPS; i++)
    if (stopLv[i].n > MST_LEVELS || stopLv[i].head >= MST_LEVELS) memset(&stopLv[i], 0, sizeof(mst::Levels));
  f.close();
  if (!ok) return false;
  curStop = lastStop = hdr[2];
  for (int i = 0; i <= lastStop; i++) stops[i].startMs = millis();
  return true;
}

// Without a position given, the stop is where the board is now.
void newStop(const String& label, int64_t epoch, double lat = 0, double lon = 0) {
  if (lastStop >= MAX_STOPS - 1) return;
  curStop = ++lastStop;
  leftStop = -1;
  Stop& s = stops[curStop];
  initStop(s, label, epoch ? epoch : nowEpochMs());
  if (lat == 0 && lon == 0 && gpsGood()) {
    lat = gps.lat;
    lon = gps.lon;
  }
  haveAnchor = lat != 0 || lon != 0;
  if (haveAnchor) {
    s.lat = (float)lat;
    s.lon = (float)lon;
    anchorLat = lat;
    anchorLon = lon;
  }
  logLine(String("# STOP,") + curStop + "," + fmtEpoch(s.epoch) + "," + millis() + "," + s.label + "," +
          (s.lat || s.lon ? String(s.lat, 6) + "," + String(s.lon, 6) : String(",")) + "\n");
  saveStops();
}

// ---------------- Clock ----------------
void fillStopEpochs(int64_t offsetMs) {
  for (int i = 0; i <= lastStop; i++)
    if (stops[i].epoch == 0) stops[i].epoch = offsetMs + (int64_t)stops[i].startMs;
}

#define TS_N 15
int64_t tsOff[TS_N];
int tsCount = 0, tsHead = 0;
void addTimeSample(uint32_t ts) {
  if (timeSource >= 2) return;
  if (ts < 1735689600UL || ts > 2100000000UL) return;
  tsOff[tsHead] = (int64_t)ts * 1000 - (int64_t)millis();
  tsHead = (tsHead + 1) % TS_N;
  if (tsCount < TS_N) tsCount++;
  if (tsCount < 5) return;
  int64_t v[TS_N];
  memcpy(v, tsOff, sizeof(int64_t) * tsCount);
  for (int i = 1; i < tsCount; i++)
    for (int j = i; j > 0 && v[j - 1] > v[j]; j--) { int64_t t = v[j]; v[j] = v[j - 1]; v[j - 1] = t; }
  int64_t med = v[tsCount / 2];
  int agree = 0;
  for (int i = 0; i < tsCount; i++)
    if (llabs(v[i] - med) < 120000LL) agree++;
  if (agree * 3 < tsCount * 2) return;
  bool first = (timeSource == 0);
  syncEpochMs = med;
  syncMillis = 0;
  timeSynced = true;
  timeSource = 1;
  if (first) {
    fillStopEpochs(med);
    logLine(String("# MESHTIME,") + fmtEpoch(nowEpochMs()) + "," + millis() + "," + agree + "/" + tsCount + "\n");
  }
}

void gpsTimeTick() {
  static uint32_t usedUtcMs = 0;
  if (!gps.utc || gps.utcMs == usedUtcMs) return;
  if (timeSource == 3 && millis() - syncMillis < 60000UL) return;  // refresh once a minute
  usedUtcMs = gps.utcMs;
  bool first = timeSource != 3;
  syncEpochMs = (int64_t)gps.utc * 1000;
  syncMillis = gps.utcMs;
  timeSynced = true;
  timeSource = 3;
  if (first) {
    fillStopEpochs(syncEpochMs - (int64_t)syncMillis);
    logLine(String("# GPSTIME,") + fmtEpoch(nowEpochMs()) + "," + millis() + "\n");
  }
}

// ---------------- Packet parsing ----------------
struct Parsed {
  uint8_t route, ptype, ver, hashSize, hops;
  uint16_t t1, t2;
  const uint8_t* path;
  int pathBytes;
  const uint8_t* payload;
  int payloadLen;
};

bool parsePacket(const uint8_t* b, int len, Parsed& p) {
  if (len < 2) return false;
  p.route = b[0] & 0x03;
  p.ptype = (b[0] >> 2) & 0x0F;
  p.ver = b[0] >> 6;
  int i = 1;
  p.t1 = p.t2 = 0;
  if (p.route == 0 || p.route == 3) {
    if (len < i + 4) return false;
    p.t1 = b[i] | (b[i + 1] << 8);
    p.t2 = b[i + 2] | (b[i + 3] << 8);
    i += 4;
  }
  if (len < i + 1) return false;
  uint8_t pl = b[i++];
  p.hashSize = (pl >> 6) + 1;
  p.hops = pl & 0x3F;
  if (p.hashSize > 3) return false;
  p.pathBytes = p.hops * p.hashSize;
  if (len < i + p.pathBytes) return false;
  p.path = b + i;
  i += p.pathBytes;
  p.payload = b + i;
  p.payloadLen = len - i;
  return true;
}

bool isSpamChan(uint8_t c) {
  for (int i = 0; i < nSpamChans; i++)
    if (spamChans[i] == c) return true;
  return false;
}
bool isSpamLen(uint16_t l) {
  if (nSpamLens == 0) return true;
  for (int i = 0; i < nSpamLens; i++)
    if (spamLens[i] == l) return true;
  return false;
}

int lookupSeen(const uint8_t* key, bool& isNew) {
  uint32_t now = millis();
  for (int i = 0; i < SEEN_N; i++) {
    if (seen[i].used && now - seen[i].ms < 180000UL && memcmp(seen[i].key, key, 12) == 0) {
      isNew = false;
      return i;
    }
  }
  isNew = true;
  int i = seenIdx;
  seenIdx = (seenIdx + 1) % SEEN_N;
  memcpy(seen[i].key, key, 12);
  seen[i].ms = now;
  seen[i].copies = 0;
  seen[i].minHops = 255;
  seen[i].firstRssi = 0;
  seen[i].used = true;
  return i;
}

// Decrypts a channel message (AES-128-ECB). Plaintext: 4-byte timestamp, 1 flag byte, "name: text".
uint32_t decTs = 0;
bool decodeChannel(const mst::Aes128& aes, const uint8_t* ct, int ctLen, String& sender, String& text) {
  if (ctLen < 16 || ctLen > 240 || (ctLen % 16) != 0) return false;
  static uint8_t pt[241];
  for (int i = 0; i < ctLen; i += 16) aes.decryptBlock(ct + i, pt + i);
  pt[ctLen] = 0;
  const char* txt = (const char*)pt + 5;
  decTs = (uint32_t)pt[0] | ((uint32_t)pt[1] << 8) | ((uint32_t)pt[2] << 16) | ((uint32_t)pt[3] << 24);
  const char* colon = strstr(txt, ": ");
  if (!colon || colon == txt || colon - txt > 40) return false;
  sender = "";
  for (const char* c = txt; c < colon; c++) sender += *c;
  text = String(colon + 2);
  return true;
}

bool isBotName(const String& sender) {
  if (!nBotNames) return false;
  String f = foldName(sender);
  for (int i = 0; i < nBotNames; i++)
    if (f == botNames[i]) return true;
  return false;
}

bool hasKeyword(const String& text) {
  if (!nKeywords) return false;
  String f = foldName(text);
  for (int i = 0; i < nKeywords; i++)
    if (f.indexOf(keywords[i]) >= 0) return true;
  return false;
}

void noteDirect(int16_t rssi, bool bot) {
#ifdef BOARD_WIO_L1
  // "getting warmer" beep: the stronger the direct signal, the higher the note
  if (cfg.logAll & 2) tone(BUZZER_PIN, (unsigned)map(constrain(rssi, -120, -50), -120, -50, 500, 3200), 70);
#endif
  // a glance is enough while driving: the screen says so and the light stays on longer for a new best
  bool newBest = rssi > dirBest;
  snprintf(flashMsg, sizeof(flashMsg), "%s %d", newBest ? tr("BEST") : tr("DIRECT"), rssi);
  flashUntil = millis() + (newBest ? 2500 : 1500);
  digitalWrite(LED_GRN, LED_ON);
  ledOffAt = millis() + (newBest ? 3000 : 800);
#ifdef BOARD_WIO_L1
  if (newBest && dirCount && (cfg.logAll & 2)) tone(BUZZER_PIN, 3400, 350);
#endif
  dirCount++;
  if (rssi > dirBest) dirBest = rssi;
  lastDirRssi = rssi;
  lastDirMs = millis();
  lastDirBot = bot;
}

// flags: bit0 direct, bit1 bot, bit2 direct was decided from the path (hop = last hop of the first copy)
void addPointAt(double lat, double lon, uint32_t ms, int16_t rssi, bool direct, bool bot, uint8_t hop, bool fromPath) {
  if (nPts >= PTS_MAX) {
    memmove(pts, pts + 50, sizeof(mst::Pt) * (PTS_MAX - 50));
    nPts -= 50;
  }
  mst::Pt& p = pts[nPts++];
  p.la = (int32_t)lround(lat * 1e7);
  p.lo = (int32_t)lround(lon * 1e7);
  p.r = rssi;
  p.flags = (direct ? 1 : 0) | (bot ? 2 : 0) | (fromPath ? 4 : 0);
  p.hop = hop;
  p.ms = ms;
  solAt = 0;  // recompute soon
}
void addPoint(int16_t rssi, bool direct, bool bot) {
  if (gpsGood()) addPointAt(gps.lat, gps.lon, millis(), rssi, direct, bot, 0, false);
}

// This hop turned out to be a repeater: readings that were taken as direct through it are not.
// A last hop through which another message came in lately is a repeater that is heard here. A last
// hop heard once only is the made-up end of a sender's path: that copy came straight from the sender.
// (The list of every repeater byte ever seen, relayHash, grows to half of all 256 values on a big
// mesh, so it must not be used to throw readings away: it only decides "confirmed" or not.)
#define HOP_WIN_MS 2700000UL
// A sender can put made-up hops in front, but a path this long has been through many repeaters.
#define DIRECT_MAX_HOPS 16
struct HopSeen {
  uint32_t hardMs;               // last time a message that did NOT look direct came in through this hop
  uint32_t id[2], ms[2];         // the last two messages that looked direct and end in this byte
};
HopSeen hopSeen[256];
mst::RepId repId;                // at which offset each last hop is heard, in memory only
bool nearHop[256];               // repeaters seen to pick up a message right after it was heard directly here
uint32_t keyId(const uint8_t* key) {
  uint32_t id = 2166136261UL;
  for (int i = 0; i < 12; i++) id = (id ^ key[i]) * 16777619UL;
  return id;
}
bool recentMs(uint32_t t) { return t && millis() - t < HOP_WIN_MS; }
// Does this last hop belong to a repeater? One other direct-looking message is not enough: two
// made-up path ends share a byte by chance quite often once direct messages are common.
bool hopIsRep(uint8_t b, uint32_t id) {
  HopSeen& h = hopSeen[b];
  if (recentMs(h.hardMs)) return true;
  int n = 0;
  for (int i = 0; i < 2; i++)
    if (recentMs(h.ms[i]) && h.id[i] != id) n++;
  return n >= 2;
}
void hopSoft(uint8_t b, uint32_t id) {
  HopSeen& h = hopSeen[b];
  int i = (h.ms[0] && (!h.ms[1] || (int32_t)(h.ms[1] - h.ms[0]) < 0)) ? 1 : 0;
  h.id[i] = id;
  h.ms[i] = millis() | 1;
}
bool hopHasSoft(uint8_t b, uint32_t id) {
  HopSeen& h = hopSeen[b];
  return (h.ms[0] && h.id[0] == id) || (h.ms[1] && h.id[1] == id);
}
// Pairs of hops that follow each other, 2 bits each, counted once per message. A pair seen in three
// messages is real, so a message whose path holds one was relayed before it got here.
uint8_t pairBits[16384];
uint32_t pairAgeMs = 0;
int pairGet(uint8_t a, uint8_t b) {
  uint16_t k = ((uint16_t)a << 8) | b;
  return (pairBits[k >> 2] >> ((k & 3) * 2)) & 3;
}
void pairAdd(uint8_t a, uint8_t b) {
  uint16_t k = ((uint16_t)a << 8) | b;
  int s = (k & 3) * 2, v = (pairBits[k >> 2] >> s) & 3;
  if (v < 3) pairBits[k >> 2] = (uint8_t)((pairBits[k >> 2] & ~(3 << s)) | ((v + 1) << s));
}
int pairKnownAt(const uint8_t* path, int hops) {
  for (int i = 0; i + 1 < hops; i++)
    if (pairGet(path[i], path[i + 1]) == 3) return i;
  return -1;
}
void pairNote(const uint8_t* path, int hops) {
  // Every pair loses one count in 6 hours, so old and chance pairs fade. One small part of the table
  // at a time: if all real pairs faded together, relayed messages would look direct for a while.
  if (millis() - pairAgeMs > 337500UL) {
    static uint8_t part = 0;
    pairAgeMs = millis();
    // the parts are spread over the first byte of the pair, not over neighbouring ones
    for (size_t i = part; i < sizeof(pairBits); i += 64) {
      uint8_t v = pairBits[i], r = 0;
      for (int s = 0; s < 8; s += 2) {
        uint8_t c = (v >> s) & 3;
        if (c) r |= (uint8_t)((c - 1) << s);
      }
      pairBits[i] = r;
    }
    part = (part + 1) & 63;
  }
  for (int i = 0; i + 1 < hops; i++) {
    bool dup = false;
    for (int j = 0; j < i && !dup; j++) dup = path[j] == path[i] && path[j + 1] == path[i + 1];
    if (!dup) pairAdd(path[i], path[i + 1]);
  }
}
bool nearAny() {
  for (int i = 0; i < 256; i++)
    if (nearHop[i]) return true;
  return false;
}
void hopForget() {
  memset(hopSeen, 0, sizeof(hopSeen));
  memset(nearHop, 0, sizeof(nearHop));
  memset(pairBits, 0, sizeof(pairBits));
  radioId.forget();
  repId.forget();
}
// Direct readings of the last while, so a stop's count can be corrected when a hop turns out to be a repeater.
struct Hit {
  bool used, bot, conf, rad;  // rad: known by the sender's frequency offset, whatever its last hop
  int32_t foff;
  uint8_t hop;
  int16_t stop, rssi;
  uint32_t ms;
};
#define HIT_N 64
Hit hits[HIT_N];
int hitIdx = 0;
void hitAdd(uint8_t hop, int stop, int16_t rssi, bool bot, bool conf, uint32_t ms, bool rad, int32_t foff) {
  Hit& h = hits[hitIdx];
  hitIdx = (hitIdx + 1) % HIT_N;
  h.used = true;
  h.bot = bot;
  h.conf = conf;
  h.rad = rad;
  h.foff = foff;
  h.hop = hop;
  h.stop = (int16_t)stop;
  h.rssi = rssi;
  h.ms = ms;
}
void hitDrop(uint8_t hop) {
  for (int i = 0; i < HIT_N; i++) {
    Hit& h = hits[i];
    if (!h.used || h.hop != hop || millis() - h.ms > HOP_WIN_MS) continue;
    if (h.rad || radioId.judge(millis(), h.foff) == 1) continue;  // the sender's own radio: stays
    h.used = false;
    stopLv[h.stop].drop(h.rssi);
    Stop& st = stops[h.stop];
    if (h.bot) {
      if (st.botDirect) st.botDirect--;
    } else if (st.spamDirect) {
      st.spamDirect--;
      st.rssiSumDirect -= h.rssi;
      if (!h.conf && st.spamProb) st.spamProb--;
      uint32_t n = 0;
      int16_t best = -200;
      for (int j = 0; j < HIT_N; j++)
        if (hits[j].used && !hits[j].bot && hits[j].stop == h.stop) {
          n++;
          if (hits[j].rssi > best) best = hits[j].rssi;
        }
      if (n == st.spamDirect) st.rssiMaxDirect = best;
    }
    stopsDirty = true;
  }
}

// Made with the button, not by the board itself.
bool byHand(const Stop& s) { return strncmp(s.label, "auto ", 5) && strcmp(s.label, "auto") && strcmp(s.label, "start"); }
// Two or more button stops at one place within an hour are the directions of a finder. Fills in their
// numbers and returns how many there are, 0 = the stop in use is not one of them.
int finderStops(int* out, int most) {
  const Stop& c = stops[curStop];
  if (!byHand(c) || (c.lat == 0 && c.lon == 0)) return 0;
  int n = 0;
  out[n++] = curStop;  // always on the list, however many there are
  for (int i = lastStop; i >= 0 && n < most; i--) {
    const Stop& o = stops[i];
    if (i == curStop || !byHand(o) || (o.lat == 0 && o.lon == 0)) continue;
    int64_t a = o.epoch - c.epoch;
    if (o.epoch && c.epoch && (a > 3600000LL || a < -3600000LL)) continue;
    if (mst::distM(o.lat, o.lon, c.lat, c.lon) <= 35) out[n++] = i;
  }
  return n > 1 ? n : 0;
}
// What the COMPARE screen says: the directions of a finder, or this stop against another one.
void compareNow(mst::CompareText& t) {
  int d[8], n = finderStops(d, 8);
  uint32_t all[8];  // followed messages while it pointed there, heard directly or not
  for (int i = 0; i < n; i++) all[i] = stops[d[i]].spamAimed;
  if (n) mst::directionText(stopLv, d, all, n, curStop, t);
  else mst::compareText(stopLv, curStop, lastStop, radioId, millis(), t);
}

// 1 = this stop is clearly stronger than the one before it, -1 = clearly weaker, 0 = not clear.
// Turning a finder is no way towards or away from the sender: 0.
// Single messages swing by 10 dB and more, so they never decide this.
int stopTrend() {
  mst::CompareText t;
  compareNow(t);
  return t.dirs ? 0 : t.clear;
}

// Is the direct reading of this moment still standing?
bool hitKept(uint32_t ms) {
  for (int i = 0; i < HIT_N; i++)
    if (hits[i].used && hits[i].ms == ms) return true;
  return false;
}

// The stop has one more direct reading. At the fifth the screen says that the stop is done.
uint8_t placeNew = 0;  // the board has just changed the stop by itself: 1 = a new one, 2 = back at an old one
void levelAdd(int stop, int16_t rssi) {
  if (stop < 0) {  // a new place, but no stop left for it
    snprintf(flashMsg, sizeof(flashMsg), tr("STOPS FULL"));
    flashUntil = millis() + 3000;
    return;
  }
  mst::Levels& v = stopLv[stop];
  uint8_t before = v.n;
  v.add(rssi);
  if (placeNew && strncmp(flashMsg, tr("BEST"), 4)) snprintf(flashMsg, sizeof(flashMsg), "%s S%d %d", placeNew == 1 ? tr("NEW") : tr("BACK"), stop, rssi);
  placeNew = 0;
  if (stop != curStop || before != MST_ENOUGH - 1 || v.n != MST_ENOUGH) return;
  snprintf(flashMsg, sizeof(flashMsg), tr("STOP OK %d"), v.mid());
  flashUntil = millis() + 3000;
#ifdef BOARD_WIO_L1
  if (cfg.logAll & 2) tone(BUZZER_PIN, 1800, 500);
#endif
}

void demoteHop(uint8_t b) {
  hitDrop(b);
  int n = 0;
  for (int i = 0; i < nPts; i++)
    if ((pts[i].flags & 5) == 5 && pts[i].hop == b && millis() - pts[i].ms < HOP_WIN_MS && !hitKept(pts[i].ms)) {
      pts[i].flags &= ~1;
      n++;
    }
  for (int i = 0; i < PEND_N; i++)
    if (pend[i].used && pend[i].hop == b && !pend[i].contra) pend[i].contra = 1;
  if (n) {
    char hx[4];
    hexOf(&b, 1, hx);
    logLine(String("# UNDIRECT,") + hx + "," + n + "\n");
    if (live) liveOut(String("#UD ") + hx + "\n");
    solAt = 0;
  }
}

// The start lines wait until the board has run for 10 s or heard a packet: with a flat battery it
// restarts again and again, and hundreds of start lines would push the readings out of the log.
String bootNote;
void bootFlush() {
  if (!bootNote.length()) return;
  String b = bootNote;
  bootNote = "";
  logLine(b);
}

// A direct message at a new place starts a stop of its own, so the middle value of a stop never mixes
// two places. The button does the same at any time, for example for every direction of a finder.
// Back at a place of the last 12 hours, its stop goes on: a second visit, or a GPS that jumped away
// and came back, adds to the same middle value.
// Returns the stop the message belongs to, or -1 = far away but no room left (the last 20 stops are
// kept for the button).
#define PLACE_M 35
#define PLACE_AGE_MS 43200000LL
bool nearStop(int i, double lat, double lon) {
  return (stops[i].lat == 0 && stops[i].lon == 0) || mst::distM(stops[i].lat, stops[i].lon, lat, lon) <= PLACE_M;
}
// The board changes the stop by itself. The stop it started from is kept for three minutes, also when
// the position wanders over several places, and is forgotten once it is back there.
void leave(int was, int to) {
  if (to >= 0 && to == leftStop) leftStop = -1;
  else if (leftStop < 0 || millis() - leftMs >= 180000UL) {
    leftStop = was;
    leftMs = millis();
  }
}
int placeStop(int from, double lat, double lon, int64_t epoch) {
  if (nearStop(from, lat, lon)) return from;
  if (from != curStop && nearStop(curStop, lat, lon)) return curStop;  // a stop was made since it came in
  // Several button stops at one place are directions of a finder: which one to go on with is not known,
  // so a button stop is only taken when it is the only one there.
  int own = -1, near = -1, hand = -1, hands = 0, was = curStop;
  double best = PLACE_M;
  // Back within three minutes was no walk but a jump of the GPS: the very stop it left goes on, also
  // when that is one direction of a finder.
  if (leftStop >= 0 && leftStop != curStop && millis() - leftMs < 180000UL && (stops[leftStop].lat != 0 || stops[leftStop].lon != 0) &&
      nearStop(leftStop, lat, lon))
    own = leftStop;
  for (int i = 0; own < 0 && i <= lastStop; i++) {
    const Stop& o = stops[i];
    if ((o.lat == 0 && o.lon == 0) || (epoch && o.epoch && epoch - o.epoch > PLACE_AGE_MS)) continue;
    double d = mst::distM(o.lat, o.lon, lat, lon);
    if (d > PLACE_M) continue;
    if (byHand(o)) {
      hand = i;
      hands++;
    } else if (d <= best) {
      best = d;
      near = i;
    }
  }
  if (near >= 0) own = near;
  if (own < 0 && hands == 1) own = hand;
  if (own >= 0) {
    curStop = own;
    anchorLat = stops[own].lat;
    anchorLon = stops[own].lon;
    haveAnchor = true;
    leave(was, own);
    placeNew = 2;
    return own;
  }
  if (lastStop >= MAX_STOPS - 21) return -1;
  int from0 = leftStop;  // newStop() forgets it
  newStop(String("auto ") + (lastStop + 1), epoch, lat, lon);
  leftStop = from0;
  leave(was, -1);
  placeNew = 1;
  return curStop;
}
// The message was counted for the stop of the moment it came in: move those counts along with it.
void moveToStop(Pend& q, int to) {
  Stop& o = stops[q.stop];
  Stop& s = stops[to];
  q.stop = to;
  if (q.bot) {
    if (o.botFirst) o.botFirst--;
    if (o.botRssiMax == q.rssi) o.botRssiMax = q.wasMax;
    if (o.botSnrMax == q.snr) o.botSnrMax = q.wasSnr;
    s.botFirst++;
    if (q.rssi > s.botRssiMax) s.botRssiMax = q.rssi;
    if (q.snr > s.botSnrMax) s.botSnrMax = q.snr;
    return;
  }
  if (o.spamFirst) {
    o.spamFirst--;
    o.rssiSumFirst -= q.rssi;
  }
  if (o.spamAll) o.spamAll--;
  if (o.spamAimed) o.spamAimed--;
  if (o.rssiMax == q.rssi) o.rssiMax = q.wasMax;
  if (o.snrMax == q.snr) o.snrMax = q.wasSnr;
  if (o.minHops == q.hops) o.minHops = q.wasHops;
  s.spamFirst++;
  s.spamAll++;
  s.spamAimed++;
  s.rssiSumFirst += q.rssi;
  if (q.rssi > s.rssiMax) s.rssiMax = q.rssi;
  if (q.snr > s.snrMax) s.snrMax = q.snr;
  if (q.hops < s.minHops) s.minHops = q.hops;
}

// The stop a direct message counts for, and how good the GPS was when it came in.
void logPlace(int64_t epoch, int stop, float hdop, int sats) {
  logLine(String("# PLACE,") + fmtEpoch(epoch) + "," + stop + "," + String(hdop, 1) + "," + sats + "\n");
}
void pendFinish(Pend& q) {
  // The path decides first: no other message came in through its last hop. The frequency offset then
  // overrules it both ways: the sender's own radio counts, and a radio far beside it does not.
  int rj = radioId.judge(millis(), q.foff);
  bool rad = (rj > 0 || q.alone) && q.contra < 2;  // alone: its offset was judged when it came in
  bool other = rj < 0 && !q.contra;
  bool ok = rad || (!q.contra && !q.alone && !other);
  bool conf = rad || (ok && q.ext && !q.relay);  // or a repeater's copy of it followed
  bool room = true;
  if (ok && q.hasPos) {
    int to = placeStop(q.stop, q.lat, q.lon, q.epoch);
    room = to >= 0;
    if (room && to != q.stop) moveToStop(q, to);
  }
  if (ok || other) radioId.learn(q.ms, q.foff, q.hop, !q.alone, q.rssi);
  Stop& st = stops[q.stop];
  if (ok) {
    if (q.bot) {
      st.botDirect++;
      if (q.rssi > st.botRssiMaxDirect) st.botRssiMaxDirect = q.rssi;
    } else {
      if (!conf) {  // spam_probable: how many of the direct ones had no repeater copy to confirm them
        st.spamProb++;
        if (q.rssi > st.rssiMaxProb) st.rssiMaxProb = q.rssi;
      }
      st.spamDirect++;
      st.rssiSumDirect += q.rssi;
      if (q.rssi > st.rssiMaxDirect) st.rssiMaxDirect = q.rssi;
      if (q.snr > st.snrMaxDirect) st.snrMaxDirect = q.snr;
    }
    noteDirect(q.rssi, q.bot);
    levelAdd(room ? q.stop : -1, q.rssi);
    hitAdd(q.hop, q.stop, q.rssi, q.bot, conf, q.ms, rad, q.foff);
    stopsDirty = true;
    char keyHex[25];
    hexOf(q.key, 12, keyHex);
    String d = String("# DIRECT,") + fmtEpoch(q.epoch) + "," + keyHex + "," + q.rssi + "," + String(q.snr, 1) + ",";
    if (q.hasPos) d += String(q.lat, 6) + "," + String(q.lon, 6);
    else d += ",";
    d += conf ? ",1" : ",0";
    if (rad) d += ",R";  // recognised by the sender's frequency offset
    logLine(d + "\n");
    logPlace(q.epoch, q.stop, q.hdop, q.sats);
  } else if (other) logLine(String("# OTHER,") + fmtEpoch(q.epoch) + "," + q.rssi + "," + q.foff + "\n");  // another radio than the sender
  if (q.hasPos) addPointAt(q.lat, q.lon, q.ms, q.rssi, ok, q.bot, q.hop, true);
  if (live) {
    String r = String("#RD ") + fmtEpoch(q.epoch) + "," + q.rssi + "," + String(q.snr, 1) + "," + (q.bot ? 1 : 0) + "," + (ok ? 1 : 0) + "," + q.hops + ",";
    if (q.hasPos) r += String(q.lat, 6) + "," + String(q.lon, 6);
    else r += ",";
    if (ok && !rad) {  // which last hop the direct reading rests on, so a later "#UD" can take it back
      char hx[4];
      hexOf(&q.hop, 1, hx);
      r += String(",") + hx;
    }
    liveOut(r + "\n");
  }
  q.used = false;
}
void pendTick() {
  for (int i = 0; i < PEND_N; i++)
    if (pend[i].used && millis() - pend[i].ms > PEND_MS) pendFinish(pend[i]);
}

void blinkLed(uint32_t ms) {
  digitalWrite(LED_GRN, LED_ON);
  ledOffAt = millis() + ms;
}

uint8_t lastHopOf(const Parsed& p) { return p.hops ? p.path[(p.hops - 1) * p.hashSize] : 0; }


// ---------------- antenna warning and flood proposal (mst_watch.h) ----------------
mst::AntWatch antW;
mst::FloodWatch floodW;
uint32_t antFlashAt = 0;
// Floods that the settings do not cover yet. Returns how many.
int floodNew(mst::FloodSug* out, int max) {
  mst::FloodSug g[4];
  int n = floodW.suggest(millis(), g, 4), k = 0;
  for (int i = 0; i < n && k < max; i++) {
    bool covered = nSpamLens == 0 || isSpamLen(g[i].len);
    for (int j = 0; j < g[i].nch && covered; j++)
      if (!isSpamChan(g[i].ch[j])) covered = false;
    if (!covered) out[k++] = g[i];
  }
  return k;
}
void antTick() {
  antW.tick(millis());
  if (antW.changed) {
    antW.changed = false;
    logLine(String("# ANTENNA,") + fmtEpoch(nowEpochMs()) + "," + (antW.state == 1 ? "drop" : antW.state == 2 ? "silent" : "ok") + "," + antW.before + "," + antW.after + "\n");
    antFlashAt = 0;
    
#ifdef BOARD_WIO_L1
    if (antW.state && (cfg.logAll & 2)) tone(BUZZER_PIN, 400, 600);
#endif
  }
  if (antW.state && millis() - antFlashAt > 20000UL && !(flashUntil && millis() < flashUntil)) {
    antFlashAt = millis();
    snprintf(flashMsg, sizeof(flashMsg), tr("CHECK ANTENNA"));
    flashUntil = millis() + 3000;
  }
}

// foff: how far the sending radio is off this board's frequency, in Hz
void handlePacket(uint8_t* buf, int len, int16_t rssi, float snr, int32_t foff) {
  pktTotal++;
  Parsed p;
  if (!parsePacket(buf, len, p)) {
    pktBad++;
    antW.note(millis(), rssi, false);
    return;
  }

  bool grp = (p.ptype == 5) && p.payloadLen >= 3;
  uint8_t chan = grp ? p.payload[0] : 0;
  int ctLen = grp ? p.payloadLen - 3 : 0;
  bool spam = grp && isSpamChan(chan) && isSpamLen(ctLen);
  bool byHashRule = false;
  if (!spam && grp && cfg.hs && p.hops > 0 && p.hashSize == cfg.hs) {
    spam = true;
    byHashRule = true;
  }

  String sender, text;
  bool bot = false;
  bool readable = false;
  if (grp && chan == PUBLIC_CHAN) readable = decodeChannel(aesPublic, p.payload + 3, ctLen, sender, text);
  if (!readable && grp && hasExtraKey && chan == extraChan) readable = decodeChannel(aesExtra, p.payload + 3, ctLen, sender, text);
  if (readable) {
    bot = isBotName(sender) || hasKeyword(text);
    if (bot) spam = false;
    else if (byHashRule) spam = false;
  }

  antW.note(millis(), rssi, spam || bot);

  uint8_t key[12] = {0};
  key[0] = p.ptype;
  int kn = p.payloadLen < 11 ? p.payloadLen : 11;
  memcpy(key + 1, p.payload, kn);
  bool isNew;
  int si = lookupSeen(key, isNew);
  bootFlush();
  uint32_t kid = keyId(key);
  int kp = p.hops > 1 && p.hashSize == 1 ? pairKnownAt(p.path, p.hops) : -1;
  if (isNew && p.hops > 1 && p.hashSize == 1) pairNote(p.path, p.hops);
  if (isNew && p.hops > 0 && p.pathBytes > 0) {  // after pairNote: the message itself is counted once
    floodW.pairSeen = pairGet;
    floodW.note(millis(), p.path, p.hops, p.hashSize);
    if (grp && !bot) floodW.feed(millis(), chan, (uint16_t)ctLen, p.path, p.hops, p.hashSize);
  }
  Seen& s = seen[si];
  s.copies++;
  if (p.hops < s.minHops) s.minHops = p.hops;
  int pb = p.pathBytes < 32 ? p.pathBytes : 32;
  if (isNew) {
    s.firstRssi = rssi;
    memcpy(s.firstPath, p.path, pb);
    s.firstPathLen = pb;
    s.firstHashSize = p.hashSize;
  } else if (p.hashSize == s.firstHashSize && p.pathBytes > s.firstPathLen && s.firstPathLen <= pb &&
             memcmp(p.path, s.firstPath, s.firstPathLen) == 0) {
    for (int h = s.firstPathLen; h + p.hashSize <= pb; h += p.hashSize)
      relayHash[p.path[h]] = true;
  }
  if (!isNew)
    for (int i = 0; i < PEND_N; i++) {
      Pend& q = pend[i];
      if (!q.used || q.si != si || memcmp(q.key, key, 12) != 0 || p.hashSize != s.firstHashSize) continue;
      int fl = s.firstPathLen, hsz = p.hashSize;
      if (p.pathBytes > fl && pb > fl && memcmp(p.path, s.firstPath, fl) == 0) {
        if (!q.contra) nearHop[p.path[fl]] = true;  // this repeater hears the sender too
        if (p.pathBytes == fl + hsz) q.ext = true;
      }
      else if (fl >= hsz && p.pathBytes >= fl && pb >= fl && memcmp(p.path, s.firstPath, fl - hsz) == 0 &&
               memcmp(p.path + fl - hsz, s.firstPath + fl - hsz, hsz) != 0) {
        // another repeater's copy shares the path up to our last hop: that last hop is a repeater too
        q.contra = 2;
        relayHash[s.firstPath[fl - hsz]] = true;
        hopSeen[s.firstPath[fl - hsz]].hardMs = millis() | 1;
        demoteHop(s.firstPath[fl - hsz]);
      }
    }
  if (p.hops > 0 && !spam && !bot) {
    uint8_t lh = p.path[(p.hops - 1) * p.hashSize];
    if (legitSeenIdx[lh] != si && legitCount[lh] < 255) {
      legitCount[lh]++;
      legitSeenIdx[lh] = si;
    }
  }
  bool direct = false;  // settled now
  bool cand = false;    // looks direct, waits for a repeater's copy to confirm it
  bool alone = false;   // only its frequency offset says that it is the sender's own
  bool aimed = (spam || bot) && aimOk(ctLen, bot);
  auto noteHop = [&]() {
    if (p.hops > 0) {
      uint8_t nb = p.path[(p.hops - 1) * p.hashSize];
      if (cand) hopSoft(nb, kid);
      else if (!hopHasSoft(nb, kid)) {
        // a tracked message that comes in first can still be the sender's own with a made-up last hop
        if (!isNew || (!spam && !bot) || radioId.judge(millis(), foff) < 0) repId.note(millis(), nb, foff);
        hopSeen[nb].hardMs = millis() | 1;
        demoteHop(nb);
      }
    }
  };
  if (!isNew) noteHop();
  if (isNew) {
    if (p.hops == 0) {
      direct = true;
      if (spam || bot) {
        if (!aimed && radioId.judge(millis(), foff) == 1) aimed = true;
        direct = aimed;
        if (direct) radioId.learn(millis(), foff, (uint8_t)kid, true, rssi);
      }
    }
    else {
      uint8_t lastHop = p.path[(p.hops - 1) * p.hashSize];
      bool unk = millis() > DIRECT_WARMUP_MS && !relayHash[lastHop] && !ignoreHash[lastHop] && legitCount[lastHop] < 2;
      if (spam || bot) {
        int says = repId.says(millis(), lastHop, foff);  // 1 = it sounds like the repeater of that name
        cand = millis() > DIRECT_WARMUP_MS && says != 1 && p.hops <= DIRECT_MAX_HOPS && kp < 0 && !hopIsRep(lastHop, kid) && !ignoreHash[lastHop] && aimed && p.pathBytes <= 32;
        // The sender's own radio, although a made-up hop looks like a repeater or the message is of
        // another kind than the one followed (a bot post from the same radio, for example).
        if (!cand && p.pathBytes <= 32 && radioId.alone(millis(), foff, lastHop, rssi, says, hopIsRep(lastHop, kid))) {
          cand = alone = aimed = true;
          radioId.noteAlone(millis(), lastHop);
        }
      } else direct = unk;
    }
    noteHop();
    if (cand) {
      int qi = -1;
      for (int i = 0; i < PEND_N; i++)
        if (!pend[i].used) { qi = i; break; }
      if (qi < 0) {
        qi = 0;
        for (int i = 1; i < PEND_N; i++)
          if (millis() - pend[i].ms > millis() - pend[qi].ms) qi = i;
        pendFinish(pend[qi]);
      }
      Pend& q = pend[qi];
      memset(&q, 0, sizeof(q));
      q.used = true;
      q.alone = alone;
      q.foff = foff;
      q.bot = bot;
      q.si = (uint8_t)si;
      q.stop = (uint8_t)curStop;
      q.hop = lastHopOf(p);
      q.relay = relayHash[q.hop] || legitCount[q.hop] >= 2;
      q.hops = p.hops;
      memcpy(q.key, key, 12);
      q.ms = millis();
      q.epoch = nowEpochMs();
      q.rssi = rssi;
      q.snr = snr;
      q.wasMax = bot ? stops[curStop].botRssiMax : stops[curStop].rssiMax;
      q.wasSnr = bot ? stops[curStop].botSnrMax : stops[curStop].snrMax;
      q.wasHops = stops[curStop].minHops;
      q.hasPos = gpsGood();
      q.lat = gps.lat;
      q.lon = gps.lon;
      q.hdop = gpsFresh() ? gps.hdop : 99;
      q.sats = (uint8_t)gps.sats;
    }
  }
  if (isNew && readable) addTimeSample(decTs);
  if (isNew && p.ptype == 4 && p.payloadLen >= 36)
    addTimeSample((uint32_t)p.payload[32] | ((uint32_t)p.payload[33] << 8) | ((uint32_t)p.payload[34] << 16) |
                  ((uint32_t)p.payload[35] << 24));

  if ((cfg.logAll & 1) || spam || bot || monitor) {
    String line;
    line.reserve(260);
    char hx[8];
    line += fmtEpoch(nowEpochMs());
    line += ',';
    line += millis();
    line += ',';
    line += curStop;
    line += ',';
    line += bandMhz;
    line += ',';
    // Signal strength (and position) is recorded for tracked messages only, so the log
    // cannot be used to map repeaters or ordinary users.
    if (spam || bot) line += rssi;
    line += ',';
    if (spam || bot) line += String(snr, 1);
    line += ',';
    line += len;
    line += ',';
    line += p.route;
    line += ',';
    line += p.ptype;
    line += ',';
    line += p.hashSize;
    line += ',';
    line += p.hops;
    line += ',';
    for (int h = 0; h < p.hops && h < 24; h++) {
      hexOf(p.path + h * p.hashSize, p.hashSize, hx);
      if (h) line += '.';
      line += hx;
    }
    line += ',';
    if (p.route == 0 || p.route == 3) {
      char t[6];
      snprintf(t, sizeof(t), "%04X", p.t1);
      line += t;
    }
    line += ',';
    if (grp) {
      hexOf(&chan, 1, hx);
      line += hx;
    }
    line += ',';
    line += ctLen;
    line += ',';
    line += spam ? 1 : 0;
    line += ',';
    line += isNew ? 1 : 0;
    line += ',';
    line += s.copies;
    line += ',';
    char keyHex[25];
    hexOf(key, 12, keyHex);
    line += keyHex;
    line += ',';
    line += csvName(sender);
    line += ',';
    line += bot ? 1 : 0;
    line += ',';
    line += direct ? 1 : cand ? 2 : 0;  // 2 = waits for confirmation, see the "# DIRECT" lines
    line += ',';
    if ((spam || bot) && gpsGood()) {
      line += String(gps.lat, 6);
      line += ',';
      line += String(gps.lon, 6);
    } else {
      line += ',';
    }
    // tracked messages only, like the signal strength
    line += ',';
    if (spam || bot) line += foff;
    line += '\n';
    if ((cfg.logAll & 1) || spam || bot) logLine(line);
    if (monitor) usbPrint(String("#PKT ") + line);
  }
  if (live && isNew && (spam || bot) && !cand && aimed) {
    String r;
    r.reserve(90);
    r += "#RD ";
    r += fmtEpoch(nowEpochMs());
    r += ',';
    r += rssi;
    r += ',';
    r += String(snr, 1);
    r += ',';
    r += bot ? 1 : 0;
    r += ',';
    r += direct ? 1 : 0;
    r += ',';
    r += p.hops;
    r += ',';
    if (gpsGood()) {
      r += String(gps.lat, 6);
      r += ',';
      r += String(gps.lon, 6);
    } else {
      r += ',';
    }
    r += '\n';
    liveOut(r);
  }

  // no made-up hops: settled now, so the stop is made before the message is counted
  bool room = !(isNew && direct && (spam || bot) && gpsGood()) || placeStop(curStop, gps.lat, gps.lon, nowEpochMs()) >= 0;
  if (isNew && direct && (spam || bot)) logPlace(nowEpochMs(), curStop, gpsFresh() ? gps.hdop : 99, gps.sats);
  Stop& st = stops[curStop];
  if (bot) {
    if (isNew) {
      botTotal++;
      st.botFirst++;
      if (rssi > st.botRssiMax) st.botRssiMax = rssi;
      if (snr > st.botSnrMax) st.botSnrMax = snr;
      lastBotRssi = rssi;
      lastBotMs = millis();
      String nm = csvName(sender);
      strncpy(lastBotName, nm.c_str(), sizeof(lastBotName) - 1);
      if (direct) {
        st.botDirect++;
        if (rssi > st.botRssiMaxDirect) st.botRssiMaxDirect = rssi;
        noteDirect(rssi, true);
        levelAdd(room ? curStop : -1, rssi);
      }
      if (!cand && aimed) addPoint(rssi, direct, true);
      stopsDirty = true;
    }
    blinkLed(1500);
  }

  if (spam) {
    spamAllTotal++;
    st.spamAll++;
    if (isNew) {
      spamFirstTotal++;
      st.spamFirst++;
      if (aimed) {
        // "of n": leave out messages that entered the mesh somewhere else (they can never be direct here)
        uint8_t in = p.hops ? p.path[(kp >= 0 ? kp : p.hops - 1) * p.hashSize] : 0;
        if (cand || direct || p.hashSize != 1 || !nearAny() || nearHop[in]) st.spamAimed++;
      }
      st.rssiSumFirst += rssi;
      if (rssi > st.rssiMax) st.rssiMax = rssi;
      if (snr > st.snrMax) st.snrMax = snr;
      if (p.hops < st.minHops) st.minHops = p.hops;
      lastRssi = rssi;
      lastSnr = snr;
      lastHops = p.hops;
      lastSpamMs = millis();
      if (direct) {
        st.spamDirect++;
        st.rssiSumDirect += rssi;
        if (rssi > st.rssiMaxDirect) st.rssiMaxDirect = rssi;
        if (snr > st.snrMaxDirect) st.snrMaxDirect = snr;
        noteDirect(rssi, false);
        levelAdd(room ? curStop : -1, rssi);
      }
      if (p.hops > 0) {
        static bool once[256];
        memset(once, 0, sizeof(once));
        for (int h = 0; h < p.hops; h++) {
          uint8_t b = p.path[h * p.hashSize];
          if (!once[b] && hopSpam[b] < 65535) hopSpam[b]++;
          once[b] = true;
        }
        uint8_t lh = p.path[(p.hops - 1) * p.hashSize];
        if (hopSpamLast[lh] < 65535) hopSpamLast[lh]++;
        hopPkts++;
      }
      if (!cand && aimed) addPoint(rssi, direct, false);
    }
    stopsDirty = true;
    blinkLed(150);
  }
}

// ---------------- Battery ----------------
void readBattery() {
#ifdef BOARD_WIO_L1
  analogReference(AR_INTERNAL);  // 3.6 V full scale
  analogReadResolution(12);
  pinMode(BAT_CTL, OUTPUT);
  digitalWrite(BAT_CTL, HIGH);
  delay(10);
  uint32_t a = analogRead(BAT_ADC);
  uint32_t mv = (uint32_t)((float)a * (3600.0f / 4096.0f) * 2.0f);
#else
  analogReference(AR_INTERNAL_3_0);
  analogReadResolution(12);
  pinMode(BAT_CTL, OUTPUT);
  digitalWrite(BAT_CTL, HIGH);
  delay(10);
  uint32_t a = analogRead(BAT_ADC);
  digitalWrite(BAT_CTL, LOW);
  uint32_t mv = (uint32_t)((float)a * (3000.0f / 4096.0f) * 4.9f);
#endif
  if (mv < 2500 || mv > 5000) { batMv = 0; batPct = 0; return; }
  batMv = mv;
  static const uint16_t V[] = {3300, 3500, 3600, 3700, 3800, 4000, 4200};
  static const uint8_t P[] = {0, 8, 18, 35, 55, 80, 100};
  if (mv >= 4200) { batPct = 100; return; }
  if (mv <= 3300) { batPct = 0; return; }
  for (int i = 1; i < 7; i++)
    if (mv <= V[i]) { batPct = P[i - 1] + (uint32_t)(mv - V[i - 1]) * (P[i] - P[i - 1]) / (V[i] - V[i - 1]); return; }
}

// ---------------- GPS ----------------
// The GPS is listened to on both candidate pins at once (two receive-only serial ports), so it does
// not matter which of the two the module talks on. Nothing is ever sent to the GPS.
void pollGps() {
  int budget = 600;
  if (!gpsUseB) {
    while (Serial1.available() && budget--) { mst::nmeaFeed(gps, (char)Serial1.read(), millis()); gpsBytesA++; }
    while (Serial2.available() && budget--) { mst::nmeaFeed(gpsAlt, (char)Serial2.read(), millis()); gpsBytesB++; }
    if (gps.sentences == 0 && gpsAlt.sentences >= 3) {
      gps = gpsAlt;
      gpsUseB = true;
    }
  } else {
    while (Serial2.available() && budget--) { mst::nmeaFeed(gps, (char)Serial2.read(), millis()); gpsBytesB++; }
    while (Serial1.available() && budget--) { Serial1.read(); gpsBytesA++; }
  }
}

// Bytes arrive but none of them form a valid sentence: the module probably talks at another speed.
void gpsBaudProbe() {
  static uint32_t at = 0, lastBytes = 0;
  static uint8_t idx = 0;
  if (gps.sentences || gpsAlt.sentences) return;
  if (millis() - at < 6000UL) return;
  at = millis();
  uint32_t b = gpsBytesA + gpsBytesB;
  bool traffic = b - lastBytes >= 30;
  lastBytes = b;
  if (!traffic) return;
#ifdef NRF_UARTE0
  static const uint32_t rates[3] = {9600, 115200, 38400};
  static const uint32_t regs[3] = {UARTE_BAUDRATE_BAUDRATE_Baud9600, UARTE_BAUDRATE_BAUDRATE_Baud115200, UARTE_BAUDRATE_BAUDRATE_Baud38400};
  idx = (idx + 1) % 3;
  gpsBaud = rates[idx];
  NRF_UARTE0->BAUDRATE = regs[idx];
  NRF_UARTE1->BAUDRATE = regs[idx];
#endif
}

void gpsTick() {
  pollGps();
  gpsBaudProbe();
  gpsTimeTick();
  if (gpsGood()) {
    Stop& s = stops[curStop];
    if (s.lat == 0 && s.lon == 0) {  // the stop was made before the GPS had a fix
      s.lat = (float)gps.lat;
      s.lon = (float)gps.lon;
      stopsDirty = true;
    }
    if (!haveAnchor) {
      anchorLat = gps.lat;
      anchorLon = gps.lon;
      haveAnchor = true;
    }
    if (cfg.autoM >= 20 && lastStop < MAX_STOPS - 21 && radioOk && mst::distM(anchorLat, anchorLon, gps.lat, gps.lon) >= cfg.autoM) {
      newStop(String("auto ") + (lastStop + 1), 0);
      snprintf(flashMsg, sizeof(flashMsg), tr("AUTO STOP %d"), curStop);
      flashUntil = millis() + 1200;
    }
  }
}

int solAll = 0, solDirect = 0, tgtCount = 0, tgtActive = 0;  // targets: groups of direct readings in different places  // readings in the compass window: all, direct
void navCompute() {
  uint32_t now = millis(), win = (uint32_t)(cfg.winMin ? cfg.winMin : 30) * 60000UL;
  int n = 0, nd = 0;
  for (int i = 0; i < nPts; i++)
    if (now - pts[i].ms < win) {
      selPts[n++] = pts[i];
      if (pts[i].flags & 1) nd++;
    }
  // The arrow and the best spot come from direct readings only. A relayed reading measures the
  // repeater that passed the message on, so an arrow drawn from those points at a repeater.
  solAll = n;
  solDirect = nd;
  int k = 0;
  for (int i = 0; i < n; i++)
    if (selPts[i].flags & 1) selPts[k++] = selPts[i];
  n = mst::pickTarget(selPts, k, gpsFresh(), gps.lat, gps.lon, tgtCount, tgtActive);
  sol = mst::solve(selPts, n, gpsFresh(), gps.lat, gps.lon);
  // tell a listening phone when the point to try next moves (and again every 30 s)
  static double nxLat = 0, nxLon = 0;
  static int nxKind = -1, nxTgt = -1;
  static uint32_t nxAt = 0;
  if (live && sol.hasPos && (sol.nextKind != nxKind || tgtActive * 16 + tgtCount != nxTgt || mst::distM(nxLat, nxLon, sol.nextLat, sol.nextLon) > 10 || now - nxAt > 30000UL)) {
    nxLat = sol.nextLat;
    nxLon = sol.nextLon;
    nxKind = sol.nextKind;
    nxTgt = tgtActive * 16 + tgtCount;
    nxAt = now;
    liveOut(String("#NX ") + String(sol.nextLat, 6) + "," + String(sol.nextLon, 6) + "," + sol.nextKind + "," + (int)lroundf(sol.bestV) + "," + sol.n + "," +
            String(sol.bestLat, 6) + "," + String(sol.bestLon, 6) + "," + tgtActive + "," + tgtCount + "\n");
  }
}

// ---------------- Screen ----------------
#define C_BLACK 0x0000
#define C_WHITE 0xFFFF
#define C_GREY 0x8410
#define C_DGREY 0x4208
#define C_RED 0xF800
#define C_GREEN 0x07E0
#define C_YELLOW 0xFFE0
#define C_ORANGE 0xFD20
#define C_CYAN 0x07FF
#define ROW(i) (3 + (i) * 19)

void T(int x, int y, const char* s, uint16_t c, uint8_t sz) {
  for (const char* p = s; *p; p++)
    if ((uint8_t)*p >= 0x80) {  // letters with accents are drawn one by one
#ifdef BOARD_WIO_L1
      mstPrint(oled, Scr::k(x), Scr::k(y), s, c ? 1 : 0, sz >= 7 ? 3 : sz == 5 ? 2 : 1);
#else
      mstPrint(cv, x, y, s, c, sz);
#endif
      return;
    }
  cv.setTextSize(sz);
  cv.setTextColor(c);
  cv.setCursor(x, y);
  cv.print(s);
}
void L(int row, const char* s, uint16_t c) { T(0, ROW(row), s, c, 2); }

// Daylight colours: the screen is drawn as always and recoloured on its way to the display.
static inline uint16_t dayColour(uint16_t c) {
  switch (c) {
    case C_BLACK: return 0xFFFF;
    case C_WHITE: return 0x0000;
    case C_GREY: return 0x4208;
    case C_DGREY: return 0xC618;   // header bar: light grey under black text
    case C_GREEN: return 0x0320;   // dark green
    case C_YELLOW: return 0x8200;  // brown
    case C_ORANGE: return 0xC9E0;  // dark orange
    case C_CYAN: return 0x01F4;    // dark blue
    case C_RED: return 0xB000;     // dark red
  }
  return (uint16_t)~c;
}
void pushScreen() {
  // sent in strips, reading the GPS in between so its small receive buffer does not overflow
#ifdef BOARD_WIO_L1
  pollGps();
  oled.display();
  pollGps();
#else
  uint16_t* b = cv.getBuffer();
  static uint16_t strip[240 * 15];
  bool day = cfg.logAll & 4;  // daylight colours: dark on white, easier to read in the sun
  for (int y = 0; y < 135; y += 15) {
    if (day) {
      const uint16_t* q = b + y * 240;
      for (int i = 0; i < 240 * 15; i++) strip[i] = dayColour(q[i]);
      tft.drawRGBBitmap(0, y, strip, 240, 15);
    } else tft.drawRGBBitmap(0, y, b + y * 240, 240, 15);
    pollGps();
  }
#endif
}

const char* dirName8(int b) {
  static const char* D[] = {"N", "NE", "E", "SE", "S", "SW", "W", "NW"};
  return tr(D[((b % 360 + 360) % 360 * 2 + 45) / 90 % 8]);
}

void header(const char* title) {
  char l[24];
  cv.fillRect(0, 0, 240, 19, C_DGREY);
  T(2, 2, title, C_WHITE, 2);
  // right side: GPS state and battery
  uint16_t gc = gpsGood() ? C_GREEN : gpsFresh() ? C_YELLOW : gpsAlive() ? C_ORANGE : C_RED;
#ifdef BOARD_WIO_L1
  // one colour: full dot = good fix, ring = fix, small dot = GPS talking but no fix, x = no GPS data
  if (gpsGood()) oled.fillCircle(98, 4, 3, 1);
  else if (gpsFresh()) oled.drawCircle(98, 4, 3, 1);
  else if (gpsAlive()) oled.fillCircle(98, 4, 1, 1);
  else { oled.drawLine(96, 2, 100, 6, 1); oled.drawLine(96, 6, 100, 2, 1); }
  (void)gc;
#else
  cv.fillCircle(176, 9, 5, gc);
#endif
  if (batMv) snprintf(l, sizeof(l), "%3d%%", batPct);
  else snprintf(l, sizeof(l), " usb");
#ifdef BOARD_WIO_L1
  oled.setTextSize(1);
  oled.setTextColor(1);
  oled.setCursor(104, 1);
  oled.print(l);
#else
  T(190, 2, l, batMv && batPct < 15 ? C_RED : C_WHITE, 2);
#endif
}

void drawBig(bool dirNow) {
  char l[32];
  header(tr("SIGNAL 2/8"));
  if (!dirNow && !lastSpamMs) {
    L(3, tr("waiting for spam..."), C_GREY);
    return;
  }
  int16_t v = dirNow ? lastDirRssi : lastRssi;
  uint32_t ago = (millis() - (dirNow ? lastDirMs : lastSpamMs)) / 1000;
  if (dirNow) snprintf(l, sizeof(l), tr("DIRECT %s %lus"), lastDirBot ? "BOT" : "SPAM", (unsigned long)ago);
  else snprintf(l, sizeof(l), tr("relayed h%u %lus"), lastHops, (unsigned long)ago);
  L(1, l, dirNow ? C_GREEN : C_YELLOW);
  snprintf(l, sizeof(l), "%d", v);
  T(0, 46, l, dirNow ? C_GREEN : C_WHITE, 7);
  T(172, 46, "dBm", C_GREY, 2);
  if (dirNow) {
    int ax = 212, ay = 86;
    int trend = stopTrend();
    if (trend > 0) cv.fillTriangle(ax, ay - 22, ax - 18, ay + 8, ax + 18, ay + 8, C_GREEN);
    else if (trend < 0) cv.fillTriangle(ax, ay + 14, ax - 18, ay - 16, ax + 18, ay - 16, C_RED);
    else cv.fillRect(ax - 16, ay - 4, 32, 8, C_GREY);
    const mst::Levels& lv = stopLv[curStop];
    if (lv.n) snprintf(l, sizeof(l), tr("S%d mid %d n%d/%d"), curStop, lv.mid(), lv.n, MST_ENOUGH);
    else snprintf(l, sizeof(l), tr("S%d best before %d"), curStop, dirBest);
  } else {
    snprintf(l, sizeof(l), tr("direct: none yet S%d"), curStop);
  }
  L(6, l, C_WHITE);
}

// This stop against the one before it: two places, or two directions of a direction finder.
void drawCompare() {
  header(tr("COMPARE 3/8"));
  mst::CompareText t;
  compareNow(t);
  if (t.dirs) {
    L(1, t.l[0], t.clear ? C_GREEN : C_YELLOW);
    for (int i = 1; i < 5; i++) L(i + 1, t.l[i], strchr(t.l[i], '<') ? C_CYAN : C_WHITE);
    L(6, t.l[5], C_GREY);
    return;
  }
  L(1, t.l[0], stopLv[curStop].n >= MST_ENOUGH ? C_GREEN : C_YELLOW);
  L(2, t.l[1], C_WHITE);
  L(3, t.l[2], t.clear > 0 ? C_GREEN : t.clear < 0 ? C_ORANGE : C_GREY);
  L(4, t.l[3], C_CYAN);
  L(5, t.l[4], C_GREY);
  L(6, t.l[5], C_GREY);
}

void drawCompass() {
  char l[32];
  int crs = gpsCourse();
  bool rel = crs >= 0;
  header(rel ? tr("UP=AHEAD 4/8") : tr("UP=NORTH 4/8"));
  const int cx = 60, cy = 77, r = 54;
  cv.drawCircle(cx, cy, r, C_GREY);
  cv.drawCircle(cx, cy, r - 1, C_GREY);
  int base = rel ? crs : 0;
  {
    float a = (0 - base) * DEG_TO_RAD;
    T(cx + (int)(sinf(a) * (r - 9)) - 5, cy - (int)(cosf(a) * (r - 9)) - 7, "N", C_RED, 2);
  }
  const int tx0 = 124;
  if (sol.hasBrg) {
    float a = (sol.brg - base) * DEG_TO_RAD;
    uint16_t col = sol.q >= 3 ? C_GREEN : sol.q == 2 ? C_ORANGE : C_GREY;
    int tx = cx + (int)(sinf(a) * (r - 12)), ty = cy - (int)(cosf(a) * (r - 12));
    int bx = cx - (int)(sinf(a) * 24), by = cy + (int)(cosf(a) * 24);
    for (int d = -1; d <= 1; d++) {
      cv.drawLine(bx + d, by, tx + d, ty, col);
      cv.drawLine(bx, by + d, tx, ty + d, col);
    }
    float a1 = a + 2.6f, a2 = a - 2.6f;
    cv.fillTriangle(tx + (int)(sinf(a) * 8), ty - (int)(cosf(a) * 8), tx + (int)(sinf(a1) * 18), ty - (int)(cosf(a1) * 18),
                    tx + (int)(sinf(a2) * 18), ty - (int)(cosf(a2) * 18), col);
    snprintf(l, sizeof(l), "%d %s", (int)(sol.brg + 0.5f), dirName8((int)(sol.brg + 0.5f)));
    T(tx0, ROW(1), l, col, 2);
    snprintf(l, sizeof(l), "+-%d %s", (int)(sol.err + 0.5f), sol.q >= 3 ? tr("good") : sol.q == 2 ? tr("fair") : tr("weak"));
    T(tx0, ROW(2), l, C_WHITE, 2);
  } else {
    cv.fillCircle(cx, cy, 4, C_GREY);
    if (!gpsAlive()) T(tx0, ROW(1), tr("no GPS"), C_RED, 2);
    else if (!gpsFresh()) T(tx0, ROW(1), tr("no fix"), C_ORANGE, 2);
    else if (sol.n < 6) {
      snprintf(l, sizeof(l), tr("direct %d/6"), sol.n);
      T(tx0, ROW(1), l, C_WHITE, 2);
    } else T(tx0, ROW(1), tr("spread"), C_WHITE, 2);
    if (sol.n >= 6) T(tx0, ROW(2), tr("out more"), C_GREY, 2);
    else if (solAll > sol.n && sol.n == 0) {  // only relayed signal so far: no arrow on purpose
      T(tx0, ROW(2), tr("relayed"), C_ORANGE, 2);
      if (!aimVal()) T(tx0, ROW(3), tr("only:"), C_ORANGE, 2);
      T(tx0, ROW(4), tr("no arrow"), C_ORANGE, 2);
      T(tx0, ROW(5), tr("keep on"), C_GREY, 2);
    } else T(tx0, ROW(2), tr("keep on"), C_GREY, 2);
  }
  if (sol.hasBest) {
    float a = (sol.bestBrg - base) * DEG_TO_RAD;
    if (sol.bestDist > 25) cv.fillCircle(cx + (int)(sinf(a) * r), cy - (int)(cosf(a) * r), 6, C_CYAN);
    snprintf(l, sizeof(l), tr("best %d"), (int)lroundf(sol.bestV));
    T(tx0, ROW(4), l, C_CYAN, 2);
    if (sol.bestDist <= 25) snprintf(l, sizeof(l), tr("is here"));
    else snprintf(l, sizeof(l), "%ldm %s", (long)sol.bestDist, dirName8((int)sol.bestBrg));
    T(tx0, ROW(5), l, C_CYAN, 2);
  }
  if (aimVal()) {
    if (aimVal() == 1) snprintf(l, sizeof(l), tr("aim bot"));
    else if (aimVal() == 2) snprintf(l, sizeof(l), tr("aim spam"));
    else snprintf(l, sizeof(l), tr("aim %d"), aimVal());
    T(tx0, ROW(3), l, C_YELLOW, 2);
  }
  snprintf(l, sizeof(l), "n %d/%d", sol.n, solAll);
  T(tx0, ROW(6), l, C_GREY, 2);
}

// One instruction for the road: where to go next, worked out from the direct readings so far.
void drawGuide() {
  char l[32];
  if (tgtCount > 1) {  // several senders: which one the guide follows now
    snprintf(l, sizeof(l), tr("GUIDE 5/8 T%d/%d"), tgtActive > 9 ? 9 : tgtActive, tgtCount > 9 ? 9 : tgtCount);
    header(l);
  } else header(tr("GUIDE 5/8"));
  if (!gpsAlive() || !gpsFresh()) {
    L(1, gpsAlive() ? tr("waiting for GPS fix") : tr("no data from the GPS"), C_ORANGE);
    if (sol.hasPos) {
      L(3, tr("strongest spot:"), C_CYAN);
      snprintf(l, sizeof(l), "%.5f %.5f", sol.bestLat, sol.bestLon);
      L(4, l, C_WHITE);
    }
    return;
  }
  if (!sol.hasPos || !sol.hasNext) {
    L(1, tr("NO DIRECT SIGNAL YET"), C_ORANGE);
    L(3, solAll ? tr("only relayed copies") : tr("nothing heard yet"), C_WHITE);
    L(4, tr("here: keep moving"), C_WHITE);
    snprintf(l, sizeof(l), tr("heard %d  direct 0"), solAll);
    L(6, l, C_GREY);
    return;
  }
  bool here = sol.nextDist <= 40;
  bool fresh = lastDirMs && millis() - lastDirMs < 90000UL;
  if (here) L(1, sol.nextKind == 2 ? tr("AT THE POINT: wait") : tr("AT STRONGEST SPOT"), C_GREEN);
  else if (sol.nextKind == 2) L(1, fresh && stopTrend() > 0 ? tr("STRONGER: GO ON TO") : tr("GO TO NEXT POINT"), C_GREEN);
  else L(1, fresh && stopTrend() < 0 ? tr("WEAKER: GO BACK TO") : tr("GO TO STRONGEST"), C_CYAN);
  uint16_t col = sol.nextKind == 2 ? C_GREEN : C_CYAN;
  if (sol.nextDist < 9950) snprintf(l, sizeof(l), "%ldm", (long)(lroundf(sol.nextDist / 10) * 10));
  else snprintf(l, sizeof(l), "%ldkm", (long)lroundf(sol.nextDist / 1000));
  T(0, 44, here ? tr("HERE") : l, col, 7);
  // arrow: up = ahead when moving, else up = north
  int crs = gpsCourse();
  const int cx = 208, cy = 68, r = 24;
  cv.drawCircle(cx, cy, r, C_GREY);
  if (!here) {
    float a = (sol.nextBrg - (crs >= 0 ? crs : 0)) * DEG_TO_RAD;
    // a slim arrow: point on the rim, short barbs, and a tail through the centre
    int tx = cx + (int)(sinf(a) * (r - 3)), ty = cy - (int)(cosf(a) * (r - 3));
    int bx = cx - (int)(sinf(a) * (r - 6)), by = cy + (int)(cosf(a) * (r - 6));
    float a1 = a + 0.9f, a2 = a - 0.9f;
    cv.fillTriangle(tx, ty, cx + (int)(sinf(a1) * (r / 2)), cy - (int)(cosf(a1) * (r / 2)), cx + (int)(sinf(a2) * (r / 2)), cy - (int)(cosf(a2) * (r / 2)), col);
    for (int d = -1; d <= 1; d++) {
      cv.drawLine(bx + d, by, tx + d, ty, col);
      cv.drawLine(bx, by + d, tx, ty + d, col);
    }
  } else cv.fillCircle(cx, cy, 6, col);
  snprintf(l, sizeof(l), "%s %s", dirName8((int)sol.nextBrg), crs >= 0 ? tr("^=ahead") : tr("^=north"));
  T(120, ROW(5), here ? "" : l, C_GREY, 2);
  snprintf(l, sizeof(l), "%.5f", sol.nextLat);
  T(0, ROW(5), l, C_WHITE, 2);
  snprintf(l, sizeof(l), "%.5f", sol.nextLon);
  T(0, ROW(6), l, C_WHITE, 2);
  snprintf(l, sizeof(l), "%ddB n%d", (int)lroundf(sol.bestV), sol.n);
  T(120, ROW(6), l, C_GREY, 2);
}

void drawGps() {
  char l[32];
  header("GPS 6/8");
  if (!gpsAlive()) {
    bool any = gpsBytesA + gpsBytesB > 0;
    L(1, any ? tr("GPS data unreadable") : tr("no data from the GPS"), C_RED);
    L(2, any ? tr("trying other speeds") : tr("check the module is"), C_WHITE);
    L(3, any ? "" : tr("plugged in"), C_WHITE);
    snprintf(l, sizeof(l), "A %lu bytes", (unsigned long)gpsBytesA);
    L(4, l, C_GREY);
    snprintf(l, sizeof(l), "B %lu bytes", (unsigned long)gpsBytesB);
    L(5, l, C_GREY);
    snprintf(l, sizeof(l), "speed %lu  v" FW_VERSION, (unsigned long)gpsBaud);
    L(6, l, C_GREY);
    return;
  }
  if (gpsFresh()) snprintf(l, sizeof(l), "fix %dsat hdop %.1f", gps.sats, gps.hdop);
  else snprintf(l, sizeof(l), tr("no fix yet, %d sats"), gps.sats);
  L(1, l, gpsGood() ? C_GREEN : C_ORANGE);
  if (gpsFresh()) {
    snprintf(l, sizeof(l), "%.5f", gps.lat);
    L(2, l, C_WHITE);
    snprintf(l, sizeof(l), "%.5f", gps.lon);
    L(3, l, C_WHITE);
    int crs = gpsCourse();
    if (crs >= 0) snprintf(l, sizeof(l), tr("%d km/h to %d %s"), (int)(gps.spdKmh + 0.5f), crs, dirName8(crs));
    else snprintf(l, sizeof(l), tr("%d km/h (standing)"), (int)(gps.spdKmh + 0.5f));
    L(4, l, C_WHITE);
  } else {
    L(3, tr("go outside, wait"), C_GREY);
  }
  snprintf(l, sizeof(l), tr("readings %d  pin %c"), nPts, gpsUseB ? 'B' : 'A');
  L(5, l, C_WHITE);
  if (cfg.autoM >= 20 && haveAnchor && gpsFresh())
    snprintf(l, sizeof(l), "S%d auto %ld/%um", curStop, (long)mst::distM(anchorLat, anchorLon, gps.lat, gps.lon), cfg.autoM);
  else snprintf(l, sizeof(l), tr("S%d new one at %dm"), curStop, PLACE_M);  // made by a direct message there
  L(6, l, C_WHITE);
}

void drawHops() {
  char l[32];
  header(tr("REPEATERS 7/8"));
  static bool used[256];
  memset(used, 0, sizeof(used));
  int row = 0;
  for (; row < 6; row++) {
    int bi = -1;
    for (int i = 0; i < 256; i++)
      if (!used[i] && hopSpam[i] && (bi < 0 || hopSpam[i] > hopSpam[bi])) bi = i;
    if (bi < 0) break;
    used[bi] = true;
    snprintf(l, sizeof(l), "%02x %3lu%%  %s %u", bi, (unsigned long)(hopPkts ? hopSpam[bi] * 100UL / hopPkts : 0), tr("last"), hopSpamLast[bi]);
    L(1 + row, l, row == 0 ? C_YELLOW : C_WHITE);
  }
  if (!row) L(3, tr("no spam heard yet"), C_GREY);
}

void drawMain() {
  char l[40];
  int64_t e = nowEpochMs();
  if (e) {
    time_t t = (time_t)(e / 1000);
    struct tm tmv;
    gmtime_r(&t, &tmv);
    snprintf(l, sizeof(l), "%d S%d %02d:%02dZ", bandMhz, curStop, tmv.tm_hour, tmv.tm_min);
  } else {
    snprintf(l, sizeof(l), "%d S%d --:--", bandMhz, curStop);
  }
  header(l);
  Stop& st = stops[curStop];
  snprintf(l, sizeof(l), tr("SPAM %lu  copies %lu"), (unsigned long)st.spamFirst, (unsigned long)st.spamAll);
  if (strlen(l) > 20) snprintf(l, sizeof(l), tr("SPAM %lu cop. %lu"), (unsigned long)st.spamFirst, (unsigned long)st.spamAll);
  L(1, l, C_YELLOW);
  if (lastSpamMs) {
    uint32_t ago = (millis() - lastSpamMs) / 1000;
    snprintf(l, sizeof(l), "%ddBm %.0fdB h%u %lus", lastRssi, lastSnr, lastHops, (unsigned long)ago);
    L(2, l, C_WHITE);
  } else {
    L(2, tr("waiting for spam..."), C_GREY);
  }
  int w = lastSpamMs ? map(constrain(lastRssi, -130, -40), -130, -40, 0, 236) : 0;
  cv.drawRect(0, ROW(3), 240, 15, C_GREY);
  if (w > 0) cv.fillRect(2, ROW(3) + 2, w, 11, lastRssi > -80 ? C_GREEN : lastRssi > -105 ? C_YELLOW : C_ORANGE);
  {
    // heard directly, of the messages followed; the share counts once the stop has enough of them
    unsigned long dn = st.spamDirect + st.botDirect, an = st.spamAimed + st.botDirect;
    const mst::Levels& lv = stopLv[curStop];
    int bst = st.spamFirst ? st.rssiMax : 0;
    char sh[8];
    if (an < MST_STOP_ENOUGH) strcpy(sh, tr("wait"));
    else snprintf(sh, sizeof(sh), "%lu%%", dn * 100 / an);
    if (lv.n) snprintf(l, sizeof(l), tr("DIR %lu/%lu mid %d"), dn, an, lv.mid());  // the middle value of this stop
    else if (bst) snprintf(l, sizeof(l), tr("dir %lu/%lu %s %d"), dn, an, sh, bst);
    else snprintf(l, sizeof(l), tr("dir 0/%lu %s"), an, sh);
    L(4, l, lv.n >= MST_ENOUGH ? C_GREEN : lv.n ? C_YELLOW : !st.spamFirst ? C_GREY : an < MST_STOP_ENOUGH ? C_YELLOW : C_WHITE);
  }
  if (lastBotMs && millis() - lastBotMs < 900000UL) {
    snprintf(l, sizeof(l), "BOT %d %ddBm %lum", (int)st.botFirst, lastBotRssi, (unsigned long)((millis() - lastBotMs) / 60000));
    L(5, l, C_CYAN);
  } else {
    snprintf(l, sizeof(l), "bot %d  pk %lu", (int)st.botFirst, (unsigned long)pktTotal);
    L(5, l, C_WHITE);
  }
  {
    mst::FloodSug g[1];
    if (floodNew(g, 1)) {
      if ((millis() / 2500) & 1) snprintf(l, sizeof(l), tr("hold 1s = track it"));
      else snprintf(l, sizeof(l), "FLOOD? L%u %u/h", g[0].len, g[0].perHour);
      L(6, l, C_ORANGE);
      return;
    }
  }
  snprintf(l, sizeof(l), "crc %lu  log %d%%", (unsigned long)pktCrc, lrUsedPct());
  L(6, l, C_GREY);
}

void drawBt();
uint32_t splashUntil = 0;  // the start screen with the version stays until then, or until the button
void drawScreen() {
  if (splashUntil) {
    if ((int32_t)(splashUntil - millis()) > 0 && !pairAt) return;
    splashUntil = 0;
  }
  cv.fillScreen(C_BLACK);
  char l[40];
  if (pairAt) {
    header(tr("PAIRING CODE"));
    T(15, 44, pairCode, C_GREEN, 5);
    L(5, tr("Type it on the phone"), C_WHITE);
    L(6, tr("or computer."), C_WHITE);
  } else if (!radioConfigured) {
    header(tr("SETUP NEEDED"));
    L(1, tr("Plug the USB cable"), C_WHITE);
    L(2, tr("into a computer and"), C_WHITE);
    L(3, tr("open the setup page"), C_WHITE);
    L(4, tr("in Chrome or Edge."), C_WHITE);
    snprintf(l, sizeof(l), "v" FW_VERSION " GPS %s", gpsGood() ? "fix" : gpsAlive() ? tr("no fix") : tr("silent"));
    L(6, l, C_GREY);
  } else if (!radioOk) {
    header(tr("RADIO FAILED"));
    snprintf(l, sizeof(l), tr("error %d"), radioErr);
    L(2, l, C_RED);
    L(3, tr("check the settings"), C_WHITE);
  } else if (flashUntil && millis() < flashUntil) {
    // words on top, the number big underneath, so it reads at a glance
    const char* sp = strrchr(flashMsg, ' ');
    if (sp && strlen(sp + 1) <= 5) {
      char w[22];
      size_t wl = (size_t)(sp - flashMsg);
      memcpy(w, flashMsg, wl);
      w[wl] = 0;
      T((240 - (int)wl * 18) / 2, 22, w, C_GREEN, 3);
      T((240 - (int)strlen(sp + 1) * 42) / 2, 58, sp + 1, C_GREEN, 7);
    } else T((240 - (int)strlen(flashMsg) * 18) / 2, 56, flashMsg, C_GREEN, 3);
  } else {
    bool dirNow = lastDirMs && millis() - lastDirMs < 90000UL;
    if (screen == 1 || (screen == 0 && dirNow)) drawBig(dirNow);
    else if (screen == 2) drawCompare();
    else if (screen == 3) drawCompass();
    else if (screen == 4) drawGuide();
    else if (screen == 5) drawGps();
    else if (screen == 6) drawHops();
    else if (screen == 7) drawBt();
    else drawMain();
  }
  pushScreen();
}

// ---------------- Bluetooth ----------------
void btSet(bool on) {
  if (!bleOk) return;
  if (on && !btOn) {
    Bluefruit.Advertising.restartOnDisconnect(true);
    Bluefruit.Advertising.start(0);
    btIdleSince = millis();
  } else if (!on && btOn) {
    Bluefruit.Advertising.restartOnDisconnect(false);
    Bluefruit.Advertising.stop();
    if (Bluefruit.connected()) Bluefruit.disconnect(Bluefruit.connHandle());
  }
  btOn = on;
}

// Every phone and computer has to type a new code after this.
void btForget() {
  if (!bleOk) return;
  if (Bluefruit.connected()) {
    Bluefruit.disconnect(Bluefruit.connHandle());
    delay(200);
  }
  Bluefruit.Periph.clearBonds();
}

void btTick() {
  if (!btOn) {
    pairAt = 0;
    pairNew = false;
    pairDone = 0;
    return;
  }
  // Shortly after a phone connects, ask it for a faster link (2M radio, long packets, short interval).
  // The phone may refuse any of these; the link then stays as it was.
  static bool wasConn = false;
  static uint32_t tuneAt = 0;
  bool c = Bluefruit.connected();
  if (c && !wasConn) {
    tuneAt = millis() + 800;
    btConnAt = millis();
  }
  wasConn = c;
  if (pairNew) {
    pairNew = false;
    pairAt = millis() | 1;
    lastDraw = 0;
  }
  if (pairDone) {
    strcpy(flashMsg, pairDone == 1 ? tr("PHONE OK") : tr("PAIR FAILED"));
    pairDone = 0;
    pairAt = 0;
    flashUntil = millis() + 2000;
    lastDraw = 0;
  }
  if (pairAt && (!c || (int32_t)(millis() - pairAt) > 40000)) {
    pairAt = 0;
    lastDraw = 0;
  }
  // a stranger without the code must not keep the only connection busy
  if (c && !pairAt && !btSecure() && millis() - btConnAt > 60000UL) {
    btConnAt = millis();
    Bluefruit.disconnect(Bluefruit.connHandle());
  }
  if (c && tuneAt && (int32_t)(millis() - tuneAt) >= 0) {
    tuneAt = 0;
    BLEConnection* bc = Bluefruit.Connection(Bluefruit.connHandle());
    if (bc) {
      bc->requestPHY();
      bc->requestDataLengthUpdate();
      bc->requestMtuExchange(247);
      bc->requestConnectionParameter(12); // 15 ms
    }
  }
  if (Bluefruit.connected()) btIdleSince = millis();
  else if (cfg.btAuto != 1 && millis() - btIdleSince > 600000UL) btSet(false);
}

void drawBt() {
  char l[32];
  header("BLUETOOTH 8/8");
  if (!bleOk) {
    L(2, tr("Bluetooth failed to"), C_RED);
    L(3, tr("start on this board"), C_RED);
    return;
  }
  if (!btOn) {
    L(1, tr("off"), C_GREY);
    L(3, tr("Hold the button 1 s"), C_WHITE);
    L(4, tr("to switch it on."), C_WHITE);
    return;
  }
  if (btSecure()) L(1, tr("phone connected"), C_GREEN);
  else if (Bluefruit.connected()) L(1, tr("phone needs a code"), C_YELLOW);
  else L(1, tr("waiting for phone"), C_YELLOW);
  snprintf(l, sizeof(l), tr("name %s"), btName);
  L(2, l, C_WHITE);
  L(3, tr("Open the setup page"), C_GREY);
  L(4, tr("in Chrome on Android"), C_GREY);
  if (cfg.btAuto == 1) L(5, tr("always on (setting)"), C_GREY);
  else if (!Bluefruit.connected()) {
    snprintf(l, sizeof(l), tr("off in %lu min"), (unsigned long)((600000UL - (millis() - btIdleSince)) / 60000UL + 1));
    L(5, l, C_GREY);
  }
  L(6, tr("1s off, 8s forget"), C_GREY);
}

// ---------------- USB serial commands ----------------
void jsonStr(String& o, const char* k, const char* v) {
  o += '"';
  o += k;
  o += "\":\"";
  for (const char* p = v; *p; p++)
    if (*p != '"' && *p != '\\' && (unsigned char)*p >= 0x20) o += *p;
  o += "\",";
}

void sendStatus() {
  String o;
  o.reserve(900);
  o += "#STATUS {";
  jsonStr(o, "fw", FW_VERSION);
  jsonStr(o, "board", BOARD_NAME);
  jsonStr(o, "id", unitId());
  o += "\"freq\":" + String(cfg.freq, 4) + ",\"bw\":" + String(cfg.bw, 2) + ",\"sf\":" + cfg.sf + ",\"cr\":" + cfg.cr + ",\"hs\":" + cfg.hs + ",";
  jsonStr(o, "chans", cfg.chans);
  jsonStr(o, "lens", cfg.lens);
  jsonStr(o, "bot", cfg.bot);
  jsonStr(o, "kw", cfg.kw);
  jsonStr(o, "ign", cfg.ign);
  jsonStr(o, "xkey", cfg.xkey);
  o += String("\"auto\":") + cfg.autoM + ",\"win\":" + cfg.winMin + ",\"logall\":" + (cfg.logAll & 1) + ",\"beep\":" + ((cfg.logAll & 2) ? 1 : 0) + ",\"lang\":\"" + MST_LANG_CODE[mstLang] + "\"" + ",\"flip\":" + (cfg.flip & 1) + ",\"day\":" + ((cfg.logAll & 4) ? 1 : 0) + ",\"aim\":" + aimVal() + ",\"bton\":" + (cfg.btAuto == 1 ? 1 : 0) + ",";
  o += String("\"radio\":") + (radioOk ? 1 : 0) + ",\"radioErr\":" + radioErr + ",\"fs\":" + (fsOk ? 1 : 0) + ",";
  o += String("\"pk\":") + pktTotal + ",\"crc\":" + pktCrc + ",\"spam\":" + spamFirstTotal + ",\"copies\":" + spamAllTotal + ",\"bots\":" + botTotal + ",";
  o += String("\"stop\":") + curStop + ",\"bat\":" + batMv + ",\"batPct\":" + batPct + ",\"logPct\":" + lrUsedPct() + ",";
  o += String("\"gps\":") + (gpsGood() ? 2 : gpsFresh() ? 1 : 0) + ",\"gpsAlive\":" + (gpsAlive() ? 1 : 0) + ",\"sats\":" + gps.sats + ",\"gpsA\":" + gpsBytesA + ",\"gpsB\":" + gpsBytesB + ",\"gpsBaud\":" + gpsBaud + ",";
  if (gpsFresh()) o += "\"lat\":" + String(gps.lat, 6) + ",\"lon\":" + String(gps.lon, 6) + ",";
  o += String("\"bt\":") + (btOn ? (Bluefruit.connected() ? 2 : 1) : 0) + ",";
  o += String("\"src\":") + timeSource + ",\"up\":" + millis() + ",";
  o += String("\"mid\":") + stopLv[curStop].mid() + ",\"midN\":" + (int)stopLv[curStop].n + ",";
  o += String("\"ant\":") + antW.state + ",\"fl\":[";
  {
    mst::FloodSug g[3];
    int n = floodNew(g, 3);
    for (int i = 0; i < n; i++) {
      char hx[4];
      o += String(i ? "," : "") + "{\"len\":" + g[i].len + ",\"rate\":" + g[i].perHour + ",\"ch\":\"";
      for (int j = 0; j < g[i].nch; j++) {
        snprintf(hx, sizeof(hx), "%02x", g[i].ch[j]);
        o += String(j ? "," : "") + hx;
      }
      o += "\"}";
    }
  }
  o += "],";
  jsonStr(o, "t", fmtEpoch(nowEpochMs()).c_str());
  o.remove(o.length() - 1);
  o += "}\n";
  usbPrint(o);
}

void sendStopsCsv() {
  usbPrint("stop,label,start_epoch_ms,spam_first,spam_all,best_rssi,avg_rssi,best_snr,min_hops,bot_first,bot_best_rssi,bot_best_snr,spam_direct,direct_best_rssi,direct_avg_rssi,direct_best_snr,bot_direct,bot_direct_best_rssi,lat,lon,spam_probable,probable_best_rssi,spam_followed,direct_mid_rssi,direct_mid_n\n");
  for (int i = 0; i <= lastStop; i++) {
    Stop& s = stops[i];
    String c;
    c.reserve(200);
    c += i; c += ','; c += s.label; c += ','; c += fmtEpoch(s.epoch); c += ','; c += s.spamFirst; c += ','; c += s.spamAll; c += ',';
    if (s.spamFirst) {
      c += s.rssiMax; c += ','; c += (int)(s.rssiSumFirst / (int32_t)s.spamFirst); c += ','; c += String(s.snrMax, 1); c += ','; c += s.minHops;
    } else c += ",,,";
    c += ','; c += s.botFirst; c += ',';
    if (s.botFirst) { c += s.botRssiMax; c += ','; c += String(s.botSnrMax, 1); } else c += ',';
    c += ','; c += s.spamDirect; c += ',';
    if (s.spamDirect) {
      c += s.rssiMaxDirect; c += ','; c += (int)(s.rssiSumDirect / (int32_t)s.spamDirect); c += ','; c += String(s.snrMaxDirect, 1);
    } else c += ",,";
    c += ','; c += s.botDirect; c += ',';
    if (s.botDirect) c += s.botRssiMaxDirect;
    c += ',';
    if (s.lat || s.lon) { c += String(s.lat, 6); c += ','; c += String(s.lon, 6); } else c += ',';
    c += ','; c += s.spamProb; c += ','; if (s.spamProb) c += s.rssiMaxProb; c += ','; c += s.spamAimed;
    c += ','; if (stopLv[i].n) c += stopLv[i].mid(); c += ','; c += (int)stopLv[i].n;
    c += '\n';
    usbPrint(c);
  }
}

void sendStopsKml() {
  String c = String("<?xml version=\"1.0\" encoding=\"UTF-8\"?><kml xmlns=\"http://www.opengis.net/kml/2.2\"><Document><name>MeshSpamTracker stops " BOARD_NAME "-") + unitId() + " " + bandMhz + "</name>";
  const char* cols[3] = {"ffffffff", "ff00ffff", "ff0000ff"};
  for (int i = 0; i < 3; i++) {
    c += "<Style id=\"s";
    c += i;
    c += "\"><IconStyle><color>";
    c += cols[i];
    c += "</color><Icon><href>http://maps.google.com/mapfiles/kml/shapes/shaded_dot.png</href></Icon></IconStyle></Style>";
  }
  c += '\n';
  usbPrint(c);
  for (int i = 0; i <= lastStop; i++) {
    Stop& s = stops[i];
    if (s.lat == 0 && s.lon == 0) continue;
    c = "<Placemark><name>#";
    c += i; c += ' '; c += s.label;
    if (stopLv[i].n) { c += " "; c += stopLv[i].mid(); c += " dBm ("; c += (int)stopLv[i].n; c += ")"; }
    c += "</name><description>spam "; c += s.spamFirst; c += ", direct "; c += s.spamDirect;
    if (s.spamDirect) { c += " (best "; c += s.rssiMaxDirect; c += " dBm)"; }
    if (stopLv[i].n) { c += ", middle "; c += stopLv[i].mid(); c += " dBm of "; c += (int)stopLv[i].n; }
    if (s.spamFirst) { c += ", best of all "; c += s.rssiMax; c += " dBm"; }
    c += ", bot "; c += s.botFirst; c += ", bot direct "; c += s.botDirect;
    c += "</description><styleUrl>#s";
    c += (s.spamDirect || s.botDirect) ? 2 : (s.spamFirst || s.botFirst) ? 1 : 0;
    c += "</styleUrl><Point><coordinates>";
    c += String(s.lon, 6); c += ','; c += String(s.lat, 6);
    c += ",0</coordinates></Point></Placemark>\n";
    usbPrint(c);
  }
  usbPrint("</Document></kml>\n");
}

bool setKV(const char* k, const char* v) {
  if (!strcmp(k, "freq")) { float f = atof(v); cfg.freq = (f >= 150.0f && f <= 960.0f) ? f : 0.0f; return true; }
  if (!strcmp(k, "bw")) {
    float b = atof(v);
    const float ok[] = {7.8f, 10.4f, 15.6f, 20.8f, 31.25f, 41.7f, 62.5f, 125.0f, 250.0f, 500.0f};
    for (float o : ok)
      if (fabsf(b - o) < 0.01f) { cfg.bw = o; return true; }
    return false;
  }
  if (!strcmp(k, "sf")) { cfg.sf = constrain(atoi(v), 5, 12); return true; }
  if (!strcmp(k, "cr")) { cfg.cr = constrain(atoi(v), 5, 8); return true; }
  if (!strcmp(k, "hs")) { cfg.hs = constrain(atoi(v), 0, 3); return true; }
  if (!strcmp(k, "auto")) { cfg.autoM = constrain(atoi(v), 0, 5000); return true; }
  if (!strcmp(k, "win")) { cfg.winMin = constrain(atoi(v), 2, 600); return true; }
  if (!strcmp(k, "logall")) { cfg.logAll = (cfg.logAll & ~1) | (atoi(v) ? 1 : 0); return true; }
  if (!strcmp(k, "beep")) { cfg.logAll = (cfg.logAll & ~2) | (atoi(v) ? 2 : 0); return true; }
  if (!strcmp(k, "day")) { cfg.logAll = (cfg.logAll & ~4) | (atoi(v) ? 4 : 0); return true; }
  if (!strcmp(k, "lang")) { cfg.logAll = (cfg.logAll & ~0x38) | (langOf(v) << 3); return true; }
  if (!strcmp(k, "flip")) { cfg.flip = (cfg.flip & 0xFE) | (atoi(v) ? 1 : 0); return true; }
  if (!strcmp(k, "aim")) {
    int a = atoi(v);
    int c = a <= 2 ? (a < 0 ? 0 : a) : constrain(a, 16, 254) / 2;
    cfg.flip = (cfg.flip & 1) | (uint8_t)(c << 1);
    return true;
  }
  if (!strcmp(k, "bton")) { cfg.btAuto = atoi(v) ? 1 : 0; return true; }
  if (!strcmp(k, "chans")) { listOnly(v, true, cfg.chans, sizeof(cfg.chans)); return true; }
  if (!strcmp(k, "lens")) { listOnly(v, false, cfg.lens, sizeof(cfg.lens)); return true; }
  if (!strcmp(k, "ign")) { listOnly(v, true, cfg.ign, sizeof(cfg.ign)); return true; }
  if (!strcmp(k, "bot")) { listText(v, cfg.bot, sizeof(cfg.bot)); return true; }
  if (!strcmp(k, "kw")) { listText(v, cfg.kw, sizeof(cfg.kw)); return true; }
  if (!strcmp(k, "xkey")) {
    size_t o = 0;
    for (size_t i = 0; v[i] && o < sizeof(cfg.xkey) - 1; i++)
      if (isalnum((unsigned char)v[i]) || v[i] == '+' || v[i] == '/' || v[i] == '=') cfg.xkey[o++] = v[i];
    cfg.xkey[o] = 0;
    return true;
  }
  return false;
}

void clearAll() {
  lrClear();
  logLine(LOG_HEADER);
  memset(stops, 0, sizeof(stops));
  memset(stopLv, 0, sizeof(stopLv));
  curStop = lastStop = 0;
    leftStop = -1;
  initStop(stops[0], "start", nowEpochMs());
  haveAnchor = false;
  saveStops();
  pktTotal = pktCrc = pktBad = spamFirstTotal = spamAllTotal = botTotal = 0;
  lastSpamMs = lastBotMs = lastDirMs = 0;
  dirCount = 0;
  dirBest = -200;
  memset(hopSpam, 0, sizeof(hopSpam));
  memset(hopSpamLast, 0, sizeof(hopSpamLast));
  hopForget();
  floodW.forget();
  memset(hits, 0, sizeof(hits));
  memset(pend, 0, sizeof(pend));
  hopPkts = 0;
  nPts = 0;
  sol = mst::Solve();
}

void runCommand(char* l) {
  while (*l == ' ') l++;
  int n = strlen(l);
  while (n && (l[n - 1] == ' ' || l[n - 1] == '\r')) l[--n] = 0;
  if (!n) return;
  if (!strcmp(l, "get")) { sendStatus(); return; }
  if (!strncmp(l, "set ", 4)) {
    char* eq = strchr(l + 4, '=');
    if (!eq) { usbPrint("#ERR use: set name=value\n"); return; }
    *eq = 0;
    bool ok = setKV(l + 4, eq + 1);
    usbPrint(String(ok ? "#OK " : "#ERR unknown or bad value: ") + (l + 4) + "\n");
    return;
  }
  if (!strcmp(l, "save")) {
    bool ok = fsOk && saveCfg();
    usbPrint(ok ? "#OK saved, restarting\n" : "#ERR could not save the settings\n");
    Serial.flush();
    if (ok) {
      saveStops();
      lrFlush();
      delay(300);
      NVIC_SystemReset();
    }
    return;
  }
  if (!strcmp(l, "log")) {
    usbPrint("#BEGIN log\n");
    usbPrint((String("# BOARD," BOARD_NAME ",") + unitId() + "," FW_VERSION "," + bandMhz + "\n").c_str());
    lrDump();
    usbPrint("#END log\n");
    return;
  }
  if (!strcmp(l, "stops")) { usbPrint("#BEGIN stops\n"); sendStopsCsv(); usbPrint("#END stops\n"); return; }
  if (!strcmp(l, "kml")) { usbPrint("#BEGIN kml\n"); sendStopsKml(); usbPrint("#END kml\n"); return; }
  if (!strcmp(l, "clear")) {
    usbPrint("#BUSY clearing, about 6 seconds\n");
    Serial.flush();
    clearAll();
    usbPrint("#OK cleared\n");
    return;
  }
  if (!strncmp(l, "stop", 4) && (l[4] == 0 || l[4] == ' ')) {
    String lab = l[4] ? String(l + 5) : String("usb ") + (lastStop + 1);
    newStop(lab, 0);
    usbPrint(String("#OK stop ") + curStop + "\n");
    return;
  }
  if (!strncmp(l, "time ", 5)) {
    // unix time in seconds from the computer; the GPS clock wins when it is available
    uint32_t s = strtoul(l + 5, nullptr, 10);
    if (timeSource < 3 && s > 1735689600UL) {
      bool first = !timeSynced;
      syncEpochMs = (int64_t)s * 1000;
      syncMillis = millis();
      timeSynced = true;
      timeSource = 2;
      if (first) fillStopEpochs(syncEpochMs - (int64_t)syncMillis);
    }
    usbPrint("#OK time\n");
    return;
  }
  if (!strncmp(l, "live", 4)) {
    uint8_t bit = outBle ? 2 : 1;
    if (l[4] == ' ' && l[5] == '0') live &= ~bit; else live |= bit;
    usbPrint((live & bit) ? "#OK live on\n" : "#OK live off\n");
    return;
  }
  if (!strncmp(l, "mon", 3)) { monitor = !(l[3] == ' ' && l[4] == '0'); usbPrint(monitor ? "#OK monitor on\n" : "#OK monitor off\n"); return; }
  if (!strcmp(l, "unpair")) {
    usbPrint("#OK all paired phones forgotten\n");
    btForget();
    return;
  }
  if (!strcmp(l, "reboot")) { saveStops(); lrFlush(); delay(200); NVIC_SystemReset(); }
  if (!strcmp(l, "dfu")) { saveStops(); lrFlush(); usbPrint("#OK update mode: a USB drive appears, copy the .uf2 file onto it\n"); Serial.flush(); delay(300); enterUf2Dfu(); }
  if (!strcmp(l, "help")) {
    usbPrint("#HELP " FW_NAME " " BOARD_NAME " " FW_VERSION "\n"
             "# get                  show settings and status\n"
             "# set name=value       names: freq bw sf cr chans lens hs bot kw ign xkey auto win logall flip bton beep aim lang\n"
             "#   aim=0 follow every tracked message, 1 bot posts only, 2 spam only, 96 only spam of that length\n"
             "#   lang=en | pt | es | fr | de | it | pl   language of the screen\n"
             "# save                 store the settings and restart\n"
             "# log | stops | kml    print the packet log, the stops table (CSV) or the stops map (KML)\n"
             "# stop [label]         start a new stop\n"
             "# clear                delete the log and the stops\n"
             "# time <unix seconds>  set the clock (the GPS sets it by itself)\n"
             "# mon | mon 0          print every packet as it is heard / stop that\n"
             "# live | live 0        send each new spam/bot reading (#RD) and the position (#POS)\n"
             "# dfu                  restart into update mode (USB drive)\n"
             "# unpair               forget all paired phones (Bluetooth)\n"
             "# Bluetooth: last screen on the board, hold the button 1 s; 8 s forgets all paired phones\n");
    return;
  }
  {
    // show what arrived, so a stray sender can be identified (printable characters only, at most 40)
    char shown[44];
    int n = 0;
    for (const char* q = l; *q && n < 40; q++) shown[n++] = (*q >= 32 && *q < 127) ? *q : '?';
    shown[n] = 0;
    usbPrint(String("#ERR unknown command \"") + shown + "\", type help\n");
  }
}

void liveTick() {
  if (!live) return;
  if ((live & 2) && !(btOn && Bluefruit.connected())) live &= ~2;
  if ((live & 1) && !Serial) live &= ~1;
  if (!live || millis() - livePosAt < 2000UL) return;
  livePosAt = millis();
  if (!gpsFresh()) return;
  liveOut(String("#POS ") + String(gps.lat, 6) + "," + String(gps.lon, 6) + "," + gps.sats + "," + gpsCourse() + "\n");
}

char bleBuf[320];
int bleLen = 0;
void pollBle() {
  if (!btOn || !btSecure()) {
    bleLen = 0;
    return;
  }
  int budget = 400;
  while (bleuart.available() && budget--) {
    char c = (char)bleuart.read();
    if (c == '\n' || c == '\r') {
      if (bleLen) {
        bleBuf[bleLen] = 0;
        bleLen = 0;
        outBle = true;
        runCommand(bleBuf);
        outBle = false;
      }
    } else if (bleLen < (int)sizeof(bleBuf) - 1) {
      bleBuf[bleLen++] = c;
    }
  }
}

char cmdBuf[320];
int cmdLen = 0;
void pollUsb() {
  int budget = 400;
  while (Serial.available() && budget--) {
    char c = (char)Serial.read();
    if (c == '\n' || c == '\r') {
      if (cmdLen) {
        cmdBuf[cmdLen] = 0;
        cmdLen = 0;
        runCommand(cmdBuf);
      }
    } else if (cmdLen < (int)sizeof(cmdBuf) - 1) {
      cmdBuf[cmdLen++] = c;
    }
  }
}

// ---------------- Setup / loop ----------------
void setup() {
  pinMode(LED_GRN, OUTPUT);
  digitalWrite(LED_GRN, LED_OFF);
  pinMode(BTN_PIN, INPUT_PULLUP);
#ifdef BOARD_WIO_L1
  pinMode(JOY_UP, INPUT_PULLUP);
  pinMode(JOY_DOWN, INPUT_PULLUP);
  pinMode(JOY_LEFT, INPUT_PULLUP);
  pinMode(JOY_RIGHT, INPUT_PULLUP);
  pinMode(JOY_PRESS, INPUT_PULLUP);
  pinMode(BUZZER_PIN, OUTPUT);
  digitalWrite(BUZZER_PIN, LOW);
#endif
  Serial.begin(115200);

  // Bluetooth stack (stays silent until switched on at the board)
  Bluefruit.configPrphBandwidth(BANDWIDTH_MAX);
  Bluefruit.Periph.setConnInterval(6, 12); // ask for 7.5 to 15 ms
  bleOk = Bluefruit.begin();
  if (bleOk) {
#ifdef NRF_FICR
    snprintf(btName, sizeof(btName), BOARD_NAME "-%04X", (unsigned)(NRF_FICR->DEVICEADDR[0] & 0xFFFF));
#endif
    Bluefruit.setName(btName);
    Bluefruit.setTxPower(4);
    Bluefruit.autoConnLed(false);
    Bluefruit.Security.setIOCaps(true, false, false);  // a screen, no keys: the phone types the code
    Bluefruit.Security.setPairPasskeyCallback(onPairCode);
    Bluefruit.Security.setPairCompleteCallback(onPairDone);
    // set on the service: each characteristic takes the stricter of its own rule and this one
    bleuart.setPermission(SECMODE_ENC_WITH_MITM, SECMODE_ENC_WITH_MITM);
    bleuart.begin();
    Bluefruit.Advertising.addFlags(BLE_GAP_ADV_FLAGS_LE_ONLY_GENERAL_DISC_MODE);
    Bluefruit.Advertising.addTxPower();
    Bluefruit.Advertising.addService(bleuart);
    Bluefruit.ScanResponse.addName();
    Bluefruit.Advertising.restartOnDisconnect(false);
    Bluefruit.Advertising.setInterval(32, 244);
    Bluefruit.Advertising.setFastTimeout(30);
  } else {
    // without the Bluetooth stack's event task, flash writes through it would never finish:
    // switch the stack off again so storage falls back to direct writes
    sd_softdevice_disable();
  }

  // display
#ifndef BOARD_WIO_L1
  pinMode(TFT_VDD_CTL, OUTPUT);
  digitalWrite(TFT_VDD_CTL, LOW);
  pinMode(TFT_LEDA_CTL, OUTPUT);
  digitalWrite(TFT_LEDA_CTL, LOW);
#endif
  delay(50);

  fsOk = InternalFS.begin();
  cfgDefaults();
  if (fsOk) loadCfg();
  // button held while powering on: turn the screen upside down and remember it
  if (digitalRead(BTN_PIN) == LOW) {
    delay(60);
    if (digitalRead(BTN_PIN) == LOW) {
      cfg.flip ^= 1;
      if (fsOk) saveCfg();
    }
  }
  applySettings();
  if (cfg.btAuto == 1) btSet(true);

#ifdef BOARD_WIO_L1
  Wire.begin();
  Wire.setClock(400000);
  oled.begin(OLED_ADDR, true);
  oled.setRotation((cfg.flip & 1) ? 2 : 0);
#else
  tft.init(135, 240);
  tft.setSPISpeed(8000000);
  tft.setRotation((cfg.flip & 1) ? 1 : 3);
#endif
  cv.setTextWrap(false);
  cv.fillScreen(C_BLACK);
  T(0, 30, FW_NAME, C_WHITE, 2);
  T(0, 56, BOARD_NAME "  v" FW_VERSION, C_WHITE, 2);
  T(0, 90, tr("starting..."), C_GREY, 2);
  pushScreen();
  splashUntil = millis() + 4000;

  // GPS power and serial
#ifndef BOARD_WIO_L1
  pinMode(GPS_VEXT, OUTPUT);
  digitalWrite(GPS_VEXT, HIGH);
  pinMode(GPS_RST, OUTPUT);
  digitalWrite(GPS_RST, HIGH);
#endif
  pinMode(GPS_WAKE, OUTPUT);
  digitalWrite(GPS_WAKE, HIGH);
  Serial1.setPins(GPS_RX_A, GPS_TX_UNUSED);
  Serial1.begin(9600);
  Serial2.setPins(GPS_RX_B, 0);
  Serial2.begin(9600);

  lrInit();
  readBattery();

  memset(legitCount, 0, sizeof(legitCount));
  hopForget();
  floodW.forget();
  memset(hits, 0, sizeof(hits));
  memset(pend, 0, sizeof(pend));
  memset(legitSeenIdx, 0xFF, sizeof(legitSeenIdx));
  memset(stops, 0, sizeof(stops));
  memset(stopLv, 0, sizeof(stopLv));
  bool resumed = loadStops();
  if (!resumed) {
    curStop = lastStop = 0;
    leftStop = -1;
    initStop(stops[0], "start", 0);
  }
  if (lrPage == 0 && lrOff == 8 && lrSeq == 1) logLine(LOG_HEADER);
  bootNote = String("# BOOT,fw ") + FW_VERSION + " " BOARD_NAME "-" + unitId() + "," + bandMhz + "," + millis() + "\n";
  if (resumed) bootNote += String("# RESUME,") + curStop + "\n";

  radioErr = RADIOLIB_ERR_UNKNOWN;
#ifdef BOARD_WIO_L1
  pinMode(LORA_RXEN, OUTPUT);
  digitalWrite(LORA_RXEN, HIGH);
#endif
  if (radioConfigured) radioErr = radio.begin(cfg.freq, cfg.bw, cfg.sf, cfg.cr, RADIOLIB_SX126X_SYNC_WORD_PRIVATE, -9, 8, 1.8, false);
  if (radioErr == RADIOLIB_ERR_NONE) {
    radio.setDio2AsRfSwitch(true);
    radio.setCRC(2);
    radio.setRxBoostedGainMode(true);
    radio.setPacketReceivedAction(onRx);
    radioErr = radio.startReceive();
  }
  radioOk = (radioErr == RADIOLIB_ERR_NONE);
  drawScreen();
}

uint8_t rxBuf[256];
uint32_t btnDownAt = 0;
bool btnWas = false;
bool btnFired = false;
bool btHeld = false;  // the hold that switched Bluetooth is still going on

// Hold the button on the main screen while a flood is proposed: its channels and length go
// into the tracking settings and are saved, the same as "Add to tracking" on the setup page.
bool floodAccept() {
  mst::FloodSug g[1];
  if (!floodNew(g, 1)) return false;
  bool addLen = !(nSpamLens == 0 && nSpamChans > 0) && !(nSpamLens > 0 && isSpamLen(g[0].len));
  String c = String(cfg.chans), n = String(cfg.lens);
  for (int j = 0; j < g[0].nch; j++)
    if (!isSpamChan(g[0].ch[j]) && nSpamChans + j < 16) {
      char hx[4];
      hexOf(&g[0].ch[j], 1, hx);
      if (c.length()) c += ',';
      c += hx;
    }
  if (addLen && nSpamLens < 8) {
    if (n.length()) n += ',';
    n += g[0].len;
  }
  if (c.length() >= sizeof(cfg.chans) || n.length() >= sizeof(cfg.lens)) return false;
  strcpy(cfg.chans, c.c_str());
  strcpy(cfg.lens, n.c_str());
  if (fsOk) saveCfg();
  applySettings();
  logLine(String("# TRACK,") + c + "," + g[0].len + "\n");
  snprintf(flashMsg, sizeof(flashMsg), tr("TRACKING L%u"), g[0].len);
  flashUntil = millis() + 2500;
  return true;
}

void loop() {
  if (bootNote.length() && millis() > 10000) bootFlush();
  pollUsb();
  pollBle();
  btTick();
  liveTick();
  lrFlushTick();
  gpsTick();

  if (millis() - batReadAt > 30000UL) {
    batReadAt = millis();
    readBattery();
  }

  if (rxFlag) {
    rxFlag = false;
    int len = radio.getPacketLength();
    if (len > 0 && len <= (int)sizeof(rxBuf)) {
      int st = radio.readData(rxBuf, len);
      int16_t rssi = (int16_t)radio.getRSSI();
      float snr = radio.getSNR();
      int32_t foff = lroundf(radio.getFrequencyError());  // read before the radio listens again
      radio.startReceive();  // before the work below, so the next packet is not missed
      if (st == RADIOLIB_ERR_NONE) handlePacket(rxBuf, len, rssi, snr, foff);
      else if (st == RADIOLIB_ERR_CRC_MISMATCH) pktCrc++;
    } else radio.startReceive();
  }

  // button: short press = next screen, hold 1 s = new stop
  bool down = digitalRead(BTN_PIN) == LOW;
#ifdef BOARD_WIO_L1
  // joystick: press = same as the button; right or down = next screen; left or up = previous screen
  if (digitalRead(JOY_PRESS) == LOW) down = true;
  {
    static uint8_t joyWas = 0;
    static uint32_t joyAt = 0;
    uint8_t j = (digitalRead(JOY_RIGHT) == LOW || digitalRead(JOY_DOWN) == LOW ? 1 : 0) | (digitalRead(JOY_LEFT) == LOW || digitalRead(JOY_UP) == LOW ? 2 : 0);
    if (j && !joyWas && millis() - joyAt > 150) {
      screen = (screen + (j & 1 ? 1 : N_SCREENS - 1)) % N_SCREENS;
      lastDraw = 0;
      joyAt = millis();
    }
    joyWas = j;
  }
#endif
  if (down && !btnWas) {
    splashUntil = 0;
    btnDownAt = millis();
    btnFired = false;
  }
  if (down && !btnFired && millis() - btnDownAt > 1000 && screen == 7) {
    btnFired = true;
    btSet(!btOn);
    lastDraw = 0;
    btHeld = true;
  }
  if (!down) btHeld = false;
  if (btHeld && millis() - btnDownAt > 8000) {
    btHeld = false;
    btForget();
    btSet(true);  // the hold has switched Bluetooth on or off on its way: ready for the next phone in any case
    strcpy(flashMsg, tr("FORGOT PHONES"));
    flashUntil = millis() + 2500;
    lastDraw = 0;
  }
  if (down && !btnFired && millis() - btnDownAt > 1000 && radioOk && screen == 0 && floodAccept()) {
    btnFired = true;
    lastDraw = 0;
  }
  if (down && !btnFired && millis() - btnDownAt > 1000 && radioOk) {
    btnFired = true;
    newStop(String("button ") + (lastStop + 1), 0);
    snprintf(flashMsg, sizeof(flashMsg), tr("NEW STOP %d"), curStop);
    flashUntil = millis() + 1500;
    lastDraw = 0;
  }
  if (!down && btnWas && !btnFired && pairAt && millis() - btnDownAt > 40) {
    pairAt = 0;  // a press puts the code away
    lastDraw = 0;
  } else if (!down && btnWas && !btnFired && millis() - btnDownAt > 40) {
    antW.ack(millis());
    screen = (screen + 1) % N_SCREENS;
    lastDraw = 0;
  }
  btnWas = down;

  if (ledOffAt && millis() > ledOffAt) {
    digitalWrite(LED_GRN, LED_OFF);
    ledOffAt = 0;
  }
  if (stopsDirty && millis() - stopsSavedAt > 300000UL) saveStops();
  pendTick();
  antTick();
  if (millis() - solAt > 2000UL) {
    solAt = millis();
    navCompute();
  }
  if (millis() - lastDraw > 500) {
    lastDraw = millis();
    drawScreen();
  }
  delay(1);
}
