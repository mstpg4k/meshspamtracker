#define BOARD_HELTEC_V4
// MeshSpamTracker
// Receive-only LoRa logger for the Heltec WiFi LoRa 32 V3 (SX1262), to help any
// MeshCore community find the source of spam or bot traffic on their mesh.
// It NEVER transmits on LoRa. Everything it tracks is set by the user on the
// phone page: radio settings, spam channel hashes and sizes, bot names, keywords
// and an optional private channel key. Nothing is tied to one country or mesh.

#include "mbedtls/aes.h"
#include "mbedtls/sha256.h"
#include "mbedtls/base64.h"
#include <Arduino.h>
#include <SPI.h>
#include <WiFi.h>
#include <WebServer.h>
#include <LittleFS.h>
#include <DNSServer.h>
#include <Update.h>
#include <Preferences.h>
#include <RadioLib.h>
#include <U8g2lib.h>
#include "mst_lang.h"
#include "mst_watch.h"
#include "mst_radio.h"
// Unit id: the same four hex digits as in the Wi-Fi name, so files from two boards of the same kind can be told apart
static const char* unitId() {
  static char id[6] = "";
  if (!id[0]) snprintf(id, sizeof(id), "%04X", (unsigned)((ESP.getEfuseMac() >> 32) & 0xFFFF));
  return id;
}
#include "ble_link.h"  // Bluetooth, and one front for both ways to the phone
#include "mst_nav.h"  // signal compass maths, shared with the T114 version

// ---------------- Heltec V3 pins ----------------
#define LORA_NSS 8
#define LORA_SCK 9
#define LORA_MOSI 10
#define LORA_MISO 11
#define LORA_RST 12
#define LORA_BUSY 13
#define LORA_DIO1 14
#define OLED_SDA 17
#define OLED_SCL 18
#define OLED_RST 21
#define VEXT_CTRL 36
// Heltec WiFi LoRa 32 V4: same radio and screen pins as the V3, plus a front-end module (FEM) that
// must be powered and put in receive mode, a GNSS connector, and the opposite polarity on Vext.
// Pin numbers are the ones the MeshCore project uses for this board.
#ifdef BOARD_HELTEC_V4
#define BOARD_NAME "V4"
#define V4_RSSI_GAIN 30
#define FEM_POWER 7      // FEM supply enable, HIGH = on
#define FEM_CSD 2        // chip enable, HIGH = on (also tells the two FEM types apart)
#define FEM_GC1109_CPS 46 // GC1109 (V4.0-4.2): LOW in receive
#define FEM_KCT_CTX 5    // KCT8103L (V4.3): LOW = receive with LNA
#define GPS_RX_PIN 38
#define GPS_TX_PIN 39
#define GPS_EN_PIN 34    // LOW = on
#define GPS_RST_PIN 42   // LOW = reset
#define GPS_WAKE_PIN 40  // HIGH = keep the module awake
#define VEXT_ON LOW       // same as the V3: LOW powers the OLED and the GNSS connector
#else
#define BOARD_NAME "V3"
#define VEXT_ON LOW
// Optional GPS module, soldered to header J2: VCC to Ve (3.3 V, the same switch as the OLED), GND to GND,
// and the module's TX to any one of these pins. The board finds out which one; it never talks to the module.
#define GPS_PINS {33, 47, 48}
#endif
#define LED_PIN 35
#define BTN_PIN 0

#define FW_VERSION "3.8.5"
#define STOPS_PATH "/stops.bin"
#define STOPS_MAGIC 0x4D535432UL
#define LEVELS_MAGIC 0x4D4C5631UL
#define FW_NAME "MeshSpamTracker"
#define LOG_PATH "/log.csv"
#define LOG_OLD_PATH "/log_old.csv"
#define BAT_ADC_PIN 1
#define BAT_CTRL_PIN 37
#define MIN_FREE_BYTES 32768

SX1262 radio = new Module(LORA_NSS, LORA_DIO1, LORA_RST, LORA_BUSY);
U8G2_SSD1306_128X64_NONAME_F_HW_I2C oled(U8G2_R0, OLED_RST, OLED_SCL, OLED_SDA);
Web server(80);
SET_LOOP_TASK_STACK_SIZE(12 * 1024);  // a message can arrive while an answer is being sent
uint32_t logGen = 0;  // changes when the log is cleared or its older half dropped, so a download in parts notices
DNSServer dns;
bool flipOn = false;      // screen upside down, for a case with the USB on the right
bool portalOn = true;     // answer every DNS name so phones open the page by themselves
bool portalDone = false;  // set from the page: from then on the phone is told the Wi-Fi is fine
Preferences prefs;

// ---------------- Radio (set by the user, no built-in region) ----------------
struct BandCfg {
  int mhz;      // whole MHz, used as a label on screen and in file names
  float freq;   // 0 = not configured yet
  float bw;
  uint8_t sf;
  uint8_t cr;
};
BandCfg band = {0, 0.0f, 62.5f, 7, 5};
bool radioConfigured = false;

// ---------------- Settings ----------------
uint8_t spamChans[16];
int nSpamChans = 0;
uint16_t spamLens[8];
int nSpamLens = 0;
String chanStr = "";   // spam channel hashes (hex), empty = none
String lenStr = "";    // ciphertext lengths, empty = any
String apPass = "meshtrack";
String botName = "";   // sender names to track, comma separated (lookalike letters are folded)
String kwStr = "";     // keywords: a readable message containing one of these counts as tracked
String extraKeyStr = "";  // optional extra channel key (hex or base64) to read sender names on
#define MAX_NAMES 8
String botNames[MAX_NAMES];
int nBotNames = 0;
String keywords[MAX_NAMES];
int nKeywords = 0;
uint8_t extraKey[16];
uint8_t extraChan = 0;
bool hasExtraKey = false;

// MeshCore "Public" channel: well-known key, channel hash 0x11
const uint8_t PUBLIC_KEY[16] = {0x8b, 0x33, 0x87, 0xe9, 0xc5, 0xcd, 0xea, 0x6a,
                                0xc9, 0xe5, 0xed, 0xba, 0xa1, 0x15, 0xcd, 0x72};
#define PUBLIC_CHAN 0x11
String foldName(const String& in);

// ---------------- State ----------------
volatile bool rxFlag = false;
void IRAM_ATTR onRx() { rxFlag = true; }

uint8_t timeSource = 0;  // 0 none, 1 from mesh packets, 2 from the phone
int64_t syncEpochMs = 0;  // phone time at sync
uint32_t syncMillis = 0;
bool timeSynced = false;
int64_t nowEpochMs() {
  if (!timeSynced) return 0;
  return syncEpochMs + (int64_t)(millis() - syncMillis);
}

uint32_t pktTotal = 0, pktCrc = 0, pktBad = 0, spamFirstTotal = 0, spamAllTotal = 0;
bool logFull = false;
bool radioOk = false;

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
  // first copies heard straight from the transmitter (not via a known repeater)
  uint32_t spamDirect;
  int32_t rssiSumDirect;
  int16_t rssiMaxDirect;
  float snrMaxDirect;
  uint32_t botDirect;
  int16_t botRssiMaxDirect;
  float lat, lon;  // where the stop was made (from the phone), 0/0 = unknown
  uint32_t spamProb;   // looked direct, no repeater copy confirmed it and none contradicted it
  int16_t rssiMaxProb;
  uint32_t spamAimed;  // first copies of the kind the arrow follows: the "of n" beside the direct count
};
#define MAX_STOPS 400
// A list that takes memory in pieces of 16 entries, when they are first used. As a plain array the 400 stops held
// 56 KB for good, and with Bluetooth loaded the Wi-Fi then ran out of memory and the board restarted.
template <class T, int N> struct Lazy {
  static const int C = 16;
  T* p[(N + C - 1) / C] = {};
  T none;  // stands in when there is no memory left
  bool room(int i) {
    if (i < 0 || i >= N) return false;
    if (!p[i / C]) p[i / C] = (T*)calloc(C, sizeof(T));
    return p[i / C] != nullptr;
  }
  T& operator[](int i) {
    if (room(i)) return p[i / C][i % C];
    memset((void*)&none, 0, sizeof(T));
    return none;
  }
  const T& operator[](int i) const {
    static const T zero = {};
    return i >= 0 && i < N && p[i / C] ? p[i / C][i % C] : zero;
  }
  int indexOf(const T* q) const {
    for (int k = 0; k < (N + C - 1) / C; k++)
      if (p[k] && q >= p[k] && q < p[k] + C) return k * C + (int)(q - p[k]);
    return -1;
  }
  void clear() {
    for (auto& q : p) { free(q); q = nullptr; }
  }
};
Lazy<Stop, MAX_STOPS> stops;
Lazy<mst::Levels, MAX_STOPS> stopLv;  // the last direct levels of every stop, for its middle value
mst::RadioId radioId;            // the frequency offset of the sender's own radio
int curStop = 0;   // the stop in use
int lastStop = 0;  // the newest one: coming back to a place goes on with its old stop
int leftStop = -1;  // the stop the board left by itself, for a GPS that jumps away and comes back
uint32_t leftMs = 0;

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

struct Recent {
  int64_t epoch;
  uint32_t ms;
  int16_t rssi;
  float snr;
  uint8_t hops;
  uint8_t hashSize;
  uint8_t chan;
  uint16_t ctLen;
  bool first;
  uint16_t copies;
  int stop;
  bool bot;
  bool direct;
  bool byPath;   // direct was decided from the path; hop = last hop of the first copy
  uint8_t hop;
  uint32_t seq;
};
uint32_t recvSeq = 0;
// Hash bytes seen being appended by repeaters (learned on air). A first copy whose last
// path hash is one of these was probably relayed, not heard straight from the sender.
bool relayHash[256];
// Repeaters are also learned from ordinary traffic: a hash that is the last hop of at least two
// different non-spam, non-bot packets is a real repeater. The spammer's fake path hashes only ever
// show up on spam, so they never get counted here.
uint8_t legitCount[256];
int16_t legitSeenIdx[256];
bool ignoreHash[256];   // repeaters the user listed as their own / nearby: copies via them are never "direct"
uint32_t confHop[256];  // when a direct reading last rested on this last hop (0 = never)
uint8_t undRing[8];     // last hops that turned out to be repeaters after all (for the phone page)
uint32_t undCount = 0;
// Which tracked messages the direct figures and the compass follow:
// 0 = all, 1 = bot posts only, 2 = spam only, other = spam of exactly this length
int aimSet = 0;
bool aimOk(int ctLen, bool bot) {
  if (!aimSet) return true;
  if (aimSet == 1) return bot;
  if (aimSet == 2) return !bot;
  return !bot && ctLen == aimSet;
}
// A first copy that looks direct waits here a few seconds. It counts as direct only when a
// repeater's copy of the same message follows that is the same path plus one hop, and no copy
// shows that the last hop of the first path was itself a repeater.
struct Pend {
  bool used, bot, hasPos, ext, relay, alone;  // alone: its offset says direct, its path does not
  uint8_t contra;  // 1 = another message came through the same last hop, 2 = its own copies show a repeater
  int32_t foff;
  uint8_t si, hop, hops;
  int stop;
  uint8_t key[12];
  uint32_t ms, seq;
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
#define MST_STOP_ENOUGH 10  // followed messages a stop needs before its direct count means much
#define PEND_N 6
#define PEND_MS 8000UL
Pend pend[PEND_N];
String ignStr = "";
uint16_t winMin = 240;      // the board's own compass uses readings of the last N minutes
uint8_t spamHashSize = 0;  // optional rule: channel messages with this path hash size count as spam (0 = off)
#define DIRECT_WARMUP_MS 180000UL  // listen this long after power-on before calling anything direct
bool stopsDirty = false;
uint32_t stopsSavedAt = 0;
#define RECENT_N 25
Recent recent[RECENT_N];
int recentCount = 0, recentHead = 0;

int16_t lastRssi = 0;
float lastSnr = 0;
uint8_t lastHops = 0;
uint32_t lastSpamMs = 0;
uint32_t botTotal = 0, lastBotMs = 0;
int16_t lastBotRssi = 0;
float lastBotSnr = 0;
char lastBotName[24] = "";
uint32_t ledOffAt = 0;
// How often each repeater hash shows up in the paths of first-copy spam. The spammer's fake hops are
// random, so the real repeaters near the source rise to the top.
uint16_t hopSpam[256], hopSpamLast[256];
uint32_t hopPkts = 0;
// last reception heard straight from the transmitter (for the big OLED screen)
uint32_t lastDirMs = 0;
int16_t lastDirRssi = 0;
bool lastDirBot = false;
uint32_t dirCount = 0;
int16_t dirBest = -200;
uint16_t batMv = 0;
uint8_t batPct = 0;
uint32_t batReadAt = 0;
size_t logMax = 600000;
bool lastSpamDirect = false;
// Board screens (PRG button: short press = next screen, hold 1 s = new stop)
#define N_SCREENS 8
uint8_t screen = 0;
uint32_t flashUntil = 0;
char flashMsg[22] = "";
// What the phone page last sent: its GPS fix and the result of the compass maths
struct Nav {
  bool fix, autoStops;
  int acc, spd, crs, n, brg, err, q, bbrg, brssi;
  long bdist, dstop;
  float lat, lon;
  // guide: the point to try next (kind 0 none, 1 = strongest spot, 2 = a step beyond it)
  int nkind, nbrg;
  int tcount, tactive;  // several senders: how many targets, and which one the guide follows
  long ndist;
  float nlat, nlon;
};
Nav nav;
uint32_t navMs = 0;
bool navFresh() { return navMs && millis() - navMs < 8000UL; }

// ---------------- own GNSS: connector on the V4, soldered module on the V3 ----------------
struct Gps { bool fix; float lat, lon, kmh, crs, hdop; int sats; uint32_t at; uint32_t bytes; } gps;
uint32_t phoneNavMs = 0;  // last position posted by the phone page
char nmea[100];
int nmeaLen = 0;
bool gpsFresh() { return gps.fix && millis() - gps.at < 5000UL; }
bool gpsSharp() { return gpsFresh() && gps.hdop < 6.0f; }  // good enough to write a position down
static double nmeaDeg(const char* f, const char* h) {
  double v = atof(f);
  int d = (int)(v / 100);
  double r = d + (v - d * 100) / 60.0;
  return (*h == 'S' || *h == 'W') ? -r : r;
}
extern int64_t syncEpochMs; extern uint32_t syncMillis; extern bool timeSynced; extern uint8_t timeSource;
static int64_t daysFromCivil(int y, int m, int d) {
  y -= m <= 2;
  int64_t era = (y >= 0 ? y : y - 399) / 400;
  unsigned yoe = (unsigned)(y - era * 400), doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1, doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return era * 146097 + (int64_t)doe - 719468;
}
uint32_t gpsGood = 0;     // sentences with a correct checksum
void nmeaLine(char* l) {
  char* star = strchr(l, '*');
  if (!star || l[0] != '$') return;
  uint8_t cs = 0;
  for (char* q = l + 1; q < star; q++) cs ^= (uint8_t)*q;
  if ((uint8_t)strtol(star + 1, nullptr, 16) != cs) return;
  gpsGood++;
  *star = 0;
  char* f[20];
  int n = 0;
  f[n++] = l;
  for (char* q = l; *q && n < 20; q++)
    if (*q == ',') { *q = 0; f[n++] = q + 1; }
  if (strlen(f[0]) < 6) return;
  const char* t = f[0] + 3;
  if (!strcmp(t, "GGA") && n > 8) {
    gps.sats = atoi(f[7]);
    gps.hdop = atof(f[8]);
    if (atoi(f[6]) > 0 && *f[2] && *f[4]) {
      gps.lat = nmeaDeg(f[2], f[3]);
      gps.lon = nmeaDeg(f[4], f[5]);
      gps.fix = true;
      gps.at = millis();
    } else gps.fix = false;
  } else if (!strcmp(t, "RMC") && n > 9 && *f[2] == 'A') {
    gps.kmh = atof(f[7]) * 1.852f;
    gps.crs = *f[8] ? atof(f[8]) : -1;
    if (strlen(f[1]) >= 6 && strlen(f[9]) == 6 && timeSource != 2) {
      int hh = (f[1][0] - '0') * 10 + f[1][1] - '0', mi = (f[1][2] - '0') * 10 + f[1][3] - '0', ss = (f[1][4] - '0') * 10 + f[1][5] - '0';
      int dd = (f[9][0] - '0') * 10 + f[9][1] - '0', mo = (f[9][2] - '0') * 10 + f[9][3] - '0', yy = 2000 + (f[9][4] - '0') * 10 + f[9][5] - '0';
      if (yy >= 2024 && mo >= 1 && mo <= 12) {
        syncEpochMs = (daysFromCivil(yy, mo, dd) * 86400LL + hh * 3600 + mi * 60 + ss) * 1000LL;
        syncMillis = millis();
        timeSynced = true;
        timeSource = 3;
      }
    }
  }
}
// Readings taken with the board's own GNSS, for the on-board signal compass (no phone needed)
#define PTS_MAX 400
mst::Pt pts[PTS_MAX];
mst::Pt selPts[PTS_MAX];
int nPts = 0;
int solAll = 0;          // readings in the compass window, direct and relayed
uint32_t solAt = 0;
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
  solAt = 0;
}
void addPoint(int16_t rssi, bool direct, bool bot) {
  if (gpsSharp()) addPointAt(gps.lat, gps.lon, millis(), rssi, direct, bot, 0, false);
}
// The arrow and the best spot come from direct readings only: a relayed reading measures the
// repeater that passed the message on, not the sender.
void navCompute() {
  uint32_t now = millis();
  int n = 0, k = 0;
  for (int i = 0; i < nPts; i++)
    if (now - pts[i].ms < winMin * 60000UL) {
      n++;
      if (pts[i].flags & 1) selPts[k++] = pts[i];
    }
  solAll = n;
  k = mst::pickTarget(selPts, k, gpsFresh(), gps.lat, gps.lon, nav.tcount, nav.tactive);
  mst::Solve o = mst::solve(selPts, k, gpsFresh(), gps.lat, gps.lon);
  nav.n = k;
  nav.brg = o.hasBrg ? (int)lroundf(o.brg) % 360 : -1;
  nav.err = (int)lroundf(o.err);
  nav.q = o.q;
  nav.bbrg = o.hasBest ? (int)lroundf(o.bestBrg) % 360 : -1;
  nav.bdist = (long)o.bestDist;
  nav.brssi = (int)lroundf(o.bestV);
  nav.nkind = o.hasPos ? o.nextKind : 0;
  nav.nlat = (float)o.nextLat;
  nav.nlon = (float)o.nextLon;
  nav.ndist = o.hasNext ? (long)o.nextDist : -1;
  nav.nbrg = o.hasNext ? (int)lroundf(o.nextBrg) % 360 : -1;
}
// The GNSS connector is wired differently between board revisions and modules, so the board looks
// for the module by itself: it listens (never transmits) on each data pin with each power polarity
// until bytes arrive, then tries the usual speeds until sentences are readable.
uint8_t gpsCombo = 0, gpsBaudIdx = 0;
bool gpsLocked = false;
uint32_t gpsTryAt = 0, gpsBytesAtTry = 0, gpsGoodAtTry = 0;
const uint32_t GPS_BAUDS[3] = {9600, 115200, 38400};
#ifdef BOARD_HELTEC_V4
#define GPS_COMBOS 4
int gpsPin() { return (gpsCombo & 1) ? GPS_TX_PIN : GPS_RX_PIN; }
bool gpsThere() { return true; }  // the screens always speak of the module
#else
const uint8_t GPS_PIN[] = GPS_PINS;
#define GPS_COMBOS (sizeof(GPS_PIN))
int gpsPin() { return GPS_PIN[gpsCombo]; }
bool gpsThere() { return gpsLocked; }  // without a module the screens ask for the phone, as before
#endif
void gpsOpen() {
  Serial1.end();
#ifdef BOARD_HELTEC_V4
  digitalWrite(GPS_EN_PIN, (gpsCombo & 2) ? HIGH : LOW);
#endif
  Serial1.begin(GPS_BAUDS[gpsBaudIdx], SERIAL_8N1, gpsPin(), -1);
  gpsTryAt = millis();
  gpsBytesAtTry = gps.bytes;
  gpsGoodAtTry = gpsGood;
}
bool gpsOff = false;  // V3: no module found, the port is closed until the next start
void gpsProbe() {
  if (gpsLocked || gpsOff || millis() - gpsTryAt < 4000UL) return;
  if (gpsGood > gpsGoodAtTry) { gpsLocked = true; return; }
#ifndef BOARD_HELTEC_V4
  // A module talks as soon as it has power. Five minutes are eight rounds over all pins.
  if (millis() > 300000UL && gps.bytes == gpsBytesAtTry) {
    gpsOff = true;
    Serial1.end();
    return;
  }
#endif
  if (gps.bytes - gpsBytesAtTry > 40) gpsBaudIdx = (gpsBaudIdx + 1) % 3;   // talking, unreadable: next speed
  else { gpsCombo = (gpsCombo + 1) % GPS_COMBOS; gpsBaudIdx = 0; }        // silent: next wiring
  gpsOpen();
}
void pollGps() {
  gpsProbe();
  int budget = gpsOff ? 0 : 300;
  while (budget-- > 0 && Serial1.available()) {
    char c = (char)Serial1.read();
    gps.bytes++;
    if (c == '$') nmeaLen = 0;
    if (c == '\n' || c == '\r') {
      if (nmeaLen > 6) { nmea[nmeaLen] = 0; nmeaLine(nmea); }
      nmeaLen = 0;
    } else if (nmeaLen < (int)sizeof(nmea) - 1) nmea[nmeaLen++] = c;
  }
  // without a phone page posting its position, the GNSS feeds the position screens
  if (gpsFresh() && !(phoneNavMs && millis() - phoneNavMs < 8000UL)) {
    nav.fix = true;
    nav.lat = gps.lat;
    nav.lon = gps.lon;
    nav.acc = (int)(gps.hdop * 5);
    nav.spd = (int)gps.kmh;
    nav.crs = gps.kmh >= 3 && gps.crs >= 0 ? (int)gps.crs : -1;
    nav.dstop = -1;
    if (!solAt || millis() - solAt > 2000UL) { solAt = millis(); navCompute(); }
    navMs = millis();
    if (gpsSharp() && stops[curStop].lat == 0 && stops[curStop].lon == 0) {
      stops[curStop].lat = gps.lat;
      stops[curStop].lon = gps.lon;
      stopsDirty = true;
    }
  }
}

void noteDirect(int16_t rssi, bool bot) {
  // a glance is enough while driving: the screen says so and the light stays on longer for a new best
  bool newBest = rssi > dirBest;
  snprintf(flashMsg, sizeof(flashMsg), "%s %d", newBest ? tr("BEST") : tr("DIRECT"), rssi);
  flashUntil = millis() + (newBest ? 2500 : 1500);
  digitalWrite(LED_PIN, HIGH);
  ledOffAt = millis() + (newBest ? 3000 : 800);
  dirCount++;
  if (rssi > dirBest) dirBest = rssi;
  lastDirRssi = rssi;
  lastDirMs = millis();
  lastDirBot = bot;
}

void hexOf(const uint8_t* b, int n, char* out);
String fmtEpoch(int64_t e);
void logLine(const String& line);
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
// numbers and returns how many there are, 0 = the stop in use is not one of them. Without a GPS on the
// board the phone page can give a stop its place; with no place at all there is no ranking.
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
}

void demoteHop(uint8_t b) {
  hitDrop(b);
  int n = 0;
  for (int i = 0; i < nPts; i++)
    if ((pts[i].flags & 5) == 5 && pts[i].hop == b && millis() - pts[i].ms < HOP_WIN_MS && !hitKept(pts[i].ms)) {
      pts[i].flags &= ~1;
      n++;
    }
  if (n) solAt = 0;
  for (int i = 0; i < PEND_N; i++)
    if (pend[i].used && pend[i].hop == b && !pend[i].contra) pend[i].contra = 1;
  for (int i = 0; i < RECENT_N; i++)
    if (recent[i].byPath && recent[i].direct && recent[i].hop == b) recent[i].direct = false;
  if (confHop[b] && millis() - confHop[b] < HOP_WIN_MS) {
    confHop[b] = 0;
    undRing[undCount++ % 8] = b;
    char hx[4];
    hexOf(&b, 1, hx);
    logLine(String("# UNDIRECT,") + hx + "," + n + "\n");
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

void newStop(const String& label, int64_t epoch, float lat, float lon);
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
    leave(was, own);
    placeNew = 2;
    return own;
  }
  if (lastStop >= MAX_STOPS - 21 || !stops.room(lastStop + 1)) return -1;
  int from0 = leftStop;  // newStop() forgets it
  newStop(String("auto ") + (lastStop + 1), epoch, (float)lat, (float)lon);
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
  if (!gpsThere()) return;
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
      lastSpamDirect = true;
    }
    noteDirect(q.rssi, q.bot);
    levelAdd(room ? q.stop : -1, q.rssi);
    hitAdd(q.hop, q.stop, q.rssi, q.bot, conf, q.ms, rad, q.foff);
    stopsDirty = true;
    if (!rad) confHop[q.hop] = millis() | 1;
    char keyHex[25];
    hexOf(q.key, 12, keyHex);
    String d = String("# DIRECT,") + fmtEpoch(q.epoch) + "," + keyHex + "," + q.rssi + "," + String(q.snr, 1) + ",";
    if (q.hasPos) d += String(q.lat, 6) + "," + String(q.lon, 6);
    else d += ",";
    d += conf ? ",1" : ",0";
    if (rad) d += ",R";  // recognised by the sender's frequency offset
    logLine(d + "\n");
    for (int i = 0; i < RECENT_N; i++)
      if (recent[i].seq == q.seq && recent[i].first) {
        recent[i].direct = true;
        recent[i].byPath = !rad;  // else it does not rest on that last hop
        recent[i].hop = q.hop;
      }
    logPlace(q.epoch, q.stop, q.hdop, q.sats);
  } else if (other) logLine(String("# OTHER,") + fmtEpoch(q.epoch) + "," + q.rssi + "," + q.foff + "\n");  // another radio than the sender
  if (q.hasPos) addPointAt(q.lat, q.lon, q.ms, q.rssi, ok, q.bot, q.hop, true);
  q.used = false;
}
void pendTick() {
  for (int i = 0; i < PEND_N; i++)
    if (pend[i].used && millis() - pend[i].ms > PEND_MS) pendFinish(pend[i]);
}

// Heltec V3 battery divider (x4.9) on GPIO1, switched by GPIO37. Board revisions differ in which
// level switches it on, so read both ways and keep the higher value.
void readBattery() {
  pinMode(BAT_CTRL_PIN, OUTPUT);
  digitalWrite(BAT_CTRL_PIN, LOW);
  delay(4);
  uint32_t a = analogReadMilliVolts(BAT_ADC_PIN);
  digitalWrite(BAT_CTRL_PIN, HIGH);
  delay(4);
  uint32_t b = analogReadMilliVolts(BAT_ADC_PIN);
  pinMode(BAT_CTRL_PIN, INPUT);
  uint32_t mv = (uint32_t)((a > b ? a : b) * 4.9f);
  if (mv < 2500 || mv > 5000) { batMv = 0; batPct = 0; return; }
  batMv = mv;
  static const uint16_t V[] = {3300, 3500, 3600, 3700, 3800, 4000, 4200};
  static const uint8_t P[] = {0, 8, 18, 35, 55, 80, 100};
  if (mv >= 4200) { batPct = 100; return; }
  if (mv <= 3300) { batPct = 0; return; }
  for (int i = 1; i < 7; i++)
    if (mv <= V[i]) { batPct = P[i - 1] + (uint32_t)(mv - V[i - 1]) * (P[i] - P[i - 1]) / (V[i] - V[i - 1]); return; }
}

// ---------------- Helpers ----------------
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
// The channel hash is the first byte of SHA-256 of the 16-byte key.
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
  size_t olen = 0;
  if (mbedtls_base64_decode(buf, sizeof(buf), &olen, (const uint8_t*)t.c_str(), t.length()) != 0) return false;
  if (olen != 16) return false;
  memcpy(key, buf, 16);
  return true;
}

void applySettings() {
  parseList(chanStr, true, nSpamChans, 16, spamChans, nullptr);
  parseList(lenStr, false, nSpamLens, 8, nullptr, spamLens);
  if (spamHashSize > 3) spamHashSize = 0;
  splitFolded(botName, botNames, nBotNames);
  {
    uint8_t ig[32];
    int nIg = 0;
    parseList(ignStr, true, nIg, 32, ig, nullptr);
    memset(ignoreHash, 0, sizeof(ignoreHash));
    for (int i = 0; i < nIg; i++) ignoreHash[ig[i]] = true;
  }
  splitFolded(kwStr, keywords, nKeywords);
  hasExtraKey = extraKeyStr.length() && parseKey(extraKeyStr, extraKey);
  if (hasExtraKey) {
    uint8_t h[32];
    mbedtls_sha256_ret(extraKey, 16, h, 0);
    extraChan = h[0];
  }
}

String sanitize(const String& in, size_t maxLen) {
  String o;
  for (size_t i = 0; i < in.length() && o.length() < maxLen; i++) {
    char c = in[i];
    if (isalnum((unsigned char)c) || c == ' ' || c == '-' || c == '_' || c == '.' || c == '/' || c == ':') o += c;
    else if ((unsigned char)c >= 0xC0) o += c;  // keep UTF-8 lead bytes (accents)
    else if ((unsigned char)c >= 0x80) o += c;  // and continuation bytes
    else o += ' ';
  }
  return o;
}

// keep only digits (hex digits if hex) and commas, for the channel/length lists
String listOnly(const String& in, bool hex) {
  String o;
  for (size_t i = 0; i < in.length() && o.length() < 80; i++) {
    char c = in[i];
    if (c == ',' || isdigit((unsigned char)c) || (hex && isxdigit((unsigned char)c))) o += (char)tolower(c);
  }
  return o;
}

void hexOf(const uint8_t* b, int n, char* out) {
  static const char* H = "0123456789abcdef";
  for (int i = 0; i < n; i++) {
    out[i * 2] = H[b[i] >> 4];
    out[i * 2 + 1] = H[b[i] & 15];
  }
  out[n * 2] = 0;
}

String fmtEpoch(int64_t e) {
  char b[24];
  snprintf(b, sizeof(b), "%lld", (long long)e);
  return String(b);
}

// ---------------- Logging ----------------
File logFile;

void logHeader() {
  logFile.print("epoch_ms,uptime_ms,stop,band,rssi,snr,len,route,ptype,hash_size,hops,path,"
                "transport1,channel,ct_len,spam,first_copy,copies,key,sender,bot,direct,lat,lon,foff_hz\n");
  logFile.flush();
}

void openLog() {
  logFile = LittleFS.open(LOG_PATH, "a");
  if (logFile && logFile.size() == 0 && !LittleFS.exists(LOG_OLD_PATH)) logHeader();
}

#ifndef BOARD_HELTEC_V4
// Up to 3.5.4 the V3 log had no position columns. A log that goes on after the update gets the new
// header line once, so whatever reads it knows which columns follow.
void logColumns(bool had) {
  prefs.begin("mst", false);
  bool done = prefs.getInt("lcol", 0) == 2;
  if (!done) prefs.putInt("lcol", 2);
  prefs.end();
  if (!done && had && logFile) logHeader();
}
#endif

bool spaceOk() {
  size_t freeB = LittleFS.totalBytes() - LittleFS.usedBytes();
  logFull = freeB < MIN_FREE_BYTES;
  return !logFull;
}

// The log is kept in two halves. When the current half is full the older half is deleted, so a long
// run never fills the flash and the newest data is always kept. Downloads get both halves joined.
void rotateLog() {
  logGen++;
  logFile.close();
  LittleFS.remove(LOG_OLD_PATH);
  LittleFS.rename(LOG_PATH, LOG_OLD_PATH);
  openLog();
  if (logFile) {
    logFile.print(String("# ROTATE,") + fmtEpoch(nowEpochMs()) + "," + millis() + "\n");
    logFile.flush();
  }
}

void logLine(const String& line) {
  if (!logFile) return;
  if (logFile.size() > logMax || !spaceOk()) rotateLog();  // also when an older, larger log filled the flash
  if (!logFile || !spaceOk()) return;
  logFile.print(line);
  logFile.flush();
}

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
  int at = stops.indexOf(&s);
  if (at >= 0) memset(&stopLv[at], 0, sizeof(mst::Levels));
}

// Stops are kept in flash so a restart (power bank, USB) doesn't lose them.
void saveStops() {
  File f = LittleFS.open(STOPS_PATH, "w");
  if (!f) return;
  uint32_t hdr[3] = {STOPS_MAGIC, (uint32_t)sizeof(Stop), (uint32_t)lastStop};
  f.write((const uint8_t*)hdr, sizeof(hdr));
  for (int i = 0; i <= lastStop; i++) f.write((const uint8_t*)&stops[i], sizeof(Stop));
  uint32_t lm = LEVELS_MAGIC;  // behind the stops, where older firmware does not look
  f.write((const uint8_t*)&lm, sizeof(lm));
  for (int i = 0; i <= lastStop; i++) f.write((const uint8_t*)&stopLv[i], sizeof(mst::Levels));
  f.close();
  stopsDirty = false;
  stopsSavedAt = millis();
}

bool loadStops() {
  File f = LittleFS.open(STOPS_PATH, "r");
  if (!f) return false;
  uint32_t hdr[3];
  bool ok = f.read((uint8_t*)hdr, sizeof(hdr)) == sizeof(hdr) && hdr[0] == STOPS_MAGIC && hdr[1] == sizeof(Stop) &&
            hdr[2] < MAX_STOPS;
  for (int i = 0; ok && i <= (int)hdr[2]; i++) ok = stops.room(i) && f.read((uint8_t*)&stops[i], sizeof(Stop)) == sizeof(Stop);
  stopLv.clear();
  uint32_t lm = 0;
  if (ok && f.read((uint8_t*)&lm, sizeof(lm)) == sizeof(lm) && lm == LEVELS_MAGIC)
    for (int i = 0; i <= (int)hdr[2]; i++)
      if (!stopLv.room(i) || f.read((uint8_t*)&stopLv[i], sizeof(mst::Levels)) != sizeof(mst::Levels)) break;
  for (int i = 0; ok && i <= (int)hdr[2]; i++)
    if (stopLv[i].n > MST_LEVELS || stopLv[i].head >= MST_LEVELS) memset(&stopLv[i], 0, sizeof(mst::Levels));
  f.close();
  if (!ok) return false;
  curStop = lastStop = hdr[2];
  for (int i = 0; i <= lastStop; i++) stops[i].startMs = millis();
  return true;
}

void newStop(const String& label, int64_t epoch, float lat, float lon) {
  if (lastStop >= MAX_STOPS - 1 || !stops.room(lastStop + 1)) return;
  curStop = ++lastStop;
  leftStop = -1;
  Stop& s = stops[curStop];
  initStop(s, label, epoch ? epoch : nowEpochMs());
  s.lat = lat;
  s.lon = lon;
  logLine(String("# STOP,") + curStop + "," + fmtEpoch(s.epoch) + "," + millis() + "," + s.label + "," +
          (lat || lon ? String(lat, 6) + "," + String(lon, 6) : String(",")) + "\n");
  saveStops();
}

// ---------------- Clock from the mesh ----------------
// Channel messages and adverts carry the sender's clock. Most nodes are right, some are way off,
// so the board takes the median of recent samples and only trusts it when most of them agree.
// The phone's clock always wins when the page is open.
#define TS_N 15
int64_t tsOff[TS_N];
int tsCount = 0, tsHead = 0;
void addTimeSample(uint32_t ts) {
  if (timeSource >= 2) return;  // the phone (2) or the GNSS (3) already set the clock
  if (ts < 1735689600UL || ts > 2100000000UL) return;  // before 2025 or nonsense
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
  if (agree * 3 < tsCount * 2) return;  // need two thirds within 2 minutes of the median
  bool first = (timeSource == 0);
  syncEpochMs = med;
  syncMillis = 0;
  timeSynced = true;
  timeSource = 1;
  if (first) {
    for (int i = 0; i <= lastStop; i++)
      if (stops[i].epoch == 0) stops[i].epoch = med + (int64_t)stops[i].startMs;
    logLine(String("# MESHTIME,") + fmtEpoch(nowEpochMs()) + "," + millis() + "," + agree + "/" + tsCount + "\n");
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
  if (p.route == 0 || p.route == 3) {  // transport codes present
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

// returns index into seen[], sets isNew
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

// ---------------- Public channel decoding ----------------
// Decrypts a Public channel message (AES-128-ECB) and returns the sender name.
// Plaintext: 4-byte timestamp, 1 flag byte, then "name: text".
uint32_t decTs = 0;  // sender clock of the last decoded message
bool decodeChannel(const uint8_t* key, const uint8_t* ct, int ctLen, String& sender, String& text) {
  if (ctLen < 16 || ctLen > 240 || (ctLen % 16) != 0) return false;
  uint8_t pt[241];
  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_dec(&aes, key, 128);
  for (int i = 0; i < ctLen; i += 16) mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_DECRYPT, ct + i, pt + i);
  mbedtls_aes_free(&aes);
  pt[ctLen] = 0;
  if (ctLen < 8) return false;
  const char* txt = (const char*)pt + 5;
  decTs = (uint32_t)pt[0] | ((uint32_t)pt[1] << 8) | ((uint32_t)pt[2] << 16) | ((uint32_t)pt[3] << 24);
  const char* colon = strstr(txt, ": ");
  if (!colon || colon == txt || colon - txt > 40) return false;
  sender = "";
  for (const char* c = txt; c < colon; c++) sender += *c;
  text = String(colon + 2);
  return true;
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
    else if ((b[i] & 0xF8) == 0xF0 && i + 3 < n) { cp = 0x1F000; l = 4; }  // emoji etc: ignored
    else { cp = '?'; }
    i += l;
    char c = 0;
    if (cp < 0x80) c = (char)tolower((int)cp);
    else if (cp >= 0xFF21 && cp <= 0xFF3A) c = 'a' + (cp - 0xFF21);  // full-width A-Z
    else if (cp >= 0xFF41 && cp <= 0xFF5A) c = 'a' + (cp - 0xFF41);  // full-width a-z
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

// Comma-separated list typed by the user: keep commas, drop quotes, backslashes and control characters
String listText(const String& in, size_t maxLen) {
  String o;
  for (size_t i = 0; i < in.length() && o.length() < maxLen; i++) {
    char c = in[i];
    if (c == '"' || c == '\\' || ((unsigned char)c < 0x20)) o += ' ';
    else o += c;
  }
  return o;
}

// CSV-safe copy of a sender name (no commas, quotes or control characters)
String csvName(const String& in) {
  String o;
  for (size_t i = 0; i < in.length() && o.length() < 40; i++) {
    char c = in[i];
    if (c == ',' || c == '"' || c == '\\' || c == '\n' || c == '\r' || ((unsigned char)c < 0x20)) o += ' ';
    else o += c;
  }
  return o;
}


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

  // path as text, hashes separated by '.'
  String pathTxt;
  char hx[8];
  for (int h = 0; h < p.hops; h++) {
    hexOf(p.path + h * p.hashSize, p.hashSize, hx);
    if (h) pathTxt += '.';
    pathTxt += hx;
  }

  bool grp = (p.ptype == 5) && p.payloadLen >= 3;
  uint8_t chan = grp ? p.payload[0] : 0;
  int ctLen = grp ? p.payloadLen - 3 : 0;
  bool spam = grp && isSpamChan(chan) && isSpamLen(ctLen);
  bool byHashRule = false;
  if (!spam && grp && spamHashSize && p.hops > 0 && p.hashSize == spamHashSize) {
    spam = true;
    byHashRule = true;
  }

  // Readable channels (Public, plus the optional extra key): read the sender, spot the bot
  String sender, text;
  bool bot = false;
  bool readable = false;
  if (grp && chan == PUBLIC_CHAN) readable = decodeChannel(PUBLIC_KEY, p.payload + 3, ctLen, sender, text);
  if (!readable && grp && hasExtraKey && chan == extraChan)
    readable = decodeChannel(extraKey, p.payload + 3, ctLen, sender, text);
  if (readable) {
    bot = isBotName(sender) || hasKeyword(text);
    if (bot) spam = false;  // count it as bot, not as spam
    else if (byHashRule) spam = false;  // a readable message from someone else is ordinary traffic
  }

  // de-duplicate copies of the same packet (same payload start)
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
    // a later copy = first path + hashes added by repeaters: learn those repeaters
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
  // likely heard straight from the transmitter: first copy whose last hop is not a known repeater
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
        q.stop = curStop;
        q.hop = lastHop;
        q.relay = relayHash[q.hop] || legitCount[q.hop] >= 2;
        q.hops = p.hops;
        memcpy(q.key, key, 12);
        q.ms = millis();
        q.seq = recvSeq + 1;  // the entry this message gets in the recent list below
        q.epoch = nowEpochMs();
        q.rssi = rssi;
        q.snr = snr;
        q.wasMax = bot ? stops[curStop].botRssiMax : stops[curStop].rssiMax;
        q.wasSnr = bot ? stops[curStop].botSnrMax : stops[curStop].snrMax;
        q.wasHops = stops[curStop].minHops;
        q.hasPos = gpsSharp();
        q.lat = gps.lat;
        q.lon = gps.lon;
        q.hdop = gpsFresh() ? gps.hdop : 99;
        q.sats = (uint8_t)gps.sats;
      }
    }
  }
  // clock samples: decoded channel messages and adverts (first copies only)
  if (isNew && readable) addTimeSample(decTs);
  if (isNew && p.ptype == 4 && p.payloadLen >= 36)
    addTimeSample((uint32_t)p.payload[32] | ((uint32_t)p.payload[33] << 8) | ((uint32_t)p.payload[34] << 16) |
                  ((uint32_t)p.payload[35] << 24));

  char keyHex[25];
  hexOf(key, 12, keyHex);

  String line;
  line.reserve(220);
  line += fmtEpoch(nowEpochMs());
  line += ',';
  line += millis();
  line += ',';
  line += curStop;
  line += ',';
  line += band.mhz;
  line += ',';
  // Signal strength is recorded for tracked messages only, so the log cannot be used
  // to map repeaters or ordinary users.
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
  line += pathTxt;
  line += ',';
  if (p.route == 0 || p.route == 3) {
    char t[6];
    snprintf(t, sizeof(t), "%04X", p.t1);
    line += t;
  }
  line += ',';
  if (grp) {
    char c[3];
    hexOf(&chan, 1, c);
    line += c;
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
  line += keyHex;
  line += ',';
  line += csvName(sender);
  line += ',';
  line += bot ? 1 : 0;
  line += ',';
  line += direct ? 1 : cand ? 2 : 0;  // 2 = waits for confirmation, see the "# DIRECT" lines
  if ((spam || bot) && isNew && !cand && aimed) addPoint(rssi, direct, bot);
  // position only for tracked messages
  line += ',';
  if ((spam || bot) && gpsSharp()) line += String(gps.lat, 6);
  line += ',';
  if ((spam || bot) && gpsSharp()) line += String(gps.lon, 6);
  // tracked messages only, like the signal strength
  line += ',';
  if (spam || bot) line += foff;
  line += '\n';
  logLine(line);

  // no made-up hops: settled now, so the stop is made before the message is counted
  bool room = !(isNew && direct && (spam || bot) && gpsSharp()) || placeStop(curStop, gps.lat, gps.lon, nowEpochMs()) >= 0;
  if (isNew && direct && (spam || bot)) logPlace(nowEpochMs(), curStop, gpsFresh() ? gps.hdop : 99, gps.sats);
  if (bot) {
    Stop& st = stops[curStop];
    if (isNew) {
      botTotal++;
      st.botFirst++;
      if (rssi > st.botRssiMax) st.botRssiMax = rssi;
      if (snr > st.botSnrMax) st.botSnrMax = snr;
      lastBotRssi = rssi;
      lastBotSnr = snr;
      lastBotMs = millis();
      String nm = csvName(sender);
      strncpy(lastBotName, nm.c_str(), sizeof(lastBotName) - 1);
      if (direct) {
        st.botDirect++;
        if (rssi > st.botRssiMaxDirect) st.botRssiMaxDirect = rssi;
        noteDirect(rssi, true);
        levelAdd(room ? curStop : -1, rssi);
      }
      stopsDirty = true;
    }
    Recent& r = recent[recentHead];
    r.epoch = nowEpochMs();
    r.ms = millis();
    r.rssi = rssi;
    r.snr = snr;
    r.hops = p.hops;
    r.hashSize = p.hashSize;
    r.chan = chan;
    r.ctLen = ctLen;
    r.first = isNew;
    r.copies = s.copies;
    r.stop = curStop;
    r.bot = true;
    r.direct = direct;
    r.byPath = false;
    r.hop = 0;
    r.seq = ++recvSeq;
    recentHead = (recentHead + 1) % RECENT_N;
    if (recentCount < RECENT_N) recentCount++;
    digitalWrite(LED_PIN, HIGH);
    ledOffAt = millis() + 1500;  // long blink for the bot
  }

  if (spam) {
    spamAllTotal++;
    Stop& st = stops[curStop];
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
      lastSpamDirect = direct;
      if (direct) {
        st.spamDirect++;
        st.rssiSumDirect += rssi;
        if (rssi > st.rssiMaxDirect) st.rssiMaxDirect = rssi;
        if (snr > st.snrMaxDirect) st.snrMaxDirect = snr;
        noteDirect(rssi, false);
        levelAdd(room ? curStop : -1, rssi);
      }
      if (p.hops > 0) {
        bool once[256];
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
    }
    stopsDirty = true;
    Recent& r = recent[recentHead];
    r.epoch = nowEpochMs();
    r.ms = millis();
    r.rssi = rssi;
    r.snr = snr;
    r.hops = p.hops;
    r.hashSize = p.hashSize;
    r.chan = chan;
    r.ctLen = ctLen;
    r.first = isNew;
    r.copies = s.copies;
    r.stop = curStop;
    r.bot = false;
    r.direct = direct;
    r.byPath = false;
    r.hop = 0;
    r.seq = ++recvSeq;
    recentHead = (recentHead + 1) % RECENT_N;
    if (recentCount < RECENT_N) recentCount++;
    digitalWrite(LED_PIN, HIGH);
    ledOffAt = millis() + 150;
  }
}

// ---------------- OLED ----------------
// Text in the font in use. The fonts have the western letters; the Polish ones are put together here.
void ds(int x, int y, const char* s) {
  const char* p = s;
  while (*p && ((uint8_t)*p & 0xF0) != 0x80) p++;
  if (!*p) {
    oled.drawStr(x, y, s);
    return;
  }
  int w = oled.getStrWidth("M");
  // sizes of the fonts 6x10, 9x15 and 10x20: capital letters, small letters, thickness of a mark
  int H = w < 9 ? 7 : w == 9 ? 10 : 13, h = w < 9 ? 5 : w == 9 ? 7 : 9, k = w < 9 ? 1 : 2;
  for (; *s; s++, x += w) {
    uint8_t c = (uint8_t)*s;
    char b[2] = {(char)c, 0};
    if ((c & 0xF0) != 0x80) {
      oled.drawStr(x, y, b);
      continue;
    }
    b[0] = MST_PL_BASE[c & 15];
    oled.drawStr(x, y, b);
    bool up = c & 8;
    int top = y - (up ? H : h), mid = x + (w - 1) / 2;
    switch (c & 7) {
      case 0: case 2:  // ogonek
        oled.drawBox(mid + k, y, k, k);
        oled.drawBox(mid + 2 * k, y + k, k, k);
        break;
      case 3:  // stroke
        oled.drawBox(up ? x + k : mid + k, y - H / 2 - k, k, k);
        oled.drawBox(up ? x : mid - k, y - H / 2, k, k);
        if (up) oled.drawBox(x + 2 * k, y - H / 2 - 2 * k, k, k);
        break;
      case 7:  // dot
        oled.drawBox(mid, top - 2 * k, k, k);
        break;
      default:  // acute
        oled.drawBox(mid + k, top - 3 * k + (up ? k : 0), k, k);
        oled.drawBox(mid, top - 2 * k + (up ? k : 0), k, k);
    }
  }
}
// A short message in the largest letters that fit.
void drawFlash(const char* s) {
  int n = strlen(s);
  oled.setFont(n * 10 <= 128 ? u8g2_font_10x20_tf : n * 9 <= 128 ? u8g2_font_9x15_tf : u8g2_font_6x10_tf);
  ds((128 - n * oled.getStrWidth("M")) / 2, 38, s);
}

const char* dirName8(int b) {
  static const char* D[] = {"N", "NE", "E", "SE", "S", "SW", "W", "NW"};
  return tr(D[((b % 360 + 360) % 360 * 2 + 45) / 90 % 8]);
}

// Screen 2: the last signal in large digits
void drawBig(bool dirNow, const char* bt) {
  char l[32];
  if (!dirNow && !lastSpamMs) {
    ds(0, 9, tr("SIGNAL 2/8"));
    ds(0, 36, tr("waiting for spam..."));
    oled.sendBuffer();
    return;
  }
  int16_t v = dirNow ? lastDirRssi : lastRssi;
  uint32_t ago = (millis() - (dirNow ? lastDirMs : lastSpamMs)) / 1000;
  if (dirNow) snprintf(l, sizeof(l), tr("DIRECT %s %lus"), lastDirBot ? "BOT" : "SPAM", (unsigned long)ago);
  else snprintf(l, sizeof(l), tr("relayed h%u %lus"), lastHops, (unsigned long)ago);
  strlcat(l, bt, sizeof(l));
  ds(0, 9, l);
  oled.setFont(u8g2_font_logisoso30_tn);
  snprintf(l, sizeof(l), "%d", v);
  int tw = oled.getStrWidth(l);
  ds(0, 47, l);
  oled.setFont(u8g2_font_6x10_tf);
  ds(tw + 4, 47, "dBm");
  if (dirNow) {
    int ax = 112, ay = 30;
    int trend = stopTrend();
    if (trend > 0) oled.drawTriangle(ax, ay - 12, ax - 10, ay + 4, ax + 10, ay + 4);        // stronger: arrow up
    else if (trend < 0) oled.drawTriangle(ax, ay + 6, ax - 10, ay - 10, ax + 10, ay - 10);  // weaker: arrow down
    else oled.drawBox(ax - 9, ay - 4, 18, 4);                                                  // steady
    const mst::Levels& lv = stopLv[curStop];
    if (lv.n) snprintf(l, sizeof(l), tr("S%d mid %d n%d/%d"), curStop, lv.mid(), lv.n, MST_ENOUGH);
    else snprintf(l, sizeof(l), tr("S%d best before %d"), curStop, dirBest);
  } else {
    snprintf(l, sizeof(l), tr("direct: none yet  S%d"), curStop);
  }
  ds(0, 63, l);
  oled.sendBuffer();
}

// Screen 3: this stop against the one before it: two places, or two directions of a direction finder
void drawCompare() {
  ds(0, 9, tr("COMPARE 3/8"));
  mst::CompareText t;
  compareNow(t);
  for (int i = 0; i < 5; i++) ds(0, 20 + i * 11 - (i > 2 ? 1 : 0), t.l[i == 4 && !t.dirs ? (stopLv[curStop].n < MST_ENOUGH ? 4 : 5) : i]);
  oled.sendBuffer();
}

// Screen 4: arrow to where the signal rises, worked out by the phone page from its GPS readings.
// Up on the screen is your direction of travel while you move, otherwise North.
void drawCompass() {
  char l[32];
  bool rel = navFresh() && nav.crs >= 0;
  ds(0, 9, rel ? tr("COMPASS 4/8  up=ahead") : tr("COMPASS 4/8  up=North"));
  const int cx = 26, cy = 38, r = 22;
  oled.drawCircle(cx, cy, r);
  if (!navFresh() && gpsThere()) {
    ds(54, 24, gps.bytes ? tr("no GPS fix") : tr("no GPS data"));
    ds(54, 36, tr("needs open"));
    ds(54, 48, tr("sky, or use"));
    ds(54, 60, tr("phone page"));
    oled.sendBuffer();
    return;
  }
  if (!navFresh()) {
    ds(54, 24, tr("phone silent"));
    ds(54, 36, tr("open page,"));
    ds(54, 48, tr("GPS on, keep"));
    ds(54, 60, tr("screen on"));
    oled.sendBuffer();
    return;
  }
  int base = rel ? nav.crs : 0;
  if (!rel) ds(cx - 2, cy - r + 9, "N");
  if (nav.brg >= 0) {
    float a = (nav.brg - base) * DEG_TO_RAD;
    int tx = cx + (int)(sinf(a) * (r - 3)), ty = cy - (int)(cosf(a) * (r - 3));
    int bx = cx - (int)(sinf(a) * 10), by = cy + (int)(cosf(a) * 10);
    oled.drawLine(bx, by, tx, ty);
    float a1 = a + 2.6f, a2 = a - 2.6f;
    oled.drawTriangle(tx, ty, tx + (int)(sinf(a1) * 10), ty - (int)(cosf(a1) * 10), tx + (int)(sinf(a2) * 10), ty - (int)(cosf(a2) * 10));
    snprintf(l, sizeof(l), "%d %s", nav.brg, dirName8(nav.brg));
    ds(56, 21, l);
    snprintf(l, sizeof(l), "+-%d %s", nav.err, nav.q >= 3 ? tr("good") : nav.q == 2 ? tr("fair") : tr("weak"));
    ds(56, 32, l);
  } else {
    oled.drawDisc(cx, cy, 2);
    if (!nav.fix) ds(56, 21, tr("no GPS fix"));
    else if (nav.n < 6) { snprintf(l, sizeof(l), tr("direct %d/6"), nav.n); ds(56, 21, l); }
    else ds(56, 21, tr("spread out"));
    bool own = !(phoneNavMs && millis() - phoneNavMs < 8000UL);
    if (own && nav.fix && nav.n < 6 && solAll > nav.n) ds(56, 32, tr("relayed only"));
    else
    ds(56, 32, tr("keep moving"));
  }
  if (nav.bbrg >= 0) {
    float a = (nav.bbrg - base) * DEG_TO_RAD;
    if (nav.bdist > 25) oled.drawDisc(cx + (int)(sinf(a) * r), cy - (int)(cosf(a) * r), 3);
    snprintf(l, sizeof(l), tr("best %ddBm"), nav.brssi);
    ds(56, 47, l);
    if (nav.bdist <= 25) snprintf(l, sizeof(l), tr("is here"));
    else snprintf(l, sizeof(l), "%ldm %s", nav.bdist, dirName8(nav.bbrg));
    ds(56, 58, l);
  }
  oled.sendBuffer();
}

// Screen 5: one instruction for the road, the point to try next and how far it is
void drawGuide() {
  char l[32];
  ds(0, 9, tr("GUIDE 5/8"));
  if (nav.tcount > 1) {  // several senders: which one the guide follows now
    snprintf(l, sizeof(l), "T%d/%d", nav.tactive > 9 ? 9 : nav.tactive, nav.tcount > 9 ? 9 : nav.tcount);
    ds(104, 9, l);
  }
  if (!navFresh()) {
    if (gpsThere()) {
      ds(0, 24, gps.bytes ? tr("no GPS fix: needs") : tr("no GPS data: needs"));
      ds(0, 36, tr("open sky, or use the"));
      ds(0, 48, tr("phone page "));
    } else {
      ds(0, 24, tr("phone silent: open"));
      ds(0, 36, tr("the page, GPS on,"));
      ds(0, 48, tr("keep its screen on"));
    }
    oled.sendBuffer();
    return;
  }
  if (!nav.nkind || nav.ndist < 0) {
    ds(0, 24, tr("NO DIRECT SIGNAL YET"));
    ds(0, 40, tr("keep moving"));
    snprintf(l, sizeof(l), tr("direct %d"), nav.n);
    ds(0, 62, l);
    oled.sendBuffer();
    return;
  }
  bool here = nav.ndist <= 40;
  ds(0, 20, here ? (nav.nkind == 2 ? tr("AT THE POINT: wait") : tr("AT STRONGEST SPOT")) : nav.nkind == 2 ? tr("GO TO NEXT POINT") : tr("GO BACK TO STRONGEST"));
  if (here) {
    oled.setFont(u8g2_font_10x20_tf);
    ds(0, 46, tr("HERE"));
  } else {
    long d = nav.ndist < 9950 ? (nav.ndist + 5) / 10 * 10 : (nav.ndist + 500) / 1000;
    snprintf(l, sizeof(l), "%ld", d);
    oled.setFont(u8g2_font_logisoso30_tn);
    ds(0, 53, l);
    int w = oled.getStrWidth(l);
    oled.setFont(u8g2_font_6x10_tf);
    ds(w + 3, 53, nav.ndist < 9950 ? "m" : "km");
    ds(w + 3, 40, dirName8(nav.nbrg));
  }
  oled.setFont(u8g2_font_6x10_tf);
  const int cx = 112, cy = 37, r = 14;
  oled.drawCircle(cx, cy, r);
  if (here) oled.drawDisc(cx, cy, 3);
  else {
    // a slim arrow: point on the rim, short barbs, and a tail through the centre
    float a = (nav.nbrg - (nav.crs >= 0 ? nav.crs : 0)) * DEG_TO_RAD, a1 = a + 0.9f, a2 = a - 0.9f;
    int tx = cx + (int)(sinf(a) * (r - 2)), ty = cy - (int)(cosf(a) * (r - 2));
    oled.drawTriangle(tx, ty, cx + (int)(sinf(a1) * (r / 2)), cy - (int)(cosf(a1) * (r / 2)), cx + (int)(sinf(a2) * (r / 2)), cy - (int)(cosf(a2) * (r / 2)));
    oled.drawLine(cx - (int)(sinf(a) * (r - 4)), cy + (int)(cosf(a) * (r - 4)), tx, ty);
  }
  snprintf(l, sizeof(l), "%.5f,%.5f", nav.nlat, nav.nlon);
  ds(0, 63, l);
  oled.sendBuffer();
}

// Screen 6: the phone's GPS
void drawGps(const char* bt) {
  char l[32];
  if (!navFresh() && (gpsThere() || gps.bytes > 40)) {  // V3: also when a module talks but can not be read yet
    ds(0, 9, "GPS 6/8");
    if (gpsLocked) {
      snprintf(l, sizeof(l), tr("GNSS: no fix, %d sats"), gps.sats);
      ds(0, 24, l);
      ds(0, 36, tr("Needs open sky. The"));
      ds(0, 48, tr("phone page can give"));
    } else {
      ds(0, 24, tr("GNSS: searching module"));
#ifdef BOARD_HELTEC_V4
      snprintf(l, sizeof(l), "pin %d pwr %d", gpsPin(), (gpsCombo & 2) ? 1 : 0);
#else
      snprintf(l, sizeof(l), "pin %d", gpsPin());
#endif
      ds(0, 36, l);
      snprintf(l, sizeof(l), "%lu baud", (unsigned long)GPS_BAUDS[gpsBaudIdx]);
      ds(0, 48, l);
    }
    snprintf(l, sizeof(l), "bytes %lu ok %lu", (unsigned long)gps.bytes, (unsigned long)gpsGood);
    ds(0, 60, l);
    oled.sendBuffer();
    return;
  }
  if (!navFresh()) {
    ds(0, 9, tr("GPS 6/8  no module"));
    ds(0, 24, tr("no phone data"));
    ds(0, 36, tr("Open the page in"));
    ds(0, 48, tr("Chrome, turn GPS on,"));
    ds(0, 60, tr("then Pocket mode."));
    oled.sendBuffer();
    return;
  }
  if (!(phoneNavMs && millis() - phoneNavMs < 8000UL)) snprintf(l, sizeof(l), "GPS 6/8 gps %dsat%s", gps.sats, bt);
  else snprintf(l, sizeof(l), tr("GPS 6/8 phone %lus%s"), (unsigned long)((millis() - navMs) / 1000), bt);
  ds(0, 9, l);
  if (nav.fix) snprintf(l, sizeof(l), "fix +-%dm  %d km/h", nav.acc, nav.spd < 0 ? 0 : nav.spd);
  else snprintf(l, sizeof(l), tr("no GPS fix yet"));
  ds(0, 20, l);
  if (nav.fix) {
    snprintf(l, sizeof(l), "%.5f %.5f", nav.lat, nav.lon);
    ds(0, 31, l);
  }
  if (nav.crs >= 0) snprintf(l, sizeof(l), tr("course %d %s"), nav.crs, dirName8(nav.crs));
  else snprintf(l, sizeof(l), tr("course -- (standing)"));
  ds(0, 42, l);
  snprintf(l, sizeof(l), tr("readings %d"), nav.n);
  ds(0, 53, l);
  if (gpsFresh() && !(phoneNavMs && millis() - phoneNavMs < 8000UL)) snprintf(l, sizeof(l), tr("S%d new one at %dm"), curStop, PLACE_M);
  else if (nav.autoStops && nav.dstop >= 0) snprintf(l, sizeof(l), tr("S%d auto, %ldm ago"), curStop, nav.dstop);
  else snprintf(l, sizeof(l), nav.autoStops ? tr("S%d  auto stops on") : tr("S%d  auto stops off"), curStop);
  ds(0, 63, l);
  oled.sendBuffer();
}

// Screen 8: Bluetooth
void drawBt() {
  char l[32];
  ds(0, 9, "BLUETOOTH 8/8");
  if (!ble.ok) {
    ds(0, 30, tr("did not start."));
    ds(0, 42, tr("Wi-Fi still works."));
  } else if (!ble.on) {
    ds(0, 20, tr("off"));
    ds(0, 42, tr("Hold the button 1 s"));
    ds(0, 53, tr("to switch it on."));
  } else {
    ds(0, 20, ble.secure ? tr("phone connected") : ble.conn ? tr("phone needs a code") : tr("waiting for phone"));
    snprintf(l, sizeof(l), tr("name %s"), ble.name);
    ds(0, 31, l);
    ds(0, 42, "meshspamtracker.org");
    snprintf(l, sizeof(l), tr("page %s, in Chrome"), BOARD_NAME);
    ds(0, 53, l);
    ds(0, 63, tr("1s off, 8s forget"));
  }
  oled.sendBuffer();
}

// The code a phone has to type, over every other screen
void drawPair() {
  char l[12];
  ds(0, 10, tr("BLUETOOTH PAIRING"));
  oled.setFont(u8g2_font_logisoso30_tn);
  snprintf(l, sizeof(l), "%06lu", (unsigned long)ble.code);
  ds((128 - oled.getStrWidth(l)) / 2, 47, l);
  oled.setFont(u8g2_font_6x10_tf);
  ds(0, 62, tr("type it on the phone"));
  oled.sendBuffer();
}

// The phone still has a key from before, over every other screen
void drawOldKey() {
  ds(0, 9, tr("BLUETOOTH: OLD KEY"));
  ds(0, 22, tr("Remove this board in"));
  ds(0, 33, tr("the phone's Bluetooth"));
  ds(0, 44, tr("settings. Then"));
  ds(0, 55, tr("connect again."));
  oled.sendBuffer();
}

// Screen 7: repeaters seen most in spam paths
void drawHops() {
  char l[32];
  ds(0, 9, tr("TOP REPEATERS 7/8"));
  bool used[256];
  memset(used, 0, sizeof(used));
  int row = 0;
  for (; row < 5; row++) {
    int bi = -1;
    for (int i = 0; i < 256; i++)
      if (!used[i] && hopSpam[i] && (bi < 0 || hopSpam[i] > hopSpam[bi])) bi = i;
    if (bi < 0) break;
    used[bi] = true;
    snprintf(l, sizeof(l), "%02x  %3lu%%  %s %u", bi, (unsigned long)(hopPkts ? hopSpam[bi] * 100UL / hopPkts : 0), tr("last"), hopSpamLast[bi]);
    ds(0, 19 + row * 11, l);
  }
  if (!row) ds(0, 36, tr("no spam heard yet"));
  oled.sendBuffer();
}

uint32_t splashUntil = 0;  // the start screen with the version stays until then, or until the button
void drawOled() {
  if (splashUntil) {
    if ((int32_t)(splashUntil - millis()) > 0 && !ble.pairAt) return;
    splashUntil = 0;
  }
  oled.clearBuffer();
  oled.setFont(u8g2_font_6x10_tf);
  char l[32];

  if (ble.pairAt) { drawPair(); return; }
  if (ble.oldAt) { drawOldKey(); return; }
  if (screen == 7 && !(flashUntil && millis() < flashUntil)) { drawBt(); return; }
  if (!radioConfigured && ble.on && (millis() / 5000) % 2) {
    ds(0, 10, tr("SETUP: or Bluetooth"));
    ds(0, 22, "meshspamtracker.org");
    snprintf(l, sizeof(l), tr("page %s, in Chrome"), BOARD_NAME);
    ds(0, 34, l);
    snprintf(l, sizeof(l), tr("pick %s"), ble.name);
    ds(0, 46, l);
    oled.sendBuffer();
    return;
  }
  if (!radioConfigured) {
    char w[32];
    ds(0, 10, tr("SETUP: join WiFi"));
    ds(0, 22, WiFi.softAPSSID().c_str());
    snprintf(w, sizeof(w), tr("pass %s"), apPass.c_str());
    ds(0, 34, w);
    ds(0, 46, tr("open 192.168.4.1"));
    ds(0, 58, tr("set radio+targets"));
    oled.sendBuffer();
    return;
  }
  if (!radioOk) {
    ds(0, 10, tr("RADIO INIT FAILED"));
    ds(0, 24, tr("check radio settings"));
    oled.sendBuffer();
    return;
  }

  char bt[8] = "";
  if (batMv) snprintf(bt, sizeof(bt), " %d%%", batPct);

  if (flashUntil && millis() < flashUntil) {
    drawFlash(flashMsg);
    oled.sendBuffer();
    return;
  }
  bool dirNow = lastDirMs && millis() - lastDirMs < 90000UL;
  if (screen == 1 || (screen == 0 && dirNow)) { drawBig(dirNow, bt); return; }
  if (screen == 2) { drawCompare(); return; }
  if (screen == 3) { drawCompass(); return; }
  if (screen == 4) { drawGuide(); return; }
  if (screen == 5) { drawGps(bt); return; }
  if (screen == 6) { drawHops(); return; }

  int64_t e = nowEpochMs();
  if (e) {
    time_t t = (time_t)(e / 1000);
    struct tm tmv;
    gmtime_r(&t, &tmv);
    snprintf(l, sizeof(l), "%d S%d %02d:%02dZ%s", band.mhz, curStop, tmv.tm_hour, tmv.tm_min, bt);
  } else {
    snprintf(l, sizeof(l), tr("%d S%d no time%s"), band.mhz, curStop, bt);
  }
  ds(0, 9, l);

  Stop& st = stops[curStop];
  snprintf(l, sizeof(l), tr("SPAM %lu  (copies %lu)"), (unsigned long)st.spamFirst, (unsigned long)st.spamAll);
  if (strlen(l) > 21) snprintf(l, sizeof(l), tr("SPAM %lu cop. %lu"), (unsigned long)st.spamFirst, (unsigned long)st.spamAll);
  ds(0, 20, l);

  if (lastSpamMs) {
    uint32_t ago = (millis() - lastSpamMs) / 1000;
    snprintf(l, sizeof(l), "%ddBm %.1fdB h%u %lus", lastRssi, lastSnr, lastHops, (unsigned long)ago);
  } else {
    snprintf(l, sizeof(l), tr("waiting for spam..."));
  }
  ds(0, 31, l);

  // RSSI bar of last first-copy spam: -130 .. -40 dBm
  int w = 0;
  if (lastSpamMs) {
    w = map(constrain(lastRssi, -130, -40), -130, -40, 0, 126);
  }
  oled.drawFrame(0, 34, 128, 9);
  if (w > 0) oled.drawBox(1, 35, w, 7);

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
  }
  ds(0, 53, l);

  {
    mst::FloodSug g[1];
    if (floodNew(g, 1)) {
      if ((millis() / 2500) & 1) snprintf(l, sizeof(l), tr("hold 1s = track it"));
      else snprintf(l, sizeof(l), "FLOOD? L%u %u/h", g[0].len, g[0].perHour);
      ds(0, 63, l);
      oled.sendBuffer();
      return;
    }
  }
  size_t used = LittleFS.usedBytes(), tot = LittleFS.totalBytes();
  if (lastBotMs && millis() - lastBotMs < 900000UL) {
    snprintf(l, sizeof(l), tr("BOT %d %ddBm %lum ago"), (int)st.botFirst, lastBotRssi,
             (unsigned long)((millis() - lastBotMs) / 60000));
    ds(0, 63, l);
    oled.sendBuffer();
    return;
  }
  snprintf(l, sizeof(l), "pk%lu crc%lu fs%u%%%s", (unsigned long)pktTotal, (unsigned long)pktCrc,
           tot ? (unsigned)(used * 100 / tot) : 0, logFull ? tr(" FULL") : "");
  ds(0, 63, l);
  oled.sendBuffer();
}

// ---------------- Web ----------------
const char LANG_PT[] PROGMEM = R"LJS(L={"The board's own compass uses readings of the last (minutes)":"A bússola da própria placa usa as leituras dos últimos (minutos)","Easier on Android: open meshspamtracker.org/v3 in Chrome and connect by Bluetooth. Mobile data can stay on, and GPS works without the setup above.":"Mais fácil no Android: abra meshspamtracker.org/v3 no Chrome e ligue por Bluetooth. Os dados móveis podem ficar ligados e o GPS funciona sem a configuração acima.","Dir mid":"Dir. central","Middle value of this stop":"Valor central desta paragem","needs 5 direct messages, a step or two apart":"são precisas 5 mensagens diretas, a um ou dois passos de distância","stop":"paragem","no clear difference":"sem diferença clara","Share heard directly at this stop":"Parte ouvida diretamente nesta paragem","stay until 10 messages":"fique até às 10 mensagens","Possible flood: messages of length ":"Possível inundação: mensagens de comprimento ",", about ":", cerca de "," per hour, channels ":" por hora, canais ","Add to tracking":"Adicionar ao seguimento","Added to the settings below. Check them, then press Save & restart.":"Adicionado às definições abaixo. Verifique-as e prima Guardar e reiniciar.","Check the antenna: reception dropped suddenly.":"Verifique a antena: a receção caiu de repente.","Go there (Google Maps)":"Ir para lá (Google Maps)","Voice":"Voz","Next point: worked out from the direct readings so far. It moves as new ones arrive.":"Ponto seguinte: calculado a partir das leituras diretas até agora. Muda quando chegam novas.","No direct signal yet. Keep moving.":"Ainda sem sinal direto. Continue a deslocar-se.","Next point: ":"Ponto seguinte: ","Go to the strongest spot: ":"Vá ao local mais forte: ","best ":"melhor "," direct":" diretas","Voice on":"Voz ligada","Direct signal, minus ":"Sinal direto, menos ",", strongest so far":", o mais forte até agora","Next point, ":"Ponto seguinte, ","Go back to the strongest spot, ":"Volte ao local mais forte, "," metres, direction ":" metros, direção ","north":"norte","north-east":"nordeste","east":"este","south-east":"sudeste","south":"sul","south-west":"sudoeste","west":"oeste","north-west":"noroeste","Arrow: direction where the signal rises (wedge = uncertainty). White dot: strongest spot so far. Uses only copies heard straight from the transmitter.":"Seta: direção em que o sinal aumenta (cunha = incerteza). Ponto branco: local mais forte até agora. Usa só cópias ouvidas diretamente do emissor."," of 6 direct readings with a GPS fix. Keep moving.":" de 6 leituras diretas com posição GPS. Continue a deslocar-se."," Only relayed copies so far: they point at repeaters, so there is no arrow.":" Até agora só cópias retransmitidas: apontam para repetidores, por isso não há seta.","Spam, length ":"Spam, comprimento ","Pocket mode":"Modo bolso","Hold 3 seconds to exit":"Mantenha 3 segundos para sair","Setup needed.":"Configuração necessária.","Enter your mesh's radio settings and what you want to track under":"Introduza as definições de rádio da sua rede e o que quer rastrear em","Settings":"Definições","at the bottom, then press Save & restart. The radio stays off until then.":"ao fundo, depois carregue em Guardar e reiniciar. O rádio fica desligado até lá.","Opened from the Wi-Fi sign-in window?":"Aberta a partir da janela de início de sessão Wi-Fi?","Keep this Wi-Fi connected":"Manter este Wi-Fi ligado","Then open http://192.168.4.1 in Chrome. GPS, downloads, choosing files and the firmware update only work there, not in this sign-in window.":"Depois abra http://192.168.4.1 no Chrome. GPS, descargas, escolha de ficheiros e atualização do firmware só funcionam lá, não nesta janela de início de sessão.","New stop":"Nova paragem","New stop automatically every":"Nova paragem automática a cada","This stop: first copies of spam packets":"Esta paragem: primeiras cópias de pacotes de spam","Heard":"Ouvidas","directly":"diretamente","· best":"· melhor","dBm · avg":"dBm · média","All first copies (most come via repeaters): best":"Todas as primeiras cópias (a maioria vem por repetidores): melhor","dB · min hops":"dB · saltos mín.","Tracked bot (":"Bot rastreado (","), this stop (first copies)":"), esta paragem (primeiras cópias)","Heard directly:":"Ouvidas diretamente:","All first copies: best":"Todas as primeiras cópias: melhor","Repeaters seen most in spam paths":"Repetidores mais vistos nos caminhos do spam","The spammer's made-up hops change every time, so the real repeaters near the source rise to the top. \"Last hop\" means it handed the packet to this board.":"Os saltos inventados pelo emissor mudam sempre, por isso os repetidores reais perto da origem sobem ao topo. \"Último salto\" significa que entregou o pacote a esta placa.","Spam packets":"Pacotes de spam","Share":"Parte","As last hop":"Como último salto","Signal compass":"Bússola de sinal","off":"desligada","Follow":"Seguir","Both":"Ambos","last":"últimos","Turn on GPS + compass":"Ligar GPS + bússola","One-time setup in Chrome on Android: open":"Configuração única no Chrome em Android: abra",", search":", procure",", type":", escreva",", set it to Enabled, press Relaunch. Then open http://192.168.4.1 in Chrome itself (not the Wi-Fi sign-in window) and allow location. iPhones can't do this.":", escolha Enabled e carregue em Relaunch. Depois abra http://192.168.4.1 no próprio Chrome (não na janela de início de sessão Wi-Fi) e permita a localização. Os iPhone não conseguem fazer isto.","Arrow: direction where the signal rises (wedge = uncertainty). White dot: strongest spot so far. Uses only receptions heard straight from the transmitter when there are enough.":"Seta: direção em que o sinal aumenta (cunha = incerteza). Ponto branco: local mais forte até agora. Usa só receções ouvidas diretamente do emissor quando há suficientes.","Map of your readings (fills in as you move, red = strong):":"Mapa das suas leituras (preenche-se à medida que se desloca, vermelho = forte):","Start turn test":"Iniciar teste de rotação","Clear readings":"Limpar leituras","Pocket mode keeps this phone's screen on but black and ignores touches, so its GPS keeps feeding the board while the phone is in your pocket. Read the result on the board: press PRG to change screen (signal, compass, GPS, repeaters), hold PRG for 1 second to make a stop.":"O modo bolso mantém o ecrã deste telemóvel ligado mas preto e ignora toques, para o GPS continuar a alimentar a placa com o telemóvel no bolso. Leia o resultado na placa: carregue em PRG para mudar de ecrã (sinal, bússola, GPS, repetidores), mantenha PRG 1 segundo para fazer uma paragem.","Directional antenna (Yagi) on the board":"Antena direcional (Yagi) na placa","Turn test: for the last few hundred metres, when the signal is strong (better than about −90 dBm).":"Teste de rotação: para as últimas centenas de metros, quando o sinal é forte (melhor que cerca de −90 dBm).","Last spam and bot receptions":"Últimas receções de spam e bot","Time":"Hora","Ch":"Canal","Len":"Comp.","Hops":"Saltos","Copy":"Cópia","Stops":"Paragens","Place":"Local","Direct":"Diretas","Dir best":"Melhor dir.","All best":"Melhor total","Min h":"Saltos mín.","Bot dir":"Bot dir.","Bot best":"Bot melhor","Download full log":"Descarregar registo completo","Download stop summary":"Descarregar resumo das paragens","Stops map (KML)":"Mapa das paragens (KML)","Stops (GPX)":"Paragens (GPX)","Readings map (KML)":"Mapa das leituras (KML)","Readings (GPX)":"Leituras (GPX)","KML files open in Google Earth or Google My Maps. Stops need GPS turned on in the compass card to get a position.":"Os ficheiros KML abrem no Google Earth ou no Google My Maps. As paragens precisam do GPS ligado no cartão da bússola para terem posição.","Radio: copy these from your mesh's settings in the MeshCore app. The board only listens, it never transmits.":"Rádio: copie estes valores das definições da sua rede na aplicação MeshCore. A placa só escuta, nunca transmite.","Preset":"Predefinição","Custom (type the values below)":"Personalizado (escreva os valores abaixo)","Frequency MHz":"Frequência MHz","Bandwidth kHz":"Largura de banda kHz","Spam: channel messages on these channel hashes count as spam. Leave lengths empty to count any size.":"Spam: as mensagens de canal com estes hashes de canal contam como spam. Deixe os comprimentos vazios para contar qualquer tamanho.","Channel hashes (hex)":"Hashes de canal (hex)","Ciphertext lengths":"Comprimentos cifrados","Also spam: channel messages with":"Também spam: mensagens de canal com hashes de caminho de","(off)":"(desligado)","1-byte":"1 byte","2-byte":"2 bytes","3-byte":"3 bytes","path hashes":" ","Use this when the spam's path hash size differs from your mesh's normal traffic. Readable messages from other senders are not counted.":"Use isto quando o tamanho do hash de caminho do spam é diferente do tráfego normal da sua rede. Mensagens legíveis de outros remetentes não são contadas.","Bot: messages on the Public channel (and on the extra channel below) are decoded. A sender name or a keyword below makes it count as the bot. Lookalike letters (Cyrillic, Greek...) are folded, so one spelling is enough. Comma separated, up to 8 each.":"Bot: as mensagens no canal Public (e no canal extra abaixo) são descodificadas. Um nome de remetente ou uma palavra-chave abaixo faz com que conte como o bot. Letras parecidas (cirílico, grego...) são convertidas, por isso basta uma grafia. Separados por vírgulas, até 8 de cada.","Bot names":"Nomes de bots","Keywords":"Palavras-chave","Extra channel key":"Chave de canal extra","Your own or nearby repeaters (hex hashes, e.g. a1,b2). Copies relayed by them never count as \"direct\". The board also learns repeaters by itself while it listens.":"Os seus repetidores ou os mais próximos (hashes hex, ex. a1,b2). Cópias retransmitidas por eles nunca contam como \"diretas\". A placa também aprende repetidores sozinha enquanto escuta.","Ignore repeaters":"Ignorar repetidores","Wi-Fi password":"Palavra-passe Wi-Fi","Turn the screen upside down":"Virar o ecrã ao contrário","Open this page by itself when a phone joins the Wi-Fi":"Abrir esta página sozinha quando um telemóvel se liga ao Wi-Fi","Save & restart":"Guardar e reiniciar","Clear log":"Limpar registo","Export settings":"Exportar definições","Import settings":"Importar definições","Export saves everything above except the extra channel key and the Wi-Fi password, to share with your community. Import fills the form; press Save & restart to apply.":"Exportar guarda tudo o que está acima exceto a chave de canal extra e a palavra-passe Wi-Fi, para partilhar com a sua comunidade. Importar preenche o formulário; carregue em Guardar e reiniciar para aplicar.","Firmware update: choose the file ending in":"Atualização de firmware: escolha o ficheiro terminado em",". Settings, log and stops are kept.":". Definições, registo e paragens são mantidos.","Update firmware":"Atualizar firmware","Place name (e.g. market square)":"Nome do local (ex. praça do mercado)","e.g. 869.525":"ex. 869.525","e.g. 11,5c":"ex. 11,5c","e.g. 64,120 (empty = any)":"ex. 64,120 (vazio = qualquer)","e.g. spammer,alert":"ex. spammer,alerta","words found in the bot's text":"palavras do texto do bot","hex or base64, optional":"hex ou base64, opcional","e.g. a1,b2":"ex. a1,b2","8 or more characters":"8 ou mais caracteres","Save settings and restart?":"Guardar definições e reiniciar?","Wi-Fi password needs 8 or more characters":"A palavra-passe Wi-Fi precisa de 8 ou mais caracteres","Delete the whole log on the device? Download it first!":"Apagar todo o registo do dispositivo? Descarregue-o primeiro!","Suggested MeshCore preset (list as in the MeshCore app, Dec 2026).":"Predefinição MeshCore sugerida (lista da aplicação MeshCore, dez. 2026)."," This mesh uses ":" Esta rede usa hashes de caminho de ","not set up":"não configurado"," · battery ":" · bateria ","Extra channel hash: ":"Hash do canal extra: ","Key not valid (needs 16 bytes)":"Chave inválida (precisa de 16 bytes)","none set":"nenhum definido","Last: \"":"Último: \""," min ago · total ":" min atrás · total ","Not heard yet":"Ainda não ouvido","Set bot names or keywords in Settings to track a bot":"Defina nomes de bots ou palavras-chave nas Definições para rastrear um bot","Current stop #":"Paragem atual n.º ","\" since ":"\" desde "," (time from the mesh)":" (hora da rede)"," (time not synced)":" (hora não sincronizada)"," · learning repeaters, direct counts start in ":" · a aprender repetidores, as contagens diretas começam em ","Last: ":"Último: "," s ago":" s atrás","No spam heard yet":"Ainda sem spam ouvido","1st direct":"1.ª direta","1st relayed":"1.ª retransm.","No spam with a path heard since the board started":"Nenhum spam com caminho ouvido desde o arranque da placa","Packets ":"Pacotes "," · CRC errors ":" · erros CRC "," · storage ":" · armazenamento ","% (when the log is full the oldest half is dropped)":"% (quando o registo enche, a metade mais antiga é apagada)"," · FULL - download and clear!":" · CHEIO - descarregue e limpe!","no GPS fix yet":"ainda sem posição GPS","no compass (map is north-up)":"sem bússola (mapa com norte em cima)","heading ":"rumo "," readings":" leituras"," (weak)":" (fraco)","Collecting: ":"A recolher: "," of 6 readings with a GPS fix. Keep moving.":" de 6 leituras com posição GPS. Continue a deslocar-se.","Spread out more: readings cover only ":"Afaste-se mais: as leituras cobrem apenas "," m. Move 100–300 m in different directions.":" m. Desloque-se 100–300 m em direções diferentes.","Signal rises about ":"O sinal sobe cerca de "," dB per 100 m towards ":" dB por 100 m em direção a ","Rough, keep sampling.":"Aproximado, continue a recolher.","Too noisy to trust yet: move around more, or use the strongest spot.":"Demasiado ruído para confiar: desloque-se mais, ou use o local mais forte."," Strongest spot so far (":" Local mais forte até agora ("," dBm) is ":" dBm): "," m away at ":" m, direção ","No compass reading yet. Turn on GPS + compass first (and wave the phone in a figure 8).":"Ainda sem leitura da bússola. Ligue primeiro GPS + bússola (e mova o telemóvel em forma de 8).","Finish Yagi sweep":"Terminar varrimento Yagi","Finish turn test":"Terminar teste de rotação","Yagi sweep: hold the phone so its top points the same way as the antenna, at least 30 cm from it. Point, wait for two new readings, then turn about 30°. Go all the way round.":"Varrimento Yagi: segure o telemóvel com o topo a apontar para o mesmo lado da antena, a pelo menos 30 cm dela. Aponte, espere por duas leituras novas e rode cerca de 30°. Dê a volta completa.","Hold the board flat against your chest, antenna up, phone in front of you. Turn a little (about 45°) after each new reading, until you have gone round once (4–6 min).":"Segure a placa encostada ao peito, antena para cima, telemóvel à sua frente. Rode um pouco (cerca de 45°) após cada leitura nova, até dar uma volta completa (4–6 min).","Yagi sweep: strongest towards ":"Varrimento Yagi: mais forte em direção a "," dB above the weakest direction":" dB acima da direção mais fraca"," dB above the opposite side":" dB acima do lado oposto","That is a small difference, so reflections are strong here: try again from another spot.":"É uma diferença pequena, por isso há muitas reflexões aqui: tente de novo noutro local.","From ":"De "," readings in ":" leituras em "," of 12 directions.":" de 12 direções.","Not enough readings (":"Leituras insuficientes ("," directions). Stay longer in each direction and go all the way round.":" direções). Fique mais tempo em cada direção e dê a volta completa.","Turn test: transmitter most likely towards ":"Teste de rotação: emissor mais provável em direção a ","). Strongest facing ":"). Mais forte virado para ","°, weakest with your back to ":"°, mais fraco de costas para ","°, difference ":"°, diferença ",". Both agree.":". Ambos concordam.",". They disagree, so reflections are strong here: repeat it a bit further on.":". Não concordam, por isso há muitas reflexões aqui: repita um pouco mais à frente."," directions). Turn more slowly and try again.":" direções). Rode mais devagar e tente de novo.","Delete the GPS readings stored on this phone?":"Apagar as leituras GPS guardadas neste telemóvel?","No GPS readings stored on this phone yet":"Ainda não há leituras GPS guardadas neste telemóvel","Settings loaded into the form. Check them, then press Save & restart.":"Definições carregadas no formulário. Verifique-as e carregue em Guardar e reiniciar.","This is not a MeshSpamTracker settings file":"Este não é um ficheiro de definições do MeshSpamTracker","Choose the -update.bin file first":"Escolha primeiro o ficheiro -update.bin","Install ":"Instalar "," and restart?":" e reiniciar?","Uploading, keep this page open...":"A enviar, mantenha esta página aberta...","Installed. Restarting...":"Instalado. A reiniciar...","Failed: ":"Falhou: ","Upload failed: ":"Envio falhou: ","needs GPS: see the compass card":"precisa de GPS: veja o cartão da bússola","waiting for a good GPS fix":"à espera de uma boa posição GPS"," m since the last stop":" m desde a última paragem","-byte path hashes; the tracker reads any size.":" byte(s); o rastreador lê qualquer tamanho.","here":"aqui","Language on the board's screen":"Idioma no ecrã da placa","GPS + compass on":"GPS + bússola ligados","The screen stays on. Put the phone in your pocket.":"O ecrã fica ligado. Ponha o telemóvel no bolso.","This phone did not allow keeping the screen on. Set the screen timeout to the longest value in the phone settings.":"Este telemóvel não deixou manter o ecrã ligado. Nas definições do telemóvel, escolha o tempo mais longo para o ecrã se desligar.","GPS and compass are blocked on this page.":"O GPS e a bússola estão bloqueados nesta página.","GPS is blocked on this page. See the one-time Chrome setup in the compass card.":"O GPS está bloqueado nesta página. Veja a configuração única do Chrome no cartão da bússola.","The settings of the board have not loaded yet. Wait a few seconds and try again.":"As definições da placa ainda não carregaram. Espere uns segundos e tente de novo.","Not saved. The board needs a frequency between 150 and 960 MHz.":"Não foi guardado. A placa precisa de uma frequência entre 150 e 960 MHz."};)LJS";
const char LANG_ES[] PROGMEM = R"LJS(L={"The board's own compass uses readings of the last (minutes)":"La brújula de la propia placa usa las lecturas de los últimos (minutos)","Easier on Android: open meshspamtracker.org/v3 in Chrome and connect by Bluetooth. Mobile data can stay on, and GPS works without the setup above.":"Más fácil en Android: abre meshspamtracker.org/v3 en Chrome y conecta por Bluetooth. Los datos móviles pueden quedar activados y el GPS funciona sin la configuración de arriba.","Dir mid":"Dir. central","Middle value of this stop":"Valor central de esta parada","needs 5 direct messages, a step or two apart":"hacen falta 5 mensajes directos, a uno o dos pasos de distancia","stop":"parada","no clear difference":"sin diferencia clara","Share heard directly at this stop":"Parte oída directamente en esta parada","stay until 10 messages":"quédese hasta 10 mensajes","Possible flood: messages of length ":"Posible inundación: mensajes de longitud ",", about ":", unos "," per hour, channels ":" por hora, canales ","Add to tracking":"Añadir al seguimiento","Added to the settings below. Check them, then press Save & restart.":"Añadido a los ajustes de abajo. Revíselos y pulse Guardar y reiniciar.","Check the antenna: reception dropped suddenly.":"Revise la antena: la recepción cayó de repente.","Go there (Google Maps)":"Ir allí (Google Maps)","Voice":"Voz","Next point: worked out from the direct readings so far. It moves as new ones arrive.":"Punto siguiente: calculado con las lecturas directas hasta ahora. Cambia cuando llegan nuevas.","No direct signal yet. Keep moving.":"Aún sin señal directa. Sigue moviéndote.","Next point: ":"Punto siguiente: ","Go to the strongest spot: ":"Ve al lugar más fuerte: ","best ":"mejor "," direct":" directas","Voice on":"Voz activada","Direct signal, minus ":"Señal directa, menos ",", strongest so far":", la más fuerte hasta ahora","Next point, ":"Punto siguiente, ","Go back to the strongest spot, ":"Vuelve al lugar más fuerte, "," metres, direction ":" metros, dirección ","north":"norte","north-east":"noreste","east":"este","south-east":"sureste","south":"sur","south-west":"suroeste","west":"oeste","north-west":"noroeste","Arrow: direction where the signal rises (wedge = uncertainty). White dot: strongest spot so far. Uses only copies heard straight from the transmitter.":"Flecha: dirección en la que sube la señal (cuña = incertidumbre). Punto blanco: lugar más fuerte hasta ahora. Usa solo copias oídas directamente del emisor."," of 6 direct readings with a GPS fix. Keep moving.":" de 6 lecturas directas con posición GPS. Sigue moviéndote."," Only relayed copies so far: they point at repeaters, so there is no arrow.":" Hasta ahora solo copias retransmitidas: apuntan a repetidores, por eso no hay flecha.","Spam, length ":"Spam, longitud ","Pocket mode":"Modo bolsillo","Hold 3 seconds to exit":"Mantén 3 segundos para salir","Setup needed.":"Configuración necesaria.","Enter your mesh's radio settings and what you want to track under":"Introduce los ajustes de radio de tu red y lo que quieres rastrear en","Settings":"Ajustes","at the bottom, then press Save & restart. The radio stays off until then.":"al final, luego pulsa Guardar y reiniciar. La radio queda apagada hasta entonces.","Opened from the Wi-Fi sign-in window?":"¿Abierta desde la ventana de inicio de sesión Wi-Fi?","Keep this Wi-Fi connected":"Mantener este Wi-Fi conectado","Then open http://192.168.4.1 in Chrome. GPS, downloads, choosing files and the firmware update only work there, not in this sign-in window.":"Después abre http://192.168.4.1 en Chrome. GPS, descargas, elegir archivos y la actualización del firmware solo funcionan allí, no en esta ventana de inicio de sesión.","New stop":"Nueva parada","New stop automatically every":"Nueva parada automática cada","This stop: first copies of spam packets":"Esta parada: primeras copias de paquetes de spam","Heard":"Oídas","directly":"directamente","· best":"· mejor","dBm · avg":"dBm · media","All first copies (most come via repeaters): best":"Todas las primeras copias (la mayoría llega por repetidores): mejor","dB · min hops":"dB · saltos mín.","Tracked bot (":"Bot rastreado (","), this stop (first copies)":"), esta parada (primeras copias)","Heard directly:":"Oídas directamente:","All first copies: best":"Todas las primeras copias: mejor","Repeaters seen most in spam paths":"Repetidores más vistos en las rutas del spam","The spammer's made-up hops change every time, so the real repeaters near the source rise to the top. \"Last hop\" means it handed the packet to this board.":"Los saltos inventados por el emisor cambian cada vez, así que los repetidores reales cerca del origen suben arriba. \"Último salto\" significa que entregó el paquete a esta placa.","Spam packets":"Paquetes de spam","Share":"Parte","As last hop":"Como último salto","Signal compass":"Brújula de señal","off":"apagada","Follow":"Seguir","Both":"Ambos","last":"últimos","Turn on GPS + compass":"Activar GPS + brújula","One-time setup in Chrome on Android: open":"Configuración única en Chrome para Android: abre",", search":", busca",", type":", escribe",", set it to Enabled, press Relaunch. Then open http://192.168.4.1 in Chrome itself (not the Wi-Fi sign-in window) and allow location. iPhones can't do this.":", ponlo en Enabled y pulsa Relaunch. Después abre http://192.168.4.1 en el propio Chrome (no en la ventana de inicio de sesión Wi-Fi) y permite la ubicación. Los iPhone no pueden hacer esto.","Arrow: direction where the signal rises (wedge = uncertainty). White dot: strongest spot so far. Uses only receptions heard straight from the transmitter when there are enough.":"Flecha: dirección en la que sube la señal (cuña = incertidumbre). Punto blanco: lugar más fuerte hasta ahora. Usa solo recepciones oídas directamente del emisor cuando hay suficientes.","Map of your readings (fills in as you move, red = strong):":"Mapa de tus lecturas (se rellena al moverte, rojo = fuerte):","Start turn test":"Iniciar prueba de giro","Clear readings":"Borrar lecturas","Pocket mode keeps this phone's screen on but black and ignores touches, so its GPS keeps feeding the board while the phone is in your pocket. Read the result on the board: press PRG to change screen (signal, compass, GPS, repeaters), hold PRG for 1 second to make a stop.":"El modo bolsillo mantiene la pantalla de este móvil encendida pero en negro e ignora los toques, para que su GPS siga alimentando la placa con el móvil en el bolsillo. Lee el resultado en la placa: pulsa PRG para cambiar de pantalla (señal, brújula, GPS, repetidores), mantén PRG 1 segundo para hacer una parada.","Directional antenna (Yagi) on the board":"Antena direccional (Yagi) en la placa","Turn test: for the last few hundred metres, when the signal is strong (better than about −90 dBm).":"Prueba de giro: para los últimos cientos de metros, cuando la señal es fuerte (mejor que unos −90 dBm).","Last spam and bot receptions":"Últimas recepciones de spam y bot","Time":"Hora","Ch":"Canal","Len":"Long.","Hops":"Saltos","Copy":"Copia","Stops":"Paradas","Place":"Lugar","Direct":"Directas","Dir best":"Mejor dir.","All best":"Mejor total","Min h":"Saltos mín.","Bot dir":"Bot dir.","Bot best":"Bot mejor","Download full log":"Descargar registro completo","Download stop summary":"Descargar resumen de paradas","Stops map (KML)":"Mapa de paradas (KML)","Stops (GPX)":"Paradas (GPX)","Readings map (KML)":"Mapa de lecturas (KML)","Readings (GPX)":"Lecturas (GPX)","KML files open in Google Earth or Google My Maps. Stops need GPS turned on in the compass card to get a position.":"Los archivos KML se abren en Google Earth o Google My Maps. Las paradas necesitan el GPS activado en la tarjeta de la brújula para tener posición.","Radio: copy these from your mesh's settings in the MeshCore app. The board only listens, it never transmits.":"Radio: copia estos valores de los ajustes de tu red en la app MeshCore. La placa solo escucha, nunca transmite.","Preset":"Preajuste","Custom (type the values below)":"Personalizado (escribe los valores abajo)","Frequency MHz":"Frecuencia MHz","Bandwidth kHz":"Ancho de banda kHz","Spam: channel messages on these channel hashes count as spam. Leave lengths empty to count any size.":"Spam: los mensajes de canal con estos hashes de canal cuentan como spam. Deja las longitudes vacías para contar cualquier tamaño.","Channel hashes (hex)":"Hashes de canal (hex)","Ciphertext lengths":"Longitudes cifradas","Also spam: channel messages with":"También spam: mensajes de canal con hashes de ruta de","(off)":"(apagado)","1-byte":"1 byte","2-byte":"2 bytes","3-byte":"3 bytes","path hashes":" ","Use this when the spam's path hash size differs from your mesh's normal traffic. Readable messages from other senders are not counted.":"Úsalo cuando el tamaño del hash de ruta del spam difiere del tráfico normal de tu red. Los mensajes legibles de otros remitentes no se cuentan.","Bot: messages on the Public channel (and on the extra channel below) are decoded. A sender name or a keyword below makes it count as the bot. Lookalike letters (Cyrillic, Greek...) are folded, so one spelling is enough. Comma separated, up to 8 each.":"Bot: los mensajes del canal Public (y del canal extra de abajo) se descifran. Un nombre de remitente o una palabra clave de abajo hace que cuente como el bot. Las letras parecidas (cirílico, griego...) se convierten, así que basta una grafía. Separados por comas, hasta 8 de cada.","Bot names":"Nombres de bots","Keywords":"Palabras clave","Extra channel key":"Clave de canal extra","Your own or nearby repeaters (hex hashes, e.g. a1,b2). Copies relayed by them never count as \"direct\". The board also learns repeaters by itself while it listens.":"Tus repetidores o los cercanos (hashes hex, p. ej. a1,b2). Las copias retransmitidas por ellos nunca cuentan como \"directas\". La placa también aprende repetidores sola mientras escucha.","Ignore repeaters":"Ignorar repetidores","Wi-Fi password":"Contraseña Wi-Fi","Turn the screen upside down":"Girar la pantalla al revés","Open this page by itself when a phone joins the Wi-Fi":"Abrir esta página sola cuando un móvil se une al Wi-Fi","Save & restart":"Guardar y reiniciar","Clear log":"Borrar registro","Export settings":"Exportar ajustes","Import settings":"Importar ajustes","Export saves everything above except the extra channel key and the Wi-Fi password, to share with your community. Import fills the form; press Save & restart to apply.":"Exportar guarda todo lo anterior excepto la clave de canal extra y la contraseña Wi-Fi, para compartir con tu comunidad. Importar rellena el formulario; pulsa Guardar y reiniciar para aplicar.","Firmware update: choose the file ending in":"Actualización de firmware: elige el archivo terminado en",". Settings, log and stops are kept.":". Los ajustes, el registro y las paradas se conservan.","Update firmware":"Actualizar firmware","Place name (e.g. market square)":"Nombre del lugar (p. ej. plaza del mercado)","e.g. 869.525":"p. ej. 869.525","e.g. 11,5c":"p. ej. 11,5c","e.g. 64,120 (empty = any)":"p. ej. 64,120 (vacío = cualquiera)","e.g. spammer,alert":"p. ej. spammer,alerta","words found in the bot's text":"palabras del texto del bot","hex or base64, optional":"hex o base64, opcional","e.g. a1,b2":"p. ej. a1,b2","8 or more characters":"8 o más caracteres","Save settings and restart?":"¿Guardar ajustes y reiniciar?","Wi-Fi password needs 8 or more characters":"La contraseña Wi-Fi necesita 8 o más caracteres","Delete the whole log on the device? Download it first!":"¿Borrar todo el registro del dispositivo? ¡Descárgalo primero!","Suggested MeshCore preset (list as in the MeshCore app, Dec 2026).":"Preajuste MeshCore sugerido (lista de la app MeshCore, dic. 2026)."," This mesh uses ":" Esta red usa hashes de ruta de ","not set up":"sin configurar"," · battery ":" · batería ","Extra channel hash: ":"Hash del canal extra: ","Key not valid (needs 16 bytes)":"Clave no válida (necesita 16 bytes)","none set":"ninguno definido","Last: \"":"Último: \""," min ago · total ":" min · total ","Not heard yet":"Aún no oído","Set bot names or keywords in Settings to track a bot":"Define nombres de bots o palabras clave en Ajustes para rastrear un bot","Current stop #":"Parada actual n.º ","\" since ":"\" desde "," (time from the mesh)":" (hora de la red)"," (time not synced)":" (hora sin sincronizar)"," · learning repeaters, direct counts start in ":" · aprendiendo repetidores, los recuentos directos empiezan en ","Last: ":"Último: "," s ago":" s","No spam heard yet":"Aún no se ha oído spam","1st direct":"1.ª directa","1st relayed":"1.ª retransm.","No spam with a path heard since the board started":"Ningún spam con ruta oído desde que arrancó la placa","Packets ":"Paquetes "," · CRC errors ":" · errores CRC "," · storage ":" · almacenamiento ","% (when the log is full the oldest half is dropped)":"% (cuando el registro se llena se borra la mitad más antigua)"," · FULL - download and clear!":" · LLENO - ¡descarga y borra!","no GPS fix yet":"aún sin posición GPS","no compass (map is north-up)":"sin brújula (mapa con el norte arriba)","heading ":"rumbo "," readings":" lecturas"," (weak)":" (débil)","Collecting: ":"Recogiendo: "," of 6 readings with a GPS fix. Keep moving.":" de 6 lecturas con posición GPS. Sigue moviéndote.","Spread out more: readings cover only ":"Sepárate más: las lecturas cubren solo "," m. Move 100–300 m in different directions.":" m. Muévete 100–300 m en direcciones distintas.","Signal rises about ":"La señal sube unos "," dB per 100 m towards ":" dB por 100 m hacia ","Rough, keep sampling.":"Aproximado, sigue recogiendo.","Too noisy to trust yet: move around more, or use the strongest spot.":"Demasiado ruido para fiarse: muévete más, o usa el lugar más fuerte."," Strongest spot so far (":" Lugar más fuerte hasta ahora ("," dBm) is ":" dBm): "," m away at ":" m, dirección ","No compass reading yet. Turn on GPS + compass first (and wave the phone in a figure 8).":"Aún sin lectura de brújula. Activa primero GPS + brújula (y mueve el móvil en forma de 8).","Finish Yagi sweep":"Terminar barrido Yagi","Finish turn test":"Terminar prueba de giro","Yagi sweep: hold the phone so its top points the same way as the antenna, at least 30 cm from it. Point, wait for two new readings, then turn about 30°. Go all the way round.":"Barrido Yagi: sujeta el móvil con la parte superior apuntando hacia donde apunta la antena, al menos a 30 cm de ella. Apunta, espera dos lecturas nuevas y gira unos 30°. Da la vuelta completa.","Hold the board flat against your chest, antenna up, phone in front of you. Turn a little (about 45°) after each new reading, until you have gone round once (4–6 min).":"Sujeta la placa plana contra el pecho, antena hacia arriba, móvil delante de ti. Gira un poco (unos 45°) tras cada lectura nueva, hasta dar una vuelta completa (4–6 min).","Yagi sweep: strongest towards ":"Barrido Yagi: más fuerte hacia "," dB above the weakest direction":" dB por encima de la dirección más débil"," dB above the opposite side":" dB por encima del lado opuesto","That is a small difference, so reflections are strong here: try again from another spot.":"Es una diferencia pequeña, así que aquí hay muchas reflexiones: inténtalo desde otro lugar.","From ":"De "," readings in ":" lecturas en "," of 12 directions.":" de 12 direcciones.","Not enough readings (":"Lecturas insuficientes ("," directions). Stay longer in each direction and go all the way round.":" direcciones). Quédate más tiempo en cada dirección y da la vuelta completa.","Turn test: transmitter most likely towards ":"Prueba de giro: emisor más probable hacia ","). Strongest facing ":"). Más fuerte mirando a ","°, weakest with your back to ":"°, más débil de espaldas a ","°, difference ":"°, diferencia ",". Both agree.":". Ambos coinciden.",". They disagree, so reflections are strong here: repeat it a bit further on.":". No coinciden, así que aquí hay muchas reflexiones: repítelo un poco más adelante."," directions). Turn more slowly and try again.":" direcciones). Gira más despacio e inténtalo de nuevo.","Delete the GPS readings stored on this phone?":"¿Borrar las lecturas GPS guardadas en este móvil?","No GPS readings stored on this phone yet":"Aún no hay lecturas GPS guardadas en este móvil","Settings loaded into the form. Check them, then press Save & restart.":"Ajustes cargados en el formulario. Revísalos y pulsa Guardar y reiniciar.","This is not a MeshSpamTracker settings file":"Este no es un archivo de ajustes de MeshSpamTracker","Choose the -update.bin file first":"Elige primero el archivo -update.bin","Install ":"Instalar "," and restart?":" y reiniciar?","Uploading, keep this page open...":"Subiendo, mantén esta página abierta...","Installed. Restarting...":"Instalado. Reiniciando...","Failed: ":"Falló: ","Upload failed: ":"La subida falló: ","needs GPS: see the compass card":"necesita GPS: mira la tarjeta de la brújula","waiting for a good GPS fix":"esperando una buena posición GPS"," m since the last stop":" m desde la última parada","-byte path hashes; the tracker reads any size.":" byte(s); el rastreador lee cualquier tamaño.","here":"aquí","Language on the board's screen":"Idioma de la pantalla de la placa","GPS + compass on":"GPS + brújula activados","The screen stays on. Put the phone in your pocket.":"La pantalla sigue encendida. Guarda el móvil en el bolsillo.","This phone did not allow keeping the screen on. Set the screen timeout to the longest value in the phone settings.":"Este móvil no permitió mantener la pantalla encendida. En los ajustes del móvil, elige el tiempo más largo para apagar la pantalla.","GPS and compass are blocked on this page.":"El GPS y la brújula están bloqueados en esta página.","GPS is blocked on this page. See the one-time Chrome setup in the compass card.":"El GPS está bloqueado en esta página. Mira la configuración única de Chrome en la tarjeta de la brújula.","The settings of the board have not loaded yet. Wait a few seconds and try again.":"Los ajustes de la placa aún no se han cargado. Espera unos segundos e inténtalo de nuevo.","Not saved. The board needs a frequency between 150 and 960 MHz.":"No se guardó. La placa necesita una frecuencia entre 150 y 960 MHz."};)LJS";
const char LANG_FR[] PROGMEM = R"LJS(L={"The board's own compass uses readings of the last (minutes)":"La boussole de la carte elle-même utilise les relevés des dernières (minutes)","Easier on Android: open meshspamtracker.org/v3 in Chrome and connect by Bluetooth. Mobile data can stay on, and GPS works without the setup above.":"Plus simple sur Android : ouvrez meshspamtracker.org/v3 dans Chrome et connectez-vous en Bluetooth. Les données mobiles peuvent rester actives et le GPS fonctionne sans le réglage ci-dessus.","Dir mid":"Dir. médiane","Middle value of this stop":"Valeur médiane de cet arrêt","needs 5 direct messages, a step or two apart":"il faut 5 messages directs, à un ou deux pas d’écart","stop":"arrêt","no clear difference":"pas de différence nette","Share heard directly at this stop":"Part entendue en direct à cet arrêt","stay until 10 messages":"restez jusqu'à 10 messages","Possible flood: messages of length ":"Inondation possible : messages de longueur ",", about ":", environ "," per hour, channels ":" par heure, canaux ","Add to tracking":"Ajouter au suivi","Added to the settings below. Check them, then press Save & restart.":"Ajouté aux réglages ci-dessous. Vérifiez-les, puis appuyez sur Enregistrer et redémarrer.","Check the antenna: reception dropped suddenly.":"Vérifiez l'antenne : la réception a chuté d'un coup.","Go there (Google Maps)":"Y aller (Google Maps)","Voice":"Voix","Next point: worked out from the direct readings so far. It moves as new ones arrive.":"Point suivant : calculé à partir des lectures directes jusqu'ici. Il change quand de nouvelles arrivent.","No direct signal yet. Keep moving.":"Pas encore de signal direct. Continuez à vous déplacer.","Next point: ":"Point suivant : ","Go to the strongest spot: ":"Allez au point le plus fort : ","best ":"meilleur "," direct":" directes","Voice on":"Voix activée","Direct signal, minus ":"Signal direct, moins ",", strongest so far":", le plus fort jusqu'ici","Next point, ":"Point suivant, ","Go back to the strongest spot, ":"Retournez au point le plus fort, "," metres, direction ":" mètres, direction ","north":"nord","north-east":"nord-est","east":"est","south-east":"sud-est","south":"sud","south-west":"sud-ouest","west":"ouest","north-west":"nord-ouest","Arrow: direction where the signal rises (wedge = uncertainty). White dot: strongest spot so far. Uses only copies heard straight from the transmitter.":"Flèche : direction où le signal augmente (secteur = incertitude). Point blanc : endroit le plus fort jusqu'ici. N'utilise que les copies entendues directement de l'émetteur."," of 6 direct readings with a GPS fix. Keep moving.":" mesures directes sur 6 avec position GPS. Continuez à bouger."," Only relayed copies so far: they point at repeaters, so there is no arrow.":" Seulement des copies relayées pour l'instant : elles désignent des répéteurs, donc pas de flèche.","Spam, length ":"Spam, longueur ","Pocket mode":"Mode poche","Hold 3 seconds to exit":"Maintenez 3 secondes pour quitter","Setup needed.":"Configuration nécessaire.","Enter your mesh's radio settings and what you want to track under":"Saisissez les réglages radio de votre réseau et ce que vous voulez suivre dans","Settings":"Réglages","at the bottom, then press Save & restart. The radio stays off until then.":"en bas, puis appuyez sur Enregistrer et redémarrer. La radio reste éteinte jusque-là.","Opened from the Wi-Fi sign-in window?":"Ouverte depuis la fenêtre de connexion Wi-Fi ?","Keep this Wi-Fi connected":"Garder ce Wi-Fi connecté","Then open http://192.168.4.1 in Chrome. GPS, downloads, choosing files and the firmware update only work there, not in this sign-in window.":"Ouvrez ensuite http://192.168.4.1 dans Chrome. Le GPS, les téléchargements, le choix de fichiers et la mise à jour du firmware ne fonctionnent que là, pas dans cette fenêtre de connexion.","New stop":"Nouvel arrêt","New stop automatically every":"Nouvel arrêt automatique tous les","This stop: first copies of spam packets":"Cet arrêt : premières copies des paquets de spam","Heard":"Entendues","directly":"directement","· best":"· meilleur","dBm · avg":"dBm · moyenne","All first copies (most come via repeaters): best":"Toutes les premières copies (la plupart arrivent par des répéteurs) : meilleur","dB · min hops":"dB · sauts min.","Tracked bot (":"Bot suivi (","), this stop (first copies)":"), cet arrêt (premières copies)","Heard directly:":"Entendues directement :","All first copies: best":"Toutes les premières copies : meilleur","Repeaters seen most in spam paths":"Répéteurs les plus vus dans les chemins du spam","The spammer's made-up hops change every time, so the real repeaters near the source rise to the top. \"Last hop\" means it handed the packet to this board.":"Les sauts inventés par l'émetteur changent à chaque fois ; les vrais répéteurs proches de la source montent donc en tête. « Dernier saut » signifie qu'il a remis le paquet à cette carte.","Spam packets":"Paquets de spam","Share":"Part","As last hop":"En dernier saut","Signal compass":"Boussole de signal","off":"éteinte","Follow":"Suivre","Both":"Les deux","last":"dernières","Turn on GPS + compass":"Activer GPS + boussole","One-time setup in Chrome on Android: open":"Réglage unique dans Chrome sur Android : ouvrez",", search":", cherchez",", type":", saisissez",", set it to Enabled, press Relaunch. Then open http://192.168.4.1 in Chrome itself (not the Wi-Fi sign-in window) and allow location. iPhones can't do this.":", choisissez Enabled et appuyez sur Relaunch. Ouvrez ensuite http://192.168.4.1 dans Chrome lui-même (pas la fenêtre de connexion Wi-Fi) et autorisez la localisation. Impossible sur iPhone.","Arrow: direction where the signal rises (wedge = uncertainty). White dot: strongest spot so far. Uses only receptions heard straight from the transmitter when there are enough.":"Flèche : direction où le signal augmente (secteur = incertitude). Point blanc : endroit le plus fort jusqu'ici. N'utilise que les réceptions entendues directement de l'émetteur quand il y en a assez.","Map of your readings (fills in as you move, red = strong):":"Carte de vos mesures (se remplit quand vous bougez, rouge = fort) :","Start turn test":"Lancer le test en tournant","Clear readings":"Effacer les mesures","Pocket mode keeps this phone's screen on but black and ignores touches, so its GPS keeps feeding the board while the phone is in your pocket. Read the result on the board: press PRG to change screen (signal, compass, GPS, repeaters), hold PRG for 1 second to make a stop.":"Le mode poche garde l'écran de ce téléphone allumé mais noir et ignore les touchers, pour que son GPS continue d'alimenter la carte pendant que le téléphone est dans votre poche. Lisez le résultat sur la carte : appuyez sur PRG pour changer d'écran (signal, boussole, GPS, répéteurs), maintenez PRG 1 seconde pour faire un arrêt.","Directional antenna (Yagi) on the board":"Antenne directionnelle (Yagi) sur la carte","Turn test: for the last few hundred metres, when the signal is strong (better than about −90 dBm).":"Test en tournant : pour les dernières centaines de mètres, quand le signal est fort (meilleur que −90 dBm environ).","Last spam and bot receptions":"Dernières réceptions de spam et du bot","Time":"Heure","Ch":"Canal","Len":"Long.","Hops":"Sauts","Copy":"Copie","Stops":"Arrêts","Place":"Lieu","Direct":"Directes","Dir best":"Meill. dir.","All best":"Meill. tout","Min h":"Sauts min","Bot dir":"Bot dir.","Bot best":"Bot meill.","Download full log":"Télécharger le journal complet","Download stop summary":"Télécharger le résumé des arrêts","Stops map (KML)":"Carte des arrêts (KML)","Stops (GPX)":"Arrêts (GPX)","Readings map (KML)":"Carte des mesures (KML)","Readings (GPX)":"Mesures (GPX)","KML files open in Google Earth or Google My Maps. Stops need GPS turned on in the compass card to get a position.":"Les fichiers KML s'ouvrent dans Google Earth ou Google My Maps. Les arrêts n'ont une position que si le GPS est activé dans la carte de la boussole.","Radio: copy these from your mesh's settings in the MeshCore app. The board only listens, it never transmits.":"Radio : copiez ces valeurs depuis les réglages de votre réseau dans l'application MeshCore. La carte écoute seulement, elle n'émet jamais.","Preset":"Préréglage","Custom (type the values below)":"Personnalisé (saisissez les valeurs ci-dessous)","Frequency MHz":"Fréquence MHz","Bandwidth kHz":"Largeur de bande kHz","Spam: channel messages on these channel hashes count as spam. Leave lengths empty to count any size.":"Spam : les messages de canal sur ces hashes de canal comptent comme spam. Laissez les longueurs vides pour compter toutes les tailles.","Channel hashes (hex)":"Hashes de canal (hex)","Ciphertext lengths":"Longueurs du texte chiffré","Also spam: channel messages with":"Aussi spam : messages de canal avec","(off)":"(désactivé)","1-byte":"1 octet","2-byte":"2 octets","3-byte":"3 octets","path hashes":"de hash de chemin","Use this when the spam's path hash size differs from your mesh's normal traffic. Readable messages from other senders are not counted.":"À utiliser quand la taille du hash de chemin du spam diffère du trafic normal de votre réseau. Les messages lisibles d'autres expéditeurs ne sont pas comptés.","Bot: messages on the Public channel (and on the extra channel below) are decoded. A sender name or a keyword below makes it count as the bot. Lookalike letters (Cyrillic, Greek...) are folded, so one spelling is enough. Comma separated, up to 8 each.":"Bot : les messages du canal Public (et du canal supplémentaire ci-dessous) sont décodés. Un nom d'expéditeur ou un mot-clé ci-dessous le fait compter comme le bot. Les lettres ressemblantes (cyrillique, grec...) sont ramenées aux lettres latines, une seule écriture suffit. Séparés par des virgules, 8 au maximum pour chacun.","Bot names":"Noms du bot","Keywords":"Mots-clés","Extra channel key":"Clé du canal supplémentaire","Your own or nearby repeaters (hex hashes, e.g. a1,b2). Copies relayed by them never count as \"direct\". The board also learns repeaters by itself while it listens.":"Vos propres répéteurs ou ceux à proximité (hashes hex, p. ex. a1,b2). Les copies relayées par eux ne comptent jamais comme « directes ». La carte apprend aussi les répéteurs toute seule pendant qu'elle écoute.","Ignore repeaters":"Répéteurs à ignorer","Wi-Fi password":"Mot de passe Wi-Fi","Turn the screen upside down":"Retourner l'écran","Open this page by itself when a phone joins the Wi-Fi":"Ouvrir cette page automatiquement quand un téléphone rejoint le Wi-Fi","Save & restart":"Enregistrer et redémarrer","Clear log":"Effacer le journal","Export settings":"Exporter les réglages","Import settings":"Importer des réglages","Export saves everything above except the extra channel key and the Wi-Fi password, to share with your community. Import fills the form; press Save & restart to apply.":"L'export enregistre tout ce qui précède sauf la clé du canal supplémentaire et le mot de passe Wi-Fi, pour le partager avec votre communauté. L'import remplit le formulaire ; appuyez sur Enregistrer et redémarrer pour appliquer.","Firmware update: choose the file ending in":"Mise à jour du firmware : choisissez le fichier se terminant par",". Settings, log and stops are kept.":". Les réglages, le journal et les arrêts sont conservés.","Update firmware":"Mettre à jour le firmware","Place name (e.g. market square)":"Nom du lieu (p. ex. place du marché)","e.g. 869.525":"p. ex. 869.525","e.g. 11,5c":"p. ex. 11,5c","e.g. 64,120 (empty = any)":"p. ex. 64,120 (vide = toutes)","e.g. spammer,alert":"p. ex. spammer,alert","words found in the bot's text":"mots présents dans le texte du bot","hex or base64, optional":"hex ou base64, facultatif","e.g. a1,b2":"p. ex. a1,b2","8 or more characters":"8 caractères ou plus","Save settings and restart?":"Enregistrer les réglages et redémarrer ?","Wi-Fi password needs 8 or more characters":"Le mot de passe Wi-Fi doit avoir 8 caractères ou plus","Delete the whole log on the device? Download it first!":"Supprimer tout le journal de l'appareil ? Téléchargez-le d'abord !","Suggested MeshCore preset (list as in the MeshCore app, Dec 2026).":"Préréglage MeshCore suggéré (liste comme dans l'application MeshCore, déc. 2026)."," This mesh uses ":" Ce réseau utilise des hashes de chemin de ","not set up":"non configuré"," · battery ":" · batterie ","Extra channel hash: ":"Hash du canal supplémentaire : ","Key not valid (needs 16 bytes)":"Clé non valide (16 octets requis)","none set":"aucun défini","Last: \"":"Dernier : \""," min ago · total ":" min plus tôt · total ","Not heard yet":"Pas encore entendu","Set bot names or keywords in Settings to track a bot":"Définissez des noms de bot ou des mots-clés dans Réglages pour suivre un bot","Current stop #":"Arrêt en cours n°","\" since ":"\" depuis "," (time from the mesh)":" (heure du réseau)"," (time not synced)":" (heure non synchronisée)"," · learning repeaters, direct counts start in ":" · apprentissage des répéteurs, le comptage direct commence dans ","Last: ":"Dernier : "," s ago":" s plus tôt","No spam heard yet":"Aucun spam entendu pour le moment","1st direct":"1re directe","1st relayed":"1re relayée","No spam with a path heard since the board started":"Aucun spam avec un chemin entendu depuis le démarrage de la carte","Packets ":"Paquets "," · CRC errors ":" · erreurs CRC "," · storage ":" · stockage ","% (when the log is full the oldest half is dropped)":"% (quand le journal est plein, la moitié la plus ancienne est supprimée)"," · FULL - download and clear!":" · PLEIN - téléchargez et effacez !","no GPS fix yet":"pas encore de position GPS","no compass (map is north-up)":"pas de boussole (carte orientée au nord)","heading ":"cap "," readings":" mesures"," (weak)":" (faible)","Collecting: ":"Collecte : "," of 6 readings with a GPS fix. Keep moving.":" mesures sur 6 avec position GPS. Continuez à bouger.","Spread out more: readings cover only ":"Écartez-vous davantage : les mesures ne couvrent que "," m. Move 100–300 m in different directions.":" m. Déplacez-vous de 100 à 300 m dans des directions différentes.","Signal rises about ":"Le signal augmente d'environ "," dB per 100 m towards ":" dB par 100 m vers ","Rough, keep sampling.":"Approximatif, continuez à mesurer.","Too noisy to trust yet: move around more, or use the strongest spot.":"Trop de bruit pour s'y fier : déplacez-vous davantage ou utilisez l'endroit le plus fort."," Strongest spot so far (":" Endroit le plus fort jusqu'ici ("," dBm) is ":" dBm) : "," m away at ":" m, cap ","No compass reading yet. Turn on GPS + compass first (and wave the phone in a figure 8).":"Pas encore de mesure de boussole. Activez d'abord GPS + boussole (et agitez le téléphone en formant un 8).","Finish Yagi sweep":"Terminer le balayage Yagi","Finish turn test":"Terminer le test en tournant","Yagi sweep: hold the phone so its top points the same way as the antenna, at least 30 cm from it. Point, wait for two new readings, then turn about 30°. Go all the way round.":"Balayage Yagi : tenez le téléphone de façon que son haut pointe dans le même sens que l'antenne, à au moins 30 cm d'elle. Pointez, attendez deux nouvelles mesures, puis tournez d'environ 30°. Faites le tour complet.","Hold the board flat against your chest, antenna up, phone in front of you. Turn a little (about 45°) after each new reading, until you have gone round once (4–6 min).":"Tenez la carte à plat contre votre poitrine, antenne vers le haut, téléphone devant vous. Tournez un peu (environ 45°) après chaque nouvelle mesure, jusqu'à avoir fait un tour complet (4 à 6 min).","Yagi sweep: strongest towards ":"Balayage Yagi : plus fort vers "," dB above the weakest direction":" dB au-dessus de la direction la plus faible"," dB above the opposite side":" dB au-dessus du côté opposé","That is a small difference, so reflections are strong here: try again from another spot.":"C'est une petite différence, donc les réflexions sont fortes ici : réessayez depuis un autre endroit.","From ":"À partir de "," readings in ":" mesures dans "," of 12 directions.":" directions sur 12.","Not enough readings (":"Pas assez de mesures ("," directions). Stay longer in each direction and go all the way round.":" directions). Restez plus longtemps dans chaque direction et faites le tour complet.","Turn test: transmitter most likely towards ":"Test en tournant : émetteur le plus probablement vers ","). Strongest facing ":"). Plus fort face à ","°, weakest with your back to ":"°, plus faible dos à ","°, difference ":"°, différence ",". Both agree.":". Les deux concordent.",". They disagree, so reflections are strong here: repeat it a bit further on.":". Ils ne concordent pas, donc les réflexions sont fortes ici : refaites-le un peu plus loin."," directions). Turn more slowly and try again.":" directions). Tournez plus lentement et réessayez.","Delete the GPS readings stored on this phone?":"Supprimer les mesures GPS enregistrées sur ce téléphone ?","No GPS readings stored on this phone yet":"Aucune mesure GPS enregistrée sur ce téléphone pour le moment","Settings loaded into the form. Check them, then press Save & restart.":"Réglages chargés dans le formulaire. Vérifiez-les, puis appuyez sur Enregistrer et redémarrer.","This is not a MeshSpamTracker settings file":"Ce n'est pas un fichier de réglages MeshSpamTracker","Choose the -update.bin file first":"Choisissez d'abord le fichier -update.bin","Install ":"Installer "," and restart?":" et redémarrer ?","Uploading, keep this page open...":"Envoi en cours, gardez cette page ouverte...","Installed. Restarting...":"Installé. Redémarrage...","Failed: ":"Échec : ","Upload failed: ":"Échec de l'envoi : ","needs GPS: see the compass card":"GPS requis : voir la carte de la boussole","waiting for a good GPS fix":"en attente d'une bonne position GPS"," m since the last stop":" m depuis le dernier arrêt","-byte path hashes; the tracker reads any size.":" octet(s) ; le traqueur lit toutes les tailles.","here":"ici","Language on the board's screen":"Langue de l'écran de la carte","GPS + compass on":"GPS + boussole activés","The screen stays on. Put the phone in your pocket.":"L'écran reste allumé. Mettez le téléphone dans votre poche.","This phone did not allow keeping the screen on. Set the screen timeout to the longest value in the phone settings.":"Ce téléphone n'a pas permis de garder l'écran allumé. Dans ses réglages, choisissez la durée la plus longue avant l'extinction de l'écran.","GPS and compass are blocked on this page.":"Le GPS et la boussole sont bloqués sur cette page.","GPS is blocked on this page. See the one-time Chrome setup in the compass card.":"Le GPS est bloqué sur cette page. Voir la configuration unique de Chrome dans la carte de la boussole.","The settings of the board have not loaded yet. Wait a few seconds and try again.":"Les réglages de la carte ne sont pas encore chargés. Attendez quelques secondes et réessayez.","Not saved. The board needs a frequency between 150 and 960 MHz.":"Non enregistré. La carte a besoin d'une fréquence entre 150 et 960 MHz."};)LJS";
const char LANG_DE[] PROGMEM = R"LJS(L={"The board's own compass uses readings of the last (minutes)":"Der Kompass des Boards selbst nutzt die Messwerte der letzten (Minuten)","Easier on Android: open meshspamtracker.org/v3 in Chrome and connect by Bluetooth. Mobile data can stay on, and GPS works without the setup above.":"Einfacher auf Android: meshspamtracker.org/v3 in Chrome öffnen und per Bluetooth verbinden. Mobile Daten können an bleiben, und GPS geht ohne die Einstellung oben.","Dir mid":"Dir. Mitte","Middle value of this stop":"Mittlerer Wert dieses Halts","needs 5 direct messages, a step or two apart":"braucht 5 direkte Nachrichten, je ein bis zwei Schritte versetzt","stop":"Halt","no clear difference":"kein klarer Unterschied","Share heard directly at this stop":"Direkt gehörter Anteil an diesem Halt","stay until 10 messages":"bis 10 Nachrichten bleiben","Possible flood: messages of length ":"Mögliche Flut: Nachrichten der Länge ",", about ":", etwa "," per hour, channels ":" pro Stunde, Kanäle ","Add to tracking":"Zur Verfolgung hinzufügen","Added to the settings below. Check them, then press Save & restart.":"Zu den Einstellungen unten hinzugefügt. Prüfen, dann Speichern und neu starten drücken.","Check the antenna: reception dropped suddenly.":"Antenne prüfen: Der Empfang ist plötzlich eingebrochen.","Go there (Google Maps)":"Dorthin (Google Maps)","Voice":"Sprache","Next point: worked out from the direct readings so far. It moves as new ones arrive.":"Nächster Punkt: aus den bisherigen direkten Messungen berechnet. Er verschiebt sich, wenn neue eintreffen.","No direct signal yet. Keep moving.":"Noch kein direktes Signal. Weiterfahren.","Next point: ":"Nächster Punkt: ","Go to the strongest spot: ":"Zur stärksten Stelle: ","best ":"bester "," direct":" direkt","Voice on":"Sprache an","Direct signal, minus ":"Direktes Signal, minus ",", strongest so far":", bisher das stärkste","Next point, ":"Nächster Punkt, ","Go back to the strongest spot, ":"Zurück zur stärksten Stelle, "," metres, direction ":" Meter, Richtung ","north":"Norden","north-east":"Nordosten","east":"Osten","south-east":"Südosten","south":"Süden","south-west":"Südwesten","west":"Westen","north-west":"Nordwesten","Arrow: direction where the signal rises (wedge = uncertainty). White dot: strongest spot so far. Uses only copies heard straight from the transmitter.":"Pfeil: Richtung, in der das Signal ansteigt (Keil = Unsicherheit). Weißer Punkt: bisher stärkste Stelle. Nutzt nur Kopien, die direkt vom Sender gehört wurden."," of 6 direct readings with a GPS fix. Keep moving.":" von 6 direkten Messungen mit GPS-Fix. Bleiben Sie in Bewegung."," Only relayed copies so far: they point at repeaters, so there is no arrow.":" Bisher nur weitergeleitete Kopien: Sie zeigen auf Repeater, daher kein Pfeil.","Spam, length ":"Spam, Länge ","Pocket mode":"Taschenmodus","Hold 3 seconds to exit":"Zum Beenden 3 Sekunden halten","Setup needed.":"Einrichtung nötig.","Enter your mesh's radio settings and what you want to track under":"Geben Sie die Funkeinstellungen Ihres Netzes und das, was Sie verfolgen wollen, ein unter","Settings":"Einstellungen","at the bottom, then press Save & restart. The radio stays off until then.":"ganz unten und drücken Sie dann Speichern und neu starten. Das Funkmodul bleibt bis dahin aus.","Opened from the Wi-Fi sign-in window?":"Aus dem WLAN-Anmeldefenster geöffnet?","Keep this Wi-Fi connected":"Dieses WLAN verbunden lassen","Then open http://192.168.4.1 in Chrome. GPS, downloads, choosing files and the firmware update only work there, not in this sign-in window.":"Öffnen Sie dann http://192.168.4.1 in Chrome. GPS, Downloads, Dateiauswahl und Firmware-Update funktionieren nur dort, nicht in diesem Anmeldefenster.","New stop":"Neuer Halt","New stop automatically every":"Automatisch neuer Halt alle","This stop: first copies of spam packets":"Dieser Halt: Erstkopien von Spam-Paketen","Heard":"Gehört","directly":"direkt","· best":"· bester Wert","dBm · avg":"dBm · Mittel","All first copies (most come via repeaters): best":"Alle Erstkopien (die meisten kommen über Repeater): bester Wert","dB · min hops":"dB · min. Hops","Tracked bot (":"Verfolgter Bot (","), this stop (first copies)":"), dieser Halt (Erstkopien)","Heard directly:":"Direkt gehört:","All first copies: best":"Alle Erstkopien: bester Wert","Repeaters seen most in spam paths":"Am häufigsten in Spam-Pfaden gesehene Repeater","The spammer's made-up hops change every time, so the real repeaters near the source rise to the top. \"Last hop\" means it handed the packet to this board.":"Die vom Sender erfundenen Hops ändern sich jedes Mal, daher steigen die echten Repeater nahe der Quelle nach oben. „Letzter Hop“ heißt, er hat das Paket an dieses Board übergeben.","Spam packets":"Spam-Pakete","Share":"Anteil","As last hop":"Als letzter Hop","Signal compass":"Signalkompass","off":"aus","Follow":"Folgen","Both":"Beide","last":"letzte","Turn on GPS + compass":"GPS + Kompass einschalten","One-time setup in Chrome on Android: open":"Einmalige Einrichtung in Chrome auf Android: öffnen Sie",", search":", suchen Sie",", type":", geben Sie ein:",", set it to Enabled, press Relaunch. Then open http://192.168.4.1 in Chrome itself (not the Wi-Fi sign-in window) and allow location. iPhones can't do this.":", stellen Sie Enabled ein und drücken Sie Relaunch. Öffnen Sie dann http://192.168.4.1 in Chrome selbst (nicht im WLAN-Anmeldefenster) und erlauben Sie den Standort. Auf iPhones geht das nicht.","Arrow: direction where the signal rises (wedge = uncertainty). White dot: strongest spot so far. Uses only receptions heard straight from the transmitter when there are enough.":"Pfeil: Richtung, in der das Signal ansteigt (Keil = Unsicherheit). Weißer Punkt: bisher stärkste Stelle. Nutzt nur direkt vom Sender gehörte Empfänge, wenn es genug davon gibt.","Map of your readings (fills in as you move, red = strong):":"Karte Ihrer Messungen (füllt sich beim Bewegen, rot = stark):","Start turn test":"Drehtest starten","Clear readings":"Messungen löschen","Pocket mode keeps this phone's screen on but black and ignores touches, so its GPS keeps feeding the board while the phone is in your pocket. Read the result on the board: press PRG to change screen (signal, compass, GPS, repeaters), hold PRG for 1 second to make a stop.":"Der Taschenmodus lässt den Bildschirm dieses Telefons an, aber schwarz, und ignoriert Berührungen, damit sein GPS das Board weiter versorgt, während das Telefon in der Tasche steckt. Lesen Sie das Ergebnis am Board ab: PRG drücken wechselt den Bildschirm (Signal, Kompass, GPS, Repeater), PRG 1 Sekunde halten macht einen Halt.","Directional antenna (Yagi) on the board":"Richtantenne (Yagi) am Board","Turn test: for the last few hundred metres, when the signal is strong (better than about −90 dBm).":"Drehtest: für die letzten paar hundert Meter, wenn das Signal stark ist (besser als etwa −90 dBm).","Last spam and bot receptions":"Letzte Spam- und Bot-Empfänge","Time":"Zeit","Ch":"Kan.","Len":"Länge","Hops":"Hops","Copy":"Kopie","Stops":"Halte","Place":"Ort","Direct":"Direkt","Dir best":"Best direkt","All best":"Best alle","Min h":"Min. Hops","Bot dir":"Bot direkt","Bot best":"Bot best","Download full log":"Ganzes Protokoll herunterladen","Download stop summary":"Halte-Übersicht herunterladen","Stops map (KML)":"Karte der Halte (KML)","Stops (GPX)":"Halte (GPX)","Readings map (KML)":"Karte der Messungen (KML)","Readings (GPX)":"Messungen (GPX)","KML files open in Google Earth or Google My Maps. Stops need GPS turned on in the compass card to get a position.":"KML-Dateien lassen sich in Google Earth oder Google My Maps öffnen. Halte bekommen nur dann eine Position, wenn GPS in der Kompass-Karte eingeschaltet ist.","Radio: copy these from your mesh's settings in the MeshCore app. The board only listens, it never transmits.":"Funk: Übernehmen Sie diese Werte aus den Einstellungen Ihres Netzes in der MeshCore-App. Das Board hört nur zu, es sendet nie.","Preset":"Voreinstellung","Custom (type the values below)":"Eigene (Werte unten eintragen)","Frequency MHz":"Frequenz MHz","Bandwidth kHz":"Bandbreite kHz","Spam: channel messages on these channel hashes count as spam. Leave lengths empty to count any size.":"Spam: Kanalnachrichten auf diesen Kanal-Hashes zählen als Spam. Längen leer lassen, um jede Größe zu zählen.","Channel hashes (hex)":"Kanal-Hashes (hex)","Ciphertext lengths":"Längen des Chiffretexts","Also spam: channel messages with":"Auch Spam: Kanalnachrichten mit","(off)":"(aus)","1-byte":"1 Byte","2-byte":"2 Byte","3-byte":"3 Byte","path hashes":"Pfad-Hashes","Use this when the spam's path hash size differs from your mesh's normal traffic. Readable messages from other senders are not counted.":"Nutzen Sie das, wenn sich die Pfad-Hash-Größe des Spams vom normalen Verkehr Ihres Netzes unterscheidet. Lesbare Nachrichten anderer Absender werden nicht gezählt.","Bot: messages on the Public channel (and on the extra channel below) are decoded. A sender name or a keyword below makes it count as the bot. Lookalike letters (Cyrillic, Greek...) are folded, so one spelling is enough. Comma separated, up to 8 each.":"Bot: Nachrichten im Kanal Public (und im Zusatzkanal unten) werden entschlüsselt. Ein Absendername oder ein Stichwort unten lässt sie als Bot zählen. Ähnlich aussehende Buchstaben (Kyrillisch, Griechisch...) werden angeglichen, eine Schreibweise genügt. Durch Kommas getrennt, je bis zu 8.","Bot names":"Bot-Namen","Keywords":"Stichwörter","Extra channel key":"Schlüssel des Zusatzkanals","Your own or nearby repeaters (hex hashes, e.g. a1,b2). Copies relayed by them never count as \"direct\". The board also learns repeaters by itself while it listens.":"Ihre eigenen oder nahe Repeater (Hex-Hashes, z. B. a1,b2). Von ihnen weitergeleitete Kopien zählen nie als „direkt“. Das Board lernt Repeater beim Zuhören auch selbst.","Ignore repeaters":"Repeater ignorieren","Wi-Fi password":"WLAN-Passwort","Turn the screen upside down":"Anzeige auf den Kopf stellen","Open this page by itself when a phone joins the Wi-Fi":"Diese Seite von selbst öffnen, wenn ein Telefon dem WLAN beitritt","Save & restart":"Speichern und neu starten","Clear log":"Protokoll löschen","Export settings":"Einstellungen exportieren","Import settings":"Einstellungen importieren","Export saves everything above except the extra channel key and the Wi-Fi password, to share with your community. Import fills the form; press Save & restart to apply.":"Der Export speichert alles oben außer dem Schlüssel des Zusatzkanals und dem WLAN-Passwort, zum Teilen mit Ihrer Community. Der Import füllt das Formular; mit Speichern und neu starten übernehmen.","Firmware update: choose the file ending in":"Firmware-Update: Wählen Sie die Datei mit der Endung",". Settings, log and stops are kept.":". Einstellungen, Protokoll und Halte bleiben erhalten.","Update firmware":"Firmware aktualisieren","Place name (e.g. market square)":"Ortsname (z. B. Marktplatz)","e.g. 869.525":"z. B. 869.525","e.g. 11,5c":"z. B. 11,5c","e.g. 64,120 (empty = any)":"z. B. 64,120 (leer = jede)","e.g. spammer,alert":"z. B. spammer,alert","words found in the bot's text":"Wörter aus dem Text des Bots","hex or base64, optional":"hex oder base64, optional","e.g. a1,b2":"z. B. a1,b2","8 or more characters":"8 oder mehr Zeichen","Save settings and restart?":"Einstellungen speichern und neu starten?","Wi-Fi password needs 8 or more characters":"Das WLAN-Passwort braucht 8 oder mehr Zeichen","Delete the whole log on the device? Download it first!":"Das ganze Protokoll auf dem Gerät löschen? Erst herunterladen!","Suggested MeshCore preset (list as in the MeshCore app, Dec 2026).":"Vorgeschlagene MeshCore-Voreinstellung (Liste wie in der MeshCore-App, Dez. 2026)."," This mesh uses ":" Dieses Netz nutzt Pfad-Hashes mit ","not set up":"nicht eingerichtet"," · battery ":" · Akku ","Extra channel hash: ":"Hash des Zusatzkanals: ","Key not valid (needs 16 bytes)":"Schlüssel ungültig (braucht 16 Byte)","none set":"nichts festgelegt","Last: \"":"Zuletzt: \""," min ago · total ":" min her · gesamt ","Not heard yet":"Noch nicht gehört","Set bot names or keywords in Settings to track a bot":"Legen Sie in den Einstellungen Bot-Namen oder Stichwörter fest, um einen Bot zu verfolgen","Current stop #":"Aktueller Halt Nr. ","\" since ":"\" seit "," (time from the mesh)":" (Zeit aus dem Netz)"," (time not synced)":" (Zeit nicht synchronisiert)"," · learning repeaters, direct counts start in ":" · lernt Repeater, Direktzählung beginnt in ","Last: ":"Zuletzt: "," s ago":" s her","No spam heard yet":"Noch kein Spam gehört","1st direct":"1. direkt","1st relayed":"1. weitergeleitet","No spam with a path heard since the board started":"Seit dem Start des Boards kein Spam mit Pfad gehört","Packets ":"Pakete "," · CRC errors ":" · CRC-Fehler "," · storage ":" · Speicher ","% (when the log is full the oldest half is dropped)":"% (ist das Protokoll voll, wird die älteste Hälfte verworfen)"," · FULL - download and clear!":" · VOLL - herunterladen und löschen!","no GPS fix yet":"noch kein GPS-Fix","no compass (map is north-up)":"kein Kompass (Karte ist genordet)","heading ":"Richtung "," readings":" Messungen"," (weak)":" (schwach)","Collecting: ":"Sammle: "," of 6 readings with a GPS fix. Keep moving.":" von 6 Messungen mit GPS-Fix. Bleiben Sie in Bewegung.","Spread out more: readings cover only ":"Weiter verteilen: Die Messungen decken nur "," m. Move 100–300 m in different directions.":" m ab. Gehen Sie 100–300 m in verschiedene Richtungen.","Signal rises about ":"Das Signal steigt um etwa "," dB per 100 m towards ":" dB pro 100 m in Richtung ","Rough, keep sampling.":"Grob, weiter messen.","Too noisy to trust yet: move around more, or use the strongest spot.":"Noch zu verrauscht, um ihm zu trauen: Bewegen Sie sich mehr oder nutzen Sie die stärkste Stelle."," Strongest spot so far (":" Bisher stärkste Stelle ("," dBm) is ":" dBm): "," m away at ":" m entfernt, Richtung ","No compass reading yet. Turn on GPS + compass first (and wave the phone in a figure 8).":"Noch kein Kompasswert. Schalten Sie zuerst GPS + Kompass ein (und bewegen Sie das Telefon in einer Acht).","Finish Yagi sweep":"Yagi-Schwenk beenden","Finish turn test":"Drehtest beenden","Yagi sweep: hold the phone so its top points the same way as the antenna, at least 30 cm from it. Point, wait for two new readings, then turn about 30°. Go all the way round.":"Yagi-Schwenk: Halten Sie das Telefon so, dass seine Oberkante in dieselbe Richtung zeigt wie die Antenne, mindestens 30 cm von ihr entfernt. Zielen, zwei neue Messungen abwarten, dann um etwa 30° drehen. Einmal ganz herum.","Hold the board flat against your chest, antenna up, phone in front of you. Turn a little (about 45°) after each new reading, until you have gone round once (4–6 min).":"Halten Sie das Board flach an die Brust, Antenne nach oben, Telefon vor sich. Drehen Sie sich nach jeder neuen Messung ein Stück (etwa 45°), bis Sie einmal herum sind (4–6 min).","Yagi sweep: strongest towards ":"Yagi-Schwenk: am stärksten in Richtung "," dB above the weakest direction":" dB über der schwächsten Richtung"," dB above the opposite side":" dB über der Gegenseite","That is a small difference, so reflections are strong here: try again from another spot.":"Das ist ein kleiner Unterschied, also sind die Reflexionen hier stark: Versuchen Sie es von einer anderen Stelle erneut.","From ":"Aus "," readings in ":" Messungen in "," of 12 directions.":" von 12 Richtungen.","Not enough readings (":"Zu wenige Messungen ("," directions). Stay longer in each direction and go all the way round.":" Richtungen). Bleiben Sie länger in jeder Richtung und drehen Sie sich ganz herum.","Turn test: transmitter most likely towards ":"Drehtest: Sender am wahrscheinlichsten in Richtung ","). Strongest facing ":"). Am stärksten mit Blick nach ","°, weakest with your back to ":"°, am schwächsten mit dem Rücken zu ","°, difference ":"°, Unterschied ",". Both agree.":". Beide stimmen überein.",". They disagree, so reflections are strong here: repeat it a bit further on.":". Sie widersprechen sich, also sind die Reflexionen hier stark: Wiederholen Sie es ein Stück weiter."," directions). Turn more slowly and try again.":" Richtungen). Drehen Sie sich langsamer und versuchen Sie es erneut.","Delete the GPS readings stored on this phone?":"Die auf diesem Telefon gespeicherten GPS-Messungen löschen?","No GPS readings stored on this phone yet":"Auf diesem Telefon sind noch keine GPS-Messungen gespeichert","Settings loaded into the form. Check them, then press Save & restart.":"Einstellungen ins Formular geladen. Prüfen Sie sie und drücken Sie dann Speichern und neu starten.","This is not a MeshSpamTracker settings file":"Das ist keine MeshSpamTracker-Einstellungsdatei","Choose the -update.bin file first":"Wählen Sie zuerst die Datei -update.bin","Install ":"Datei "," and restart?":" installieren und neu starten?","Uploading, keep this page open...":"Wird hochgeladen, Seite geöffnet lassen...","Installed. Restarting...":"Installiert. Neustart...","Failed: ":"Fehlgeschlagen: ","Upload failed: ":"Hochladen fehlgeschlagen: ","needs GPS: see the compass card":"braucht GPS: siehe Kompass-Karte","waiting for a good GPS fix":"warte auf einen guten GPS-Fix"," m since the last stop":" m seit dem letzten Halt","-byte path hashes; the tracker reads any size.":" Byte; der Tracker liest jede Größe.","here":"hier","Language on the board's screen":"Sprache auf dem Bildschirm des Boards","GPS + compass on":"GPS + Kompass an","The screen stays on. Put the phone in your pocket.":"Der Bildschirm bleibt an. Stecken Sie das Telefon in die Tasche.","This phone did not allow keeping the screen on. Set the screen timeout to the longest value in the phone settings.":"Dieses Telefon ließ nicht zu, dass der Bildschirm an bleibt. Stellen Sie in den Telefoneinstellungen die längste Zeit bis zum Ausschalten des Bildschirms ein.","GPS and compass are blocked on this page.":"GPS und Kompass sind auf dieser Seite gesperrt.","GPS is blocked on this page. See the one-time Chrome setup in the compass card.":"GPS ist auf dieser Seite gesperrt. Siehe die einmalige Chrome-Einrichtung in der Kompass-Karte.","The settings of the board have not loaded yet. Wait a few seconds and try again.":"Die Einstellungen des Boards sind noch nicht geladen. Warten Sie ein paar Sekunden und versuchen Sie es noch einmal.","Not saved. The board needs a frequency between 150 and 960 MHz.":"Nicht gespeichert. Das Board braucht eine Frequenz zwischen 150 und 960 MHz."};)LJS";
const char LANG_IT[] PROGMEM = R"LJS(L={"The board's own compass uses readings of the last (minutes)":"La bussola della scheda stessa usa le letture degli ultimi (minuti)","Easier on Android: open meshspamtracker.org/v3 in Chrome and connect by Bluetooth. Mobile data can stay on, and GPS works without the setup above.":"Più semplice su Android: apri meshspamtracker.org/v3 in Chrome e collegati via Bluetooth. I dati mobili possono restare attivi e il GPS funziona senza la configurazione qui sopra.","Dir mid":"Dir. centrale","Middle value of this stop":"Valore centrale di questa sosta","needs 5 direct messages, a step or two apart":"servono 5 messaggi diretti, a uno o due passi di distanza","stop":"sosta","no clear difference":"nessuna differenza chiara","Share heard directly at this stop":"Quota sentita direttamente in questa sosta","stay until 10 messages":"resti fino a 10 messaggi","Possible flood: messages of length ":"Possibile flood: messaggi di lunghezza ",", about ":", circa "," per hour, channels ":" all'ora, canali ","Add to tracking":"Aggiungi al tracciamento","Added to the settings below. Check them, then press Save & restart.":"Aggiunto alle impostazioni qui sotto. Controllale, poi premi Salva e riavvia.","Check the antenna: reception dropped suddenly.":"Controlla l'antenna: la ricezione è crollata all'improvviso.","Go there (Google Maps)":"Vai lì (Google Maps)","Voice":"Voce","Next point: worked out from the direct readings so far. It moves as new ones arrive.":"Punto successivo: calcolato dalle letture dirette finora. Si sposta quando ne arrivano di nuove.","No direct signal yet. Keep moving.":"Ancora nessun segnale diretto. Continua a muoverti.","Next point: ":"Punto successivo: ","Go to the strongest spot: ":"Vai al punto più forte: ","best ":"migliore "," direct":" dirette","Voice on":"Voce attiva","Direct signal, minus ":"Segnale diretto, meno ",", strongest so far":", il più forte finora","Next point, ":"Punto successivo, ","Go back to the strongest spot, ":"Torna al punto più forte, "," metres, direction ":" metri, direzione ","north":"nord","north-east":"nord-est","east":"est","south-east":"sud-est","south":"sud","south-west":"sud-ovest","west":"ovest","north-west":"nord-ovest","Arrow: direction where the signal rises (wedge = uncertainty). White dot: strongest spot so far. Uses only copies heard straight from the transmitter.":"Freccia: direzione in cui il segnale aumenta (settore = incertezza). Punto bianco: punto più forte finora. Usa solo le copie sentite direttamente dal trasmettitore."," of 6 direct readings with a GPS fix. Keep moving.":" di 6 letture dirette con fix GPS. Continua a muoverti."," Only relayed copies so far: they point at repeaters, so there is no arrow.":" Finora solo copie ritrasmesse: indicano i ripetitori, quindi nessuna freccia.","Spam, length ":"Spam, lunghezza ","Pocket mode":"Modalità tasca","Hold 3 seconds to exit":"Tieni premuto 3 secondi per uscire","Setup needed.":"Configurazione necessaria.","Enter your mesh's radio settings and what you want to track under":"Inserisci le impostazioni radio della tua rete e ciò che vuoi tracciare in","Settings":"Impostazioni","at the bottom, then press Save & restart. The radio stays off until then.":"in fondo, poi premi Salva e riavvia. La radio resta spenta fino ad allora.","Opened from the Wi-Fi sign-in window?":"Aperta dalla finestra di accesso Wi-Fi?","Keep this Wi-Fi connected":"Mantieni questo Wi-Fi connesso","Then open http://192.168.4.1 in Chrome. GPS, downloads, choosing files and the firmware update only work there, not in this sign-in window.":"Poi apri http://192.168.4.1 in Chrome. GPS, download, scelta dei file e aggiornamento del firmware funzionano solo lì, non in questa finestra di accesso.","New stop":"Nuova sosta","New stop automatically every":"Nuova sosta automatica ogni","This stop: first copies of spam packets":"Questa sosta: prime copie dei pacchetti di spam","Heard":"Sentite","directly":"direttamente","· best":"· migliore","dBm · avg":"dBm · media","All first copies (most come via repeaters): best":"Tutte le prime copie (la maggior parte arriva tramite ripetitori): migliore","dB · min hops":"dB · salti min.","Tracked bot (":"Bot tracciato (","), this stop (first copies)":"), questa sosta (prime copie)","Heard directly:":"Sentite direttamente:","All first copies: best":"Tutte le prime copie: migliore","Repeaters seen most in spam paths":"Ripetitori più visti nei percorsi dello spam","The spammer's made-up hops change every time, so the real repeaters near the source rise to the top. \"Last hop\" means it handed the packet to this board.":"I salti inventati da chi trasmette cambiano ogni volta, quindi i ripetitori reali vicini alla sorgente salgono in cima. \"Ultimo salto\" significa che ha consegnato il pacchetto a questa scheda.","Spam packets":"Pacchetti di spam","Share":"Quota","As last hop":"Come ultimo salto","Signal compass":"Bussola del segnale","off":"spenta","Follow":"Segui","Both":"Entrambi","last":"ultimi","Turn on GPS + compass":"Attiva GPS + bussola","One-time setup in Chrome on Android: open":"Configurazione una tantum in Chrome su Android: apri",", search":", cerca",", type":", scrivi",", set it to Enabled, press Relaunch. Then open http://192.168.4.1 in Chrome itself (not the Wi-Fi sign-in window) and allow location. iPhones can't do this.":", scegli Enabled e premi Relaunch. Poi apri http://192.168.4.1 in Chrome stesso (non nella finestra di accesso Wi-Fi) e consenti la posizione. Gli iPhone non possono farlo.","Arrow: direction where the signal rises (wedge = uncertainty). White dot: strongest spot so far. Uses only receptions heard straight from the transmitter when there are enough.":"Freccia: direzione in cui il segnale aumenta (settore = incertezza). Punto bianco: punto più forte finora. Usa solo le ricezioni sentite direttamente dal trasmettitore quando ce ne sono abbastanza.","Map of your readings (fills in as you move, red = strong):":"Mappa delle tue letture (si riempie mentre ti muovi, rosso = forte):","Start turn test":"Avvia test di rotazione","Clear readings":"Cancella letture","Pocket mode keeps this phone's screen on but black and ignores touches, so its GPS keeps feeding the board while the phone is in your pocket. Read the result on the board: press PRG to change screen (signal, compass, GPS, repeaters), hold PRG for 1 second to make a stop.":"La modalità tasca tiene lo schermo di questo telefono acceso ma nero e ignora i tocchi, così il suo GPS continua ad alimentare la scheda mentre il telefono è in tasca. Leggi il risultato sulla scheda: premi PRG per cambiare schermata (segnale, bussola, GPS, ripetitori), tieni premuto PRG 1 secondo per fare una sosta.","Directional antenna (Yagi) on the board":"Antenna direzionale (Yagi) sulla scheda","Turn test: for the last few hundred metres, when the signal is strong (better than about −90 dBm).":"Test di rotazione: per le ultime centinaia di metri, quando il segnale è forte (migliore di circa −90 dBm).","Last spam and bot receptions":"Ultime ricezioni di spam e bot","Time":"Ora","Ch":"Can.","Len":"Lungh.","Hops":"Salti","Copy":"Copia","Stops":"Soste","Place":"Luogo","Direct":"Dirette","Dir best":"Migl. dir.","All best":"Migl. tutte","Min h":"Salti min","Bot dir":"Bot dir.","Bot best":"Bot migl.","Download full log":"Scarica il registro completo","Download stop summary":"Scarica il riepilogo delle soste","Stops map (KML)":"Mappa delle soste (KML)","Stops (GPX)":"Soste (GPX)","Readings map (KML)":"Mappa delle letture (KML)","Readings (GPX)":"Letture (GPX)","KML files open in Google Earth or Google My Maps. Stops need GPS turned on in the compass card to get a position.":"I file KML si aprono in Google Earth o Google My Maps. Le soste hanno una posizione solo se il GPS è attivo nel riquadro della bussola.","Radio: copy these from your mesh's settings in the MeshCore app. The board only listens, it never transmits.":"Radio: copia questi valori dalle impostazioni della tua rete nell'app MeshCore. La scheda ascolta soltanto, non trasmette mai.","Preset":"Preimpostazione","Custom (type the values below)":"Personalizzato (scrivi i valori qui sotto)","Frequency MHz":"Frequenza MHz","Bandwidth kHz":"Larghezza di banda kHz","Spam: channel messages on these channel hashes count as spam. Leave lengths empty to count any size.":"Spam: i messaggi di canale su questi hash di canale contano come spam. Lascia vuote le lunghezze per contare qualsiasi dimensione.","Channel hashes (hex)":"Hash di canale (hex)","Ciphertext lengths":"Lunghezze del testo cifrato","Also spam: channel messages with":"Anche spam: messaggi di canale con","(off)":"(disattivato)","1-byte":"1 byte","2-byte":"2 byte","3-byte":"3 byte","path hashes":"di hash di percorso","Use this when the spam's path hash size differs from your mesh's normal traffic. Readable messages from other senders are not counted.":"Usalo quando la dimensione dell'hash di percorso dello spam è diversa dal traffico normale della tua rete. I messaggi leggibili di altri mittenti non vengono contati.","Bot: messages on the Public channel (and on the extra channel below) are decoded. A sender name or a keyword below makes it count as the bot. Lookalike letters (Cyrillic, Greek...) are folded, so one spelling is enough. Comma separated, up to 8 each.":"Bot: i messaggi sul canale Public (e sul canale extra qui sotto) vengono decodificati. Un nome mittente o una parola chiave qui sotto li fa contare come bot. Le lettere simili (cirillico, greco...) vengono uniformate, quindi basta una grafia. Separati da virgole, fino a 8 ciascuno.","Bot names":"Nomi del bot","Keywords":"Parole chiave","Extra channel key":"Chiave del canale extra","Your own or nearby repeaters (hex hashes, e.g. a1,b2). Copies relayed by them never count as \"direct\". The board also learns repeaters by itself while it listens.":"I tuoi ripetitori o quelli vicini (hash hex, ad es. a1,b2). Le copie ritrasmesse da loro non contano mai come \"dirette\". La scheda impara i ripetitori anche da sola mentre ascolta.","Ignore repeaters":"Ripetitori da ignorare","Wi-Fi password":"Password Wi-Fi","Turn the screen upside down":"Capovolgere lo schermo","Open this page by itself when a phone joins the Wi-Fi":"Apri questa pagina da sola quando un telefono si collega al Wi-Fi","Save & restart":"Salva e riavvia","Clear log":"Cancella registro","Export settings":"Esporta impostazioni","Import settings":"Importa impostazioni","Export saves everything above except the extra channel key and the Wi-Fi password, to share with your community. Import fills the form; press Save & restart to apply.":"L'esportazione salva tutto quanto sopra tranne la chiave del canale extra e la password Wi-Fi, da condividere con la tua comunità. L'importazione riempie il modulo; premi Salva e riavvia per applicare.","Firmware update: choose the file ending in":"Aggiornamento firmware: scegli il file che termina con",". Settings, log and stops are kept.":". Impostazioni, registro e soste vengono conservati.","Update firmware":"Aggiorna firmware","Place name (e.g. market square)":"Nome del luogo (ad es. piazza del mercato)","e.g. 869.525":"ad es. 869.525","e.g. 11,5c":"ad es. 11,5c","e.g. 64,120 (empty = any)":"ad es. 64,120 (vuoto = qualsiasi)","e.g. spammer,alert":"ad es. spammer,alert","words found in the bot's text":"parole presenti nel testo del bot","hex or base64, optional":"hex o base64, facoltativo","e.g. a1,b2":"ad es. a1,b2","8 or more characters":"8 o più caratteri","Save settings and restart?":"Salvare le impostazioni e riavviare?","Wi-Fi password needs 8 or more characters":"La password Wi-Fi deve avere 8 o più caratteri","Delete the whole log on the device? Download it first!":"Eliminare tutto il registro sul dispositivo? Prima scaricalo!","Suggested MeshCore preset (list as in the MeshCore app, Dec 2026).":"Preimpostazione MeshCore suggerita (elenco come nell'app MeshCore, dic. 2026)."," This mesh uses ":" Questa rete usa hash di percorso da ","not set up":"non configurato"," · battery ":" · batteria ","Extra channel hash: ":"Hash del canale extra: ","Key not valid (needs 16 bytes)":"Chiave non valida (servono 16 byte)","none set":"nessuno impostato","Last: \"":"Ultimo: \""," min ago · total ":" min fa · totale ","Not heard yet":"Non ancora sentito","Set bot names or keywords in Settings to track a bot":"Imposta nomi del bot o parole chiave in Impostazioni per tracciare un bot","Current stop #":"Sosta attuale n. ","\" since ":"\" dalle "," (time from the mesh)":" (ora dalla rete)"," (time not synced)":" (ora non sincronizzata)"," · learning repeaters, direct counts start in ":" · apprendimento dei ripetitori, i conteggi diretti iniziano tra ","Last: ":"Ultimo: "," s ago":" s fa","No spam heard yet":"Nessuno spam sentito finora","1st direct":"1ª diretta","1st relayed":"1ª ritrasmessa","No spam with a path heard since the board started":"Nessuno spam con percorso sentito da quando la scheda è partita","Packets ":"Pacchetti "," · CRC errors ":" · errori CRC "," · storage ":" · memoria ","% (when the log is full the oldest half is dropped)":"% (quando il registro è pieno, la metà più vecchia viene eliminata)"," · FULL - download and clear!":" · PIENO - scarica e cancella!","no GPS fix yet":"nessun fix GPS per ora","no compass (map is north-up)":"nessuna bussola (mappa con il nord in alto)","heading ":"direzione "," readings":" letture"," (weak)":" (debole)","Collecting: ":"Raccolta: "," of 6 readings with a GPS fix. Keep moving.":" di 6 letture con fix GPS. Continua a muoverti.","Spread out more: readings cover only ":"Allargati di più: le letture coprono solo "," m. Move 100–300 m in different directions.":" m. Spostati di 100–300 m in direzioni diverse.","Signal rises about ":"Il segnale aumenta di circa "," dB per 100 m towards ":" dB ogni 100 m verso ","Rough, keep sampling.":"Approssimativo, continua a campionare.","Too noisy to trust yet: move around more, or use the strongest spot.":"Ancora troppo rumoroso per fidarsi: muoviti di più o usa il punto più forte."," Strongest spot so far (":" Punto più forte finora ("," dBm) is ":" dBm): "," m away at ":" m di distanza, direzione ","No compass reading yet. Turn on GPS + compass first (and wave the phone in a figure 8).":"Nessuna lettura della bussola per ora. Attiva prima GPS + bussola (e muovi il telefono disegnando un 8).","Finish Yagi sweep":"Termina scansione Yagi","Finish turn test":"Termina test di rotazione","Yagi sweep: hold the phone so its top points the same way as the antenna, at least 30 cm from it. Point, wait for two new readings, then turn about 30°. Go all the way round.":"Scansione Yagi: tieni il telefono con la parte alta rivolta nella stessa direzione dell'antenna, ad almeno 30 cm da essa. Punta, attendi due nuove letture, poi ruota di circa 30°. Fai il giro completo.","Hold the board flat against your chest, antenna up, phone in front of you. Turn a little (about 45°) after each new reading, until you have gone round once (4–6 min).":"Tieni la scheda piatta contro il petto, antenna in alto, telefono davanti a te. Ruota un po' (circa 45°) dopo ogni nuova lettura, finché hai fatto un giro completo (4–6 min).","Yagi sweep: strongest towards ":"Scansione Yagi: più forte verso "," dB above the weakest direction":" dB sopra la direzione più debole"," dB above the opposite side":" dB sopra il lato opposto","That is a small difference, so reflections are strong here: try again from another spot.":"È una differenza piccola, quindi qui le riflessioni sono forti: riprova da un altro punto.","From ":"Da "," readings in ":" letture in "," of 12 directions.":" direzioni su 12.","Not enough readings (":"Letture insufficienti ("," directions). Stay longer in each direction and go all the way round.":" direzioni). Resta più a lungo in ogni direzione e fai il giro completo.","Turn test: transmitter most likely towards ":"Test di rotazione: trasmettitore più probabilmente verso ","). Strongest facing ":"). Più forte guardando verso ","°, weakest with your back to ":"°, più debole con le spalle a ","°, difference ":"°, differenza ",". Both agree.":". I due concordano.",". They disagree, so reflections are strong here: repeat it a bit further on.":". Non concordano, quindi qui le riflessioni sono forti: ripetilo un po' più avanti."," directions). Turn more slowly and try again.":" direzioni). Ruota più lentamente e riprova.","Delete the GPS readings stored on this phone?":"Eliminare le letture GPS salvate su questo telefono?","No GPS readings stored on this phone yet":"Nessuna lettura GPS salvata su questo telefono per ora","Settings loaded into the form. Check them, then press Save & restart.":"Impostazioni caricate nel modulo. Controllale, poi premi Salva e riavvia.","This is not a MeshSpamTracker settings file":"Questo non è un file di impostazioni MeshSpamTracker","Choose the -update.bin file first":"Scegli prima il file -update.bin","Install ":"Installare "," and restart?":" e riavviare?","Uploading, keep this page open...":"Caricamento in corso, tieni aperta questa pagina...","Installed. Restarting...":"Installato. Riavvio...","Failed: ":"Non riuscito: ","Upload failed: ":"Caricamento non riuscito: ","needs GPS: see the compass card":"serve il GPS: vedi il riquadro della bussola","waiting for a good GPS fix":"in attesa di un buon fix GPS"," m since the last stop":" m dall'ultima sosta","-byte path hashes; the tracker reads any size.":" byte; il tracker legge qualsiasi dimensione.","here":"qui","Language on the board's screen":"Lingua dello schermo della scheda","GPS + compass on":"GPS + bussola attivi","The screen stays on. Put the phone in your pocket.":"Lo schermo resta acceso. Metti il telefono in tasca.","This phone did not allow keeping the screen on. Set the screen timeout to the longest value in the phone settings.":"Questo telefono non ha permesso di tenere acceso lo schermo. Nelle impostazioni del telefono scegli il tempo più lungo prima dello spegnimento dello schermo.","GPS and compass are blocked on this page.":"GPS e bussola sono bloccati in questa pagina.","GPS is blocked on this page. See the one-time Chrome setup in the compass card.":"Il GPS è bloccato in questa pagina. Vedi la configurazione unica di Chrome nel riquadro della bussola.","The settings of the board have not loaded yet. Wait a few seconds and try again.":"Le impostazioni della scheda non sono ancora caricate. Aspetta qualche secondo e riprova.","Not saved. The board needs a frequency between 150 and 960 MHz.":"Non salvato. La scheda ha bisogno di una frequenza tra 150 e 960 MHz."};)LJS";
const char LANG_PL[] PROGMEM = R"LJS(L={"The board's own compass uses readings of the last (minutes)":"Kompas samej płytki używa odczytów z ostatnich (minut)","Easier on Android: open meshspamtracker.org/v3 in Chrome and connect by Bluetooth. Mobile data can stay on, and GPS works without the setup above.":"Łatwiej na Androidzie: otwórz meshspamtracker.org/v3 w Chrome i połącz przez Bluetooth. Dane komórkowe mogą zostać włączone, a GPS działa bez powyższej konfiguracji.","Dir mid":"Bezp. środek","Middle value of this stop":"Środkowa wartość tego postoju","needs 5 direct messages, a step or two apart":"potrzeba 5 bezpośrednich wiadomości, co jeden lub dwa kroki","stop":"postój","no clear difference":"brak wyraźnej różnicy","Share heard directly at this stop":"Część odebrana bezpośrednio na tym postoju","stay until 10 messages":"zostań do 10 wiadomości","Possible flood: messages of length ":"Możliwy zalew: wiadomości o długości ",", about ":", około "," per hour, channels ":" na godzinę, kanały ","Add to tracking":"Dodaj do śledzenia","Added to the settings below. Check them, then press Save & restart.":"Dodano do ustawień poniżej. Sprawdź je i naciśnij Zapisz i uruchom ponownie.","Check the antenna: reception dropped suddenly.":"Sprawdź antenę: odbiór nagle spadł.","Go there (Google Maps)":"Jedź tam (Google Maps)","Voice":"Głos","Next point: worked out from the direct readings so far. It moves as new ones arrive.":"Następny punkt: obliczony z dotychczasowych odczytów bezpośrednich. Przesuwa się, gdy przychodzą nowe.","No direct signal yet. Keep moving.":"Jeszcze brak sygnału bezpośredniego. Jedź dalej.","Next point: ":"Następny punkt: ","Go to the strongest spot: ":"Jedź do najsilniejszego miejsca: ","best ":"najlepszy "," direct":" bezpośrednich","Voice on":"Głos włączony","Direct signal, minus ":"Sygnał bezpośredni, minus ",", strongest so far":", najsilniejszy do tej pory","Next point, ":"Następny punkt, ","Go back to the strongest spot, ":"Wróć do najsilniejszego miejsca, "," metres, direction ":" metrów, kierunek ","north":"północ","north-east":"północny wschód","east":"wschód","south-east":"południowy wschód","south":"południe","south-west":"południowy zachód","west":"zachód","north-west":"północny zachód","Arrow: direction where the signal rises (wedge = uncertainty). White dot: strongest spot so far. Uses only copies heard straight from the transmitter.":"Strzałka: kierunek, w którym sygnał rośnie (klin = niepewność). Biała kropka: najsilniejsze miejsce do tej pory. Używa tylko kopii odebranych bezpośrednio z nadajnika."," of 6 direct readings with a GPS fix. Keep moving.":" z 6 odczytów bezpośrednich z pozycją GPS. Ruszaj się dalej."," Only relayed copies so far: they point at repeaters, so there is no arrow.":" Na razie tylko kopie przekazane: wskazują przemienniki, więc nie ma strzałki.","Spam, length ":"Spam, długość ","Pocket mode":"Tryb kieszonkowy","Hold 3 seconds to exit":"Przytrzymaj 3 sekundy, aby wyjść","Setup needed.":"Wymagana konfiguracja.","Enter your mesh's radio settings and what you want to track under":"Wpisz ustawienia radiowe swojej sieci i to, co chcesz śledzić, w sekcji","Settings":"Ustawienia","at the bottom, then press Save & restart. The radio stays off until then.":"na dole, a potem naciśnij Zapisz i uruchom ponownie. Do tego czasu radio jest wyłączone.","Opened from the Wi-Fi sign-in window?":"Otwarto z okna logowania Wi-Fi?","Keep this Wi-Fi connected":"Pozostań w tej sieci Wi-Fi","Then open http://192.168.4.1 in Chrome. GPS, downloads, choosing files and the firmware update only work there, not in this sign-in window.":"Następnie otwórz http://192.168.4.1 w Chrome. GPS, pobieranie, wybór plików i aktualizacja firmware działają tylko tam, nie w tym oknie logowania.","New stop":"Nowy postój","New stop automatically every":"Nowy postój automatycznie co","This stop: first copies of spam packets":"Ten postój: pierwsze kopie pakietów spamu","Heard":"Odebrane","directly":"bezpośrednio","· best":"· najlepszy","dBm · avg":"dBm · średnio","All first copies (most come via repeaters): best":"Wszystkie pierwsze kopie (większość przychodzi przez przemienniki): najlepszy","dB · min hops":"dB · min. skoków","Tracked bot (":"Śledzony bot (","), this stop (first copies)":"), ten postój (pierwsze kopie)","Heard directly:":"Odebrane bezpośrednio:","All first copies: best":"Wszystkie pierwsze kopie: najlepszy","Repeaters seen most in spam paths":"Przemienniki najczęściej widziane na ścieżkach spamu","The spammer's made-up hops change every time, so the real repeaters near the source rise to the top. \"Last hop\" means it handed the packet to this board.":"Skoki zmyślone przez nadawcę zmieniają się za każdym razem, więc prawdziwe przemienniki blisko źródła trafiają na górę listy. „Ostatni skok” oznacza, że przekazał pakiet tej płytce.","Spam packets":"Pakiety spamu","Share":"Udział","As last hop":"Jako ostatni skok","Signal compass":"Kompas sygnału","off":"wyłączony","Follow":"Śledź","Both":"Oba","last":"ostatnie","Turn on GPS + compass":"Włącz GPS + kompas","One-time setup in Chrome on Android: open":"Jednorazowa konfiguracja w Chrome na Androidzie: otwórz",", search":", wyszukaj",", type":", wpisz",", set it to Enabled, press Relaunch. Then open http://192.168.4.1 in Chrome itself (not the Wi-Fi sign-in window) and allow location. iPhones can't do this.":", ustaw Enabled i naciśnij Relaunch. Potem otwórz http://192.168.4.1 w samym Chrome (nie w oknie logowania Wi-Fi) i zezwól na lokalizację. Na iPhonie to niemożliwe.","Arrow: direction where the signal rises (wedge = uncertainty). White dot: strongest spot so far. Uses only receptions heard straight from the transmitter when there are enough.":"Strzałka: kierunek, w którym sygnał rośnie (klin = niepewność). Biała kropka: najsilniejsze miejsce do tej pory. Gdy jest ich dość, używa tylko odbiorów słyszanych prosto z nadajnika.","Map of your readings (fills in as you move, red = strong):":"Mapa Twoich odczytów (wypełnia się w ruchu, czerwony = silny):","Start turn test":"Rozpocznij test obrotu","Clear readings":"Wyczyść odczyty","Pocket mode keeps this phone's screen on but black and ignores touches, so its GPS keeps feeding the board while the phone is in your pocket. Read the result on the board: press PRG to change screen (signal, compass, GPS, repeaters), hold PRG for 1 second to make a stop.":"Tryb kieszonkowy utrzymuje ekran tego telefonu włączony, ale czarny, i ignoruje dotyk, dzięki czemu jego GPS dalej zasila płytkę, gdy telefon jest w kieszeni. Wynik odczytaj na płytce: naciśnij PRG, aby zmienić ekran (sygnał, kompas, GPS, przemienniki), przytrzymaj PRG 1 sekundę, aby zrobić postój.","Directional antenna (Yagi) on the board":"Antena kierunkowa (Yagi) na płytce","Turn test: for the last few hundred metres, when the signal is strong (better than about −90 dBm).":"Test obrotu: na ostatnie kilkaset metrów, gdy sygnał jest silny (lepszy niż około −90 dBm).","Last spam and bot receptions":"Ostatnie odbiory spamu i bota","Time":"Czas","Ch":"Kan.","Len":"Dług.","Hops":"Skoki","Copy":"Kopia","Stops":"Postoje","Place":"Miejsce","Direct":"Bezpośr.","Dir best":"Najl. bezp.","All best":"Najl. wsz.","Min h":"Min. skok.","Bot dir":"Bot bezp.","Bot best":"Bot najl.","Download full log":"Pobierz cały dziennik","Download stop summary":"Pobierz podsumowanie postojów","Stops map (KML)":"Mapa postojów (KML)","Stops (GPX)":"Postoje (GPX)","Readings map (KML)":"Mapa odczytów (KML)","Readings (GPX)":"Odczyty (GPX)","KML files open in Google Earth or Google My Maps. Stops need GPS turned on in the compass card to get a position.":"Pliki KML otwiera się w Google Earth lub Google My Maps. Postoje mają pozycję tylko wtedy, gdy GPS jest włączony w karcie kompasu.","Radio: copy these from your mesh's settings in the MeshCore app. The board only listens, it never transmits.":"Radio: przepisz te wartości z ustawień swojej sieci w aplikacji MeshCore. Płytka tylko słucha, nigdy nie nadaje.","Preset":"Ustawienie wstępne","Custom (type the values below)":"Własne (wpisz wartości poniżej)","Frequency MHz":"Częstotliwość MHz","Bandwidth kHz":"Szerokość pasma kHz","Spam: channel messages on these channel hashes count as spam. Leave lengths empty to count any size.":"Spam: wiadomości kanałowe na tych haszach kanałów liczą się jako spam. Zostaw długości puste, aby liczyć każdy rozmiar.","Channel hashes (hex)":"Hasze kanałów (hex)","Ciphertext lengths":"Długości szyfrogramu","Also spam: channel messages with":"Także spam: wiadomości kanałowe z","(off)":"(wyłączone)","1-byte":"1 bajt","2-byte":"2 bajty","3-byte":"3 bajty","path hashes":"haszu ścieżki","Use this when the spam's path hash size differs from your mesh's normal traffic. Readable messages from other senders are not counted.":"Użyj tego, gdy rozmiar haszu ścieżki spamu różni się od zwykłego ruchu w Twojej sieci. Czytelne wiadomości innych nadawców nie są liczone.","Bot: messages on the Public channel (and on the extra channel below) are decoded. A sender name or a keyword below makes it count as the bot. Lookalike letters (Cyrillic, Greek...) are folded, so one spelling is enough. Comma separated, up to 8 each.":"Bot: wiadomości na kanale Public (i na dodatkowym kanale poniżej) są dekodowane. Nazwa nadawcy lub słowo kluczowe poniżej sprawia, że liczą się jako bot. Podobnie wyglądające litery (cyrylica, greka...) są ujednolicane, więc wystarczy jedna pisownia. Oddzielone przecinkami, do 8 w każdym polu.","Bot names":"Nazwy bota","Keywords":"Słowa kluczowe","Extra channel key":"Klucz dodatkowego kanału","Your own or nearby repeaters (hex hashes, e.g. a1,b2). Copies relayed by them never count as \"direct\". The board also learns repeaters by itself while it listens.":"Twoje własne lub pobliskie przemienniki (hasze hex, np. a1,b2). Kopie przekazane przez nie nigdy nie liczą się jako „bezpośrednie”. Płytka sama też uczy się przemienników podczas nasłuchu.","Ignore repeaters":"Ignorowane przemienniki","Wi-Fi password":"Hasło Wi-Fi","Turn the screen upside down":"Obróć ekran do góry nogami","Open this page by itself when a phone joins the Wi-Fi":"Otwieraj tę stronę samoczynnie, gdy telefon dołączy do Wi-Fi","Save & restart":"Zapisz i uruchom ponownie","Clear log":"Wyczyść dziennik","Export settings":"Eksportuj ustawienia","Import settings":"Importuj ustawienia","Export saves everything above except the extra channel key and the Wi-Fi password, to share with your community. Import fills the form; press Save & restart to apply.":"Eksport zapisuje wszystko powyżej oprócz klucza dodatkowego kanału i hasła Wi-Fi, do udostępnienia społeczności. Import wypełnia formularz; naciśnij Zapisz i uruchom ponownie, aby zastosować.","Firmware update: choose the file ending in":"Aktualizacja firmware: wybierz plik kończący się na",". Settings, log and stops are kept.":". Ustawienia, dziennik i postoje zostają zachowane.","Update firmware":"Aktualizuj firmware","Place name (e.g. market square)":"Nazwa miejsca (np. rynek)","e.g. 869.525":"np. 869.525","e.g. 11,5c":"np. 11,5c","e.g. 64,120 (empty = any)":"np. 64,120 (puste = dowolna)","e.g. spammer,alert":"np. spammer,alert","words found in the bot's text":"słowa występujące w tekście bota","hex or base64, optional":"hex lub base64, opcjonalnie","e.g. a1,b2":"np. a1,b2","8 or more characters":"8 lub więcej znaków","Save settings and restart?":"Zapisać ustawienia i uruchomić ponownie?","Wi-Fi password needs 8 or more characters":"Hasło Wi-Fi musi mieć 8 lub więcej znaków","Delete the whole log on the device? Download it first!":"Usunąć cały dziennik z urządzenia? Najpierw go pobierz!","Suggested MeshCore preset (list as in the MeshCore app, Dec 2026).":"Sugerowane ustawienie MeshCore (lista jak w aplikacji MeshCore, grudzień 2026)."," This mesh uses ":" Ta sieć używa haszy ścieżki o rozmiarze ","not set up":"nie skonfigurowano"," · battery ":" · bateria ","Extra channel hash: ":"Hasz dodatkowego kanału: ","Key not valid (needs 16 bytes)":"Nieprawidłowy klucz (potrzeba 16 bajtów)","none set":"nic nie ustawiono","Last: \"":"Ostatnio: \""," min ago · total ":" min temu · razem ","Not heard yet":"Jeszcze nie słyszano","Set bot names or keywords in Settings to track a bot":"Ustaw nazwy bota lub słowa kluczowe w Ustawieniach, aby śledzić bota","Current stop #":"Bieżący postój nr ","\" since ":"\" od "," (time from the mesh)":" (czas z sieci)"," (time not synced)":" (czas niezsynchronizowany)"," · learning repeaters, direct counts start in ":" · uczenie się przemienników, liczenie bezpośrednich zacznie się za ","Last: ":"Ostatnio: "," s ago":" s temu","No spam heard yet":"Nie słyszano jeszcze spamu","1st direct":"1. bezpośr.","1st relayed":"1. przekazana","No spam with a path heard since the board started":"Od uruchomienia płytki nie słyszano spamu ze ścieżką","Packets ":"Pakiety "," · CRC errors ":" · błędy CRC "," · storage ":" · pamięć ","% (when the log is full the oldest half is dropped)":"% (gdy dziennik jest pełny, najstarsza połowa jest usuwana)"," · FULL - download and clear!":" · PEŁNY - pobierz i wyczyść!","no GPS fix yet":"brak jeszcze pozycji GPS","no compass (map is north-up)":"brak kompasu (mapa zorientowana na północ)","heading ":"kurs "," readings":" odczytów"," (weak)":" (słaby)","Collecting: ":"Zbieranie: "," of 6 readings with a GPS fix. Keep moving.":" z 6 odczytów z pozycją GPS. Ruszaj się dalej.","Spread out more: readings cover only ":"Rozejdź się szerzej: odczyty obejmują tylko "," m. Move 100–300 m in different directions.":" m. Przejdź 100–300 m w różnych kierunkach.","Signal rises about ":"Sygnał rośnie o około "," dB per 100 m towards ":" dB na 100 m w kierunku ","Rough, keep sampling.":"Zgrubnie, mierz dalej.","Too noisy to trust yet: move around more, or use the strongest spot.":"Zbyt duży szum, by temu ufać: poruszaj się więcej albo skorzystaj z najsilniejszego miejsca."," Strongest spot so far (":" Najsilniejsze miejsce do tej pory ("," dBm) is ":" dBm): "," m away at ":" m stąd, kierunek ","No compass reading yet. Turn on GPS + compass first (and wave the phone in a figure 8).":"Brak jeszcze odczytu kompasu. Najpierw włącz GPS + kompas (i zatocz telefonem ósemkę).","Finish Yagi sweep":"Zakończ przeszukiwanie Yagi","Finish turn test":"Zakończ test obrotu","Yagi sweep: hold the phone so its top points the same way as the antenna, at least 30 cm from it. Point, wait for two new readings, then turn about 30°. Go all the way round.":"Przeszukiwanie Yagi: trzymaj telefon tak, by jego góra wskazywała ten sam kierunek co antena, co najmniej 30 cm od niej. Wyceluj, poczekaj na dwa nowe odczyty, potem obróć się o około 30°. Zrób pełny obrót.","Hold the board flat against your chest, antenna up, phone in front of you. Turn a little (about 45°) after each new reading, until you have gone round once (4–6 min).":"Trzymaj płytkę płasko przy klatce piersiowej, anteną do góry, telefon przed sobą. Po każdym nowym odczycie obróć się trochę (około 45°), aż zrobisz pełny obrót (4–6 min).","Yagi sweep: strongest towards ":"Przeszukiwanie Yagi: najsilniej w kierunku "," dB above the weakest direction":" dB powyżej najsłabszego kierunku"," dB above the opposite side":" dB powyżej strony przeciwnej","That is a small difference, so reflections are strong here: try again from another spot.":"To mała różnica, więc odbicia są tu silne: spróbuj ponownie z innego miejsca.","From ":"Z "," readings in ":" odczytów w "," of 12 directions.":" z 12 kierunków.","Not enough readings (":"Za mało odczytów ("," directions). Stay longer in each direction and go all the way round.":" kierunków). Zostań dłużej w każdym kierunku i zrób pełny obrót.","Turn test: transmitter most likely towards ":"Test obrotu: nadajnik najpewniej w kierunku ","). Strongest facing ":"). Najsilniej przodem do ","°, weakest with your back to ":"°, najsłabiej tyłem do ","°, difference ":"°, różnica ",". Both agree.":". Oba wyniki się zgadzają.",". They disagree, so reflections are strong here: repeat it a bit further on.":". Wyniki się różnią, więc odbicia są tu silne: powtórz test trochę dalej."," directions). Turn more slowly and try again.":" kierunków). Obracaj się wolniej i spróbuj ponownie.","Delete the GPS readings stored on this phone?":"Usunąć odczyty GPS zapisane w tym telefonie?","No GPS readings stored on this phone yet":"W tym telefonie nie ma jeszcze zapisanych odczytów GPS","Settings loaded into the form. Check them, then press Save & restart.":"Ustawienia wczytane do formularza. Sprawdź je, a potem naciśnij Zapisz i uruchom ponownie.","This is not a MeshSpamTracker settings file":"To nie jest plik ustawień MeshSpamTracker","Choose the -update.bin file first":"Najpierw wybierz plik -update.bin","Install ":"Zainstalować "," and restart?":" i uruchomić ponownie?","Uploading, keep this page open...":"Wysyłanie, nie zamykaj tej strony...","Installed. Restarting...":"Zainstalowano. Ponowne uruchamianie...","Failed: ":"Nie powiodło się: ","Upload failed: ":"Wysyłanie nie powiodło się: ","needs GPS: see the compass card":"wymaga GPS: zobacz kartę kompasu","waiting for a good GPS fix":"czekam na dobrą pozycję GPS"," m since the last stop":" m od ostatniego postoju","-byte path hashes; the tracker reads any size.":" B; tracker czyta każdy rozmiar.","here":"tutaj","Language on the board's screen":"Język na ekranie płytki","GPS + compass on":"GPS + kompas włączone","The screen stays on. Put the phone in your pocket.":"Ekran pozostaje włączony. Włóż telefon do kieszeni.","This phone did not allow keeping the screen on. Set the screen timeout to the longest value in the phone settings.":"Ten telefon nie pozwolił utrzymać włączonego ekranu. W ustawieniach telefonu wybierz najdłuższy czas do wygaszenia ekranu.","GPS and compass are blocked on this page.":"GPS i kompas są zablokowane na tej stronie.","GPS is blocked on this page. See the one-time Chrome setup in the compass card.":"GPS jest zablokowany na tej stronie. Zobacz jednorazową konfigurację Chrome w karcie kompasu.","The settings of the board have not loaded yet. Wait a few seconds and try again.":"Ustawienia płytki jeszcze się nie wczytały. Poczekaj kilka sekund i spróbuj ponownie.","Not saved. The board needs a frequency between 150 and 960 MHz.":"Nie zapisano. Płytka potrzebuje częstotliwości od 150 do 960 MHz."};)LJS";
void handleLang();
const char PAGE[] PROGMEM = R"HTML(<!DOCTYPE html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>MeshSpamTracker</title>
<style>
body{font-family:system-ui,sans-serif;margin:0;padding:12px 12px 120px;background:#111;color:#eee}
h1{font-size:18px;margin:0 0 8px}
.card{background:#1d1d1d;border-radius:8px;padding:10px;margin-bottom:10px}
.big{font-size:28px;font-weight:700}
button,select,input{font-size:16px;padding:8px;border-radius:6px;border:1px solid #444;background:#2a2a2a;color:#eee}
button.p{background:#e8710a;border:0;color:#000;font-weight:700}
table{width:100%;border-collapse:collapse;font-size:13px}
td,th{padding:4px;border-bottom:1px solid #333;text-align:left}
.bar{height:14px;background:#333;border-radius:4px;overflow:hidden}
.bar>div{height:100%;background:#e8710a}
.muted{color:#999;font-size:12px}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
</style>
<script id="lgs">var LG='en',L={};try{LG=localStorage.getItem('mst_lang')||(navigator.language||'en').slice(0,2).toLowerCase()}catch(e){}if(!/^(pt|es|fr|de|it|pl)$/.test(LG))LG='en';if(LG!='en')document.write('<script src="/lang.js?c='+LG+'&v=382"><\/script>')</script>
</head><body>
<div id="pko" style="display:none;position:fixed;inset:0;z-index:99;background:#000;color:#444;flex-direction:column;align-items:center;justify-content:center;text-align:center;touch-action:none">
 <div>Pocket mode</div><div id="pkm" style="font-size:12px;margin:10px"></div>
 <button style="color:#666;border-color:#222;background:#000;padding:26px" onpointerdown="pkT=setTimeout(pkOff,3000)" onpointerup="clearTimeout(pkT)" onpointerleave="clearTimeout(pkT)" onpointercancel="clearTimeout(pkT)">Hold 3 seconds to exit</button></div>
<h1><select id="lg" style="float:right;font-size:13px;padding:4px"><option value="en">EN</option><option value="pt">PT</option><option value="es">ES</option><option value="fr">FR</option><option value="de">DE</option><option value="it">IT</option><option value="pl">PL</option></select>MeshSpamTracker <span id="brd" style="color:#e8710a"></span> <span id="band" class="muted"></span></h1>
<div class="card" id="setup" style="display:none;border:1px solid #e8710a"><b>Setup needed.</b> Enter your mesh's radio settings and what you want to track under <b>Settings</b> at the bottom, then press Save &amp; restart. The radio stays off until then.</div>
<div class="card" id="anb" style="display:none;border:1px solid #e33"></div><div class="card" id="flb" style="display:none;border:1px solid #e90"></div>
<div class="card" id="pban" style="display:none;border:1px solid #39c">Opened from the Wi-Fi sign-in window? <button onclick="pDone()">Keep this Wi-Fi connected</button>
 <div class="muted">Then open http://192.168.4.1 in Chrome. GPS, downloads, choosing files and the firmware update only work there, not in this sign-in window.</div></div>
<div class="card">
 <div class="row"><input id="lbl" placeholder="Place name (e.g. market square)" style="flex:1">
 <button class="p" onclick="stop()">New stop</button></div>
 <div class="row" style="margin-top:6px"><label><input type="checkbox" id="au" onchange="auSave()"> New stop automatically every</label>
 <select id="aud" onchange="auSave()"><option>100</option><option selected>200</option><option>500</option><option>1000</option></select> m <span class="muted" id="aui"></span></div>
 <div class="muted" id="stopinfo"></div>
</div>
<div class="card">
 <div class="muted">This stop: first copies of spam packets</div>
 <div class="big" id="cnt">0</div>
 <div>Heard <b>directly</b>: <b id="dcnt">0</b> · best <b id="dbest">--</b> dBm · avg <b id="davg">--</b> dBm</div>
 <div id="dprob" class="small"></div>
 <div id="dmid" class="small"></div>
 <div class="muted">All first copies (most come via repeaters): best <span id="best">--</span> dBm · avg <span id="avg">--</span> · SNR <span id="snr">--</span> dB · min hops <span id="mh">--</span></div>
 <div class="bar" style="margin-top:6px"><div id="barv" style="width:0"></div></div>
 <div class="muted" id="last"></div>
</div>
<div class="card" id="botcard">
 <div class="muted">Tracked bot (<span id="bn"></span>), this stop (first copies)</div>
 <div class="big" id="bcnt">0</div>
 <div>Heard directly: <b id="bdir">0</b> · best <b id="bdbest">--</b> dBm</div>
 <div class="muted">All first copies: best <span id="bbest">--</span> dBm · SNR <span id="bsnr">--</span> dB</div>
 <div class="muted" id="blast"></div>
</div>
<div class="card"><b>Repeaters seen most in spam paths</b>
 <div class="muted">The spammer's made-up hops change every time, so the real repeaters near the source rise to the top. "Last hop" means it handed the packet to this board.</div>
 <table><thead><tr><th>Hash</th><th>Spam packets</th><th>Share</th><th>As last hop</th></tr></thead><tbody id="hops"></tbody></table></div>
<div class="card" id="cmp">
 <b>Signal compass</b> <span class="muted" id="cst">off</span>
 <div class="row" style="margin-top:6px">Follow <select id="cmode" onchange="cAim()"><option value="spam">Spam</option><option value="bot">Bot</option><option value="both">Both</option></select>
 last <select id="cwin" onchange="cDraw()"><option>10</option><option selected>20</option><option>40</option><option>90</option></select> min
 <button class="p" id="cen" onclick="cEnable()">Turn on GPS + compass</button></div>
 <div id="chelp" class="muted" style="display:none;margin-top:6px;color:#fc6">One-time setup in Chrome on Android: open <b>chrome://flags</b>, search <b>Insecure origins treated as secure</b>, type <b>http://192.168.4.1</b>, set it to Enabled, press Relaunch. Then open http://192.168.4.1 in Chrome itself (not the Wi-Fi sign-in window) and allow location. iPhones can't do this.</div>
 <div id="easy" class="muted" style="margin-top:6px">Easier on Android: open meshspamtracker.org/v3 in Chrome and connect by Bluetooth. Mobile data can stay on, and GPS works without the setup above.</div>
 <div id="gd" style="margin-top:8px;padding:10px;border-radius:8px;background:#0d2a12;border:1px solid #2c6b36"><div id="gdt" style="font-size:22px;font-weight:700">No direct signal yet. Keep moving.</div><div id="gdc" class="muted" style="margin-top:4px"></div>
 <div class="row" style="margin-top:8px"><a id="gdl" target="_blank" rel="noopener" style="display:none;padding:8px 12px;border-radius:6px;background:#e8710a;color:#000;font-weight:700;text-decoration:none">Go there (Google Maps)</a><label><input type="checkbox" id="gvo" onchange="gVoice()"> <span>Voice</span></label></div>
 <div class="muted" style="margin-top:6px">Next point: worked out from the direct readings so far. It moves as new ones arrive.</div></div>
 <div style="text-align:center"><svg viewBox="-60 -60 120 120" width="210" height="210">
  <circle r="55" fill="#1a1a1a" stroke="#444"/>
  <g id="cnorth"><text y="-44" text-anchor="middle" fill="#e33" font-size="11" font-weight="700">N</text></g>
  <path id="cwedge" fill="rgba(232,113,10,.18)" style="display:none"/>
  <g id="cbest" style="display:none"><circle cy="-50" r="4" fill="#fff"/></g>
  <g id="carr" style="display:none"><path d="M0,-46 L9,-8 L3,-10 L3,22 L-3,22 L-3,-10 L-9,-8 Z"/></g>
  <circle r="3" fill="#ccc"/></svg></div>
 <div class="big" id="cdir" style="text-align:center">--</div>
 <div id="cinfo" style="margin:6px 0"></div>
 <div class="muted">Arrow: direction where the signal rises (wedge = uncertainty). White dot: strongest spot so far. Uses only copies heard straight from the transmitter.</div>
 <div class="muted" style="margin-top:6px">Map of your readings (fills in as you move, red = strong):</div><canvas id="cmap" width="320" height="320" style="width:100%;max-width:320px;border-radius:6px;margin-top:4px;background:#161616;border:1px solid #333"></canvas>
 <div class="row" style="margin-top:6px"><button id="swb" onclick="cSweepBtn()">Start turn test</button><button onclick="cClear()">Clear readings</button></div>
 <div class="row" style="margin-top:6px"><button class="p" onclick="pkOn()">Pocket mode</button></div>
 <div class="muted">Pocket mode keeps this phone's screen on but black and ignores touches, so its GPS keeps feeding the board while the phone is in your pocket. Read the result on the board: press PRG to change screen (signal, compass, GPS, repeaters), hold PRG for 1 second to make a stop.</div>
 <div style="margin-top:6px"><label><input type="checkbox" id="yg" onchange="ygSave()"> Directional antenna (Yagi) on the board</label></div>
 <div class="muted" id="swi" style="margin-top:4px">Turn test: for the last few hundred metres, when the signal is strong (better than about −90 dBm).</div>
</div>
<div class="card"><b>Last spam and bot receptions</b>
 <table><thead><tr><th>Time</th><th>Ch</th><th>Len</th><th>RSSI</th><th>SNR</th><th>Hops</th><th>Copy</th></tr></thead><tbody id="rec"></tbody></table></div>
<div class="card"><b>Stops</b>
 <table><thead><tr><th>#</th><th>Place</th><th>Spam</th><th>Direct</th><th>Dir mid</th><th>Dir best</th><th>All best</th><th>Min h</th><th>Bot</th><th>Bot dir</th><th>Bot best</th></tr></thead><tbody id="stops"></tbody></table></div>
<div class="card row">
 <a href="/log.csv"><button>Download full log</button></a>
 <a href="/stops.csv"><button>Download stop summary</button></a>
 <a href="/stops.kml"><button>Stops map (KML)</button></a>
 <a href="/stops.gpx"><button>Stops (GPX)</button></a>
 <button onclick="ptsKml()">Readings map (KML)</button>
 <button onclick="ptsGpx()">Readings (GPX)</button>
 <div class="muted">KML files open in Google Earth or Google My Maps. Stops need GPS turned on in the compass card to get a position.</div>
</div>
<div class="card"><b>Settings</b>
 <div class="muted">Radio: copy these from your mesh's settings in the MeshCore app. The board only listens, it never transmits.</div>
 <div class="row" style="margin-top:6px">Preset <select id="pre" onchange="usePre()" style="flex:1"><option value="-1">Custom (type the values below)</option></select></div>
 <div class="muted" id="prei"></div>
 <div class="row" style="margin-top:6px">Frequency MHz <input id="fq" type="number" step="any" oninput="matchPre()" placeholder="e.g. 869.525" style="width:9em"></div>
 <div class="row" style="margin-top:6px">Bandwidth kHz <select id="bw" onchange="matchPre()"><option>7.8</option><option>10.4</option><option>15.6</option><option>20.8</option><option>31.25</option><option>41.7</option><option>62.5</option><option>125</option><option>250</option><option>500</option></select>
 SF <select id="sf" onchange="matchPre()"><option>5</option><option>6</option><option>7</option><option>8</option><option>9</option><option>10</option><option>11</option><option>12</option></select>
 CR 4/<select id="cr" onchange="matchPre()"><option>5</option><option>6</option><option>7</option><option>8</option></select></div>
 <div class="muted" style="margin-top:10px">Spam: channel messages on these channel hashes count as spam. Leave lengths empty to count any size.</div>
 <div class="row" style="margin-top:6px">Channel hashes (hex) <input id="ch" placeholder="e.g. 11,5c" style="flex:1"></div>
 <div class="row" style="margin-top:6px">Ciphertext lengths <input id="ln" placeholder="e.g. 64,120 (empty = any)" style="flex:1"></div>
 <div class="row" style="margin-top:6px">Also spam: channel messages with <select id="hs"><option value="0">(off)</option><option value="1">1-byte</option><option value="2">2-byte</option><option value="3">3-byte</option></select> path hashes</div>
 <div class="muted">Use this when the spam's path hash size differs from your mesh's normal traffic. Readable messages from other senders are not counted.</div>
 <div class="muted" style="margin-top:10px">Bot: messages on the Public channel (and on the extra channel below) are decoded. A sender name or a keyword below makes it count as the bot. Lookalike letters (Cyrillic, Greek...) are folded, so one spelling is enough. Comma separated, up to 8 each.</div>
 <div class="row" style="margin-top:6px">Bot names <input id="bt" placeholder="e.g. spammer,alert" style="flex:1"></div>
 <div class="row" style="margin-top:6px">Keywords <input id="kw" placeholder="words found in the bot's text" style="flex:1"></div>
 <div class="row" style="margin-top:6px">Extra channel key <input id="xk" placeholder="hex or base64, optional" style="flex:1"></div>
 <div class="muted" id="xki"></div>
 <div class="muted" style="margin-top:10px">Your own or nearby repeaters (hex hashes, e.g. a1,b2). Copies relayed by them never count as "direct". The board also learns repeaters by itself while it listens.</div>
 <div class="row" style="margin-top:6px">Ignore repeaters <input id="ig" placeholder="e.g. a1,b2" style="flex:1"></div>
 <div class="row" style="margin-top:6px">The board's own compass uses readings of the last (minutes) <input id="wm" inputmode="numeric" size="4"></div>
 <div class="row" style="margin-top:6px">Wi-Fi password <input id="ap" placeholder="8 or more characters" style="flex:1"></div>
 <div style="margin-top:6px"><label><input type="checkbox" id="cp"> Open this page by itself when a phone joins the Wi-Fi</label></div>
 <div class="row" style="margin-top:6px">Language on the board's screen <select id="sl"><option value="en">English</option><option value="pt">Português</option><option value="es">Español</option><option value="fr">Français</option><option value="de">Deutsch</option><option value="it">Italiano</option><option value="pl">Polski</option></select></div>
 <div style="margin-top:6px"><label><input type="checkbox" id="fl"> Turn the screen upside down</label></div>
 <div class="row" style="margin-top:6px"><button onclick="save()">Save &amp; restart</button>
 <button onclick="clr()">Clear log</button></div>
 <div class="row" style="margin-top:6px"><button onclick="expS()">Export settings</button><button onclick="$('impf').click()">Import settings</button>
 <input type="file" id="impf" accept=".json,application/json" style="display:none" onchange="impS(this)"></div>
 <div class="muted">Export saves everything above except the extra channel key and the Wi-Fi password, to share with your community. Import fills the form; press Save &amp; restart to apply.</div>
 <div class="muted" style="margin-top:10px">Firmware update: choose the file ending in <b>-update.bin</b>. Settings, log and stops are kept.</div>
 <div class="row" style="margin-top:6px"><input type="file" id="fwf" accept=".bin" style="flex:1;min-width:0"><button onclick="fwUp()">Update firmware</button></div>
 <div class="muted" id="fwi"></div>
 <div class="muted" id="fs"></div>
</div>
<script>
function TR(s){return(window.L&&L[s])||s}
function flAdd(len,ch){const a=$('ch').value.split(',').map(x=>x.trim().toLowerCase()).filter(x=>x),had=a.length;ch.split(',').forEach(c=>{if(a.indexOf(c)<0)a.push(c)});$('ch').value=a.join(',');const b=$('ln').value.split(',').map(x=>x.trim()).filter(x=>x);if((b.length||!had)&&b.indexOf(String(len))<0)b.push(String(len));$('ln').value=b.join(',');alert(TR('Added to the settings below. Check them, then press Save & restart.'))}
function flShow(s){const a=$('anb');a.style.display=s.ant?'block':'none';a.textContent=TR('Check the antenna: reception dropped suddenly.');const b=$('flb'),f=s.floods||[];b.style.display=f.length?'block':'none';b.innerHTML='';f.forEach(g=>{const d=document.createElement('div');d.textContent=TR('Possible flood: messages of length ')+g.len+TR(', about ')+g.rate+TR(' per hour, channels ')+g.ch+' ';const k=document.createElement('button');k.textContent=TR('Add to tracking');k.onclick=()=>flAdd(g.len,g.ch);d.appendChild(k);b.appendChild(d)})}
(function(){const g=document.getElementById('lg');if(g){g.value=window.LG||'en';g.onchange=()=>{try{localStorage.setItem('mst_lang',g.value)}catch(e){}location.reload()}}
 if(!window.LG||LG=='en'||!document.createTreeWalker)return;document.documentElement.lang=LG;
 const w=document.createTreeWalker(document.body,4);let n;while(n=w.nextNode()){const p=n.parentNode;if(p&&(p.nodeName=='SCRIPT'||p.nodeName=='STYLE'))continue;const s=n.nodeValue,k=s.replace(/\s+/g,' ').trim();if(k&&L[k])n.nodeValue=(/^\s/.test(s)?' ':'')+L[k]+(/\s$/.test(s)?' ':'')}
 document.querySelectorAll('[placeholder]').forEach(e=>{const v=L[e.placeholder];if(v)e.placeholder=v})})();

const $=id=>document.getElementById(id);
function t(e){if(!e||e=="0")return"--";return new Date(Number(e)).toLocaleTimeString()}
async function post(u,b){return fetch(u,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams(b)})}
async function sync(){await post('/api/time',{t:Date.now()})}
async function stop(){const b={label:$('lbl').value||'stop',t:Date.now()};const fx=cPos&&Date.now()-cPos.t<10000?cPos:null;if(fx){b.lat=fx.lat.toFixed(6);b.lon=fx.lon.toFixed(6);auA={lat:fx.lat,lon:fx.lon}}await post('/api/stop',b);$('lbl').value='';load()}
async function save(){if(first){alert(TR('The settings of the board have not loaded yet. Wait a few seconds and try again.'));return}if(!confirm(TR('Save settings and restart?')))return;const ap=$('ap').value;if(ap&&ap.length<8){alert(TR('Wi-Fi password needs 8 or more characters'));return}
 const sr=await post('/api/settings',{freq:$('fq').value,bw:$('bw').value,sf:$('sf').value,cr:$('cr').value,chans:$('ch').value,lens:$('ln').value,bot:$('bt').value,kw:$('kw').value,xkey:$('xk').value,ign:$('ig').value,hs:$('hs').value,win:$('wm').value,cp:$('cp').checked?'1':'0',fl:$('fl').checked?'1':'0',lang:$('sl').value,appass:ap});if(sr&&sr.status==400){alert(TR('Not saved. The board needs a frequency between 150 and 960 MHz.'));return}setTimeout(()=>location.reload(),6000)}
async function clr(){if(!confirm(TR('Delete the whole log on the device? Download it first!')))return;await post('/api/clear',{});load()}
const PRESETS=[['Australia',915.8,250,10,5,2],['Australia (Narrow)',916.575,62.5,7,7,2],['Australia (Mid)',915.075,125,9,5,2],['Australia: SA, WA',923.125,62.5,8,8,2],['Australia: QLD',923.125,62.5,8,5,2],['Brazil',923.125,62.5,8,8,0],['Canada',910.525,62.5,7,5,3],['Costa Rica',910.525,125,11,5,0],['EU/UK (Narrow)',869.618,62.5,8,8,0],['EU/UK (Deprecated)',869.525,250,11,5,0],['Czech Republic (Narrow)',869.432,62.5,7,5,2],['EU 433MHz (Long Range)',433.65,250,11,5,0],['EU 433MHz (Narrow)',433.65,62.5,8,8,0],['Hungary',869.618,62.5,7,5,2],['Netherlands',869.618,62.5,7,5,0],['Netherlands (Limburg)',869.618,62.5,8,8,2],['New Zealand (Narrow)',917.375,62.5,7,5,2],['New Zealand (Gisborne)',917.375,250,11,5,1],['Portugal 433',433.375,62.5,9,6,2],['Portugal 868',869.618,62.5,7,6,2],['Slovakia',869.618,62.5,7,5,2],['Switzerland',869.618,62.5,8,8,0],['Thailand',921.0,62.5,7,5,0],['USA',910.525,62.5,7,5,0],['USA - Southern California',927.875,62.5,7,5,3],['Vietnam (Narrow)',920.25,62.5,8,5,0],['Vietnam (Deprecated)',920.25,250,11,5,0]];
(function(){const sel=$('pre');PRESETS.forEach((p,i)=>{const o=document.createElement('option');o.value=i;o.textContent=p[0]+' · '+p[1]+' MHz SF'+p[3]+' BW'+p[2]+' CR'+p[4];sel.appendChild(o)})})();
function preInfo(){const i=+$('pre').value;$('prei').textContent=i<0?'':(TR('Suggested MeshCore preset (list as in the MeshCore app, Dec 2026).')+(PRESETS[i][5]?TR(' This mesh uses ')+PRESETS[i][5]+TR('-byte path hashes; the tracker reads any size.'):''))}
function usePre(){const i=+$('pre').value;if(i>=0){const p=PRESETS[i];$('fq').value=p[1];$('bw').value=String(p[2]);$('sf').value=String(p[3]);$('cr').value=String(p[4])}preInfo()}
function matchPre(){const f=+$('fq').value,b=+$('bw').value,sf=+$('sf').value,cr=+$('cr').value;const i=PRESETS.findIndex(p=>Math.abs(p[1]-f)<0.001&&Math.abs(p[2]-b)<0.01&&p[3]==sf&&p[4]==cr);$('pre').value=String(i);preInfo()}
let first=true,ldT=0,fwB=false;
async function load(){
 if(fwB||(ldT&&Date.now()-ldT<15000))return;ldT=Date.now();
 try{
 const s=await (await fetch('/api/status')).json();ST=s;
 if(first){if(s.configured)$('fq').value=s.freq;$('bw').value=String(s.bw);$('sf').value=String(s.sf);$('cr').value=String(s.cr);$('ch').value=s.chans;$('ln').value=s.lens;$('bt').value=s.botName;$('kw').value=s.kw;$('ig').value=s.ign;$('hs').value=String(s.hs);$('wm').value=String(s.win||240);$('cp').checked=s.cp;$('fl').checked=!!s.fl;$('sl').value=s.lang||'en';matchPre();$('xk').value=s.xkey;$('xki').textContent=s.xchan?TR('Extra channel hash: ')+s.xchan:(s.xkey?TR('Key not valid (needs 16 bytes)'):'');first=false}
 cIngest(s);flShow(s);
 $('brd').textContent=s.board+'-'+s.id;document.title=s.board+'-'+s.id+' MeshSpamTracker';$('band').textContent=(s.configured?s.freq+' MHz SF'+s.sf+' BW'+s.bw:TR('not set up'))+' · fw '+s.fw+(s.batMv?TR(' · battery ')+s.batPct+'% ('+(s.batMv/1000).toFixed(2)+' V)':'');$('pban').style.display=s.portal?'block':'none';$('setup').style.display=s.configured?'none':'block';
 const st=s.stops[s.stops.length-1];
 $('bn').textContent=s.botName||s.kw?[s.botName,s.kw].filter(x=>x).join(' / '):TR('none set');$('bcnt').textContent=st.bot;
 $('bbest').textContent=st.bot?st.botBest:'--';$('bsnr').textContent=st.bot?st.botSnr:'--';
 $('blast').textContent=s.botAgo>=0?(TR('Last: "')+s.botLast+'" '+s.botRssi+' dBm, '+s.botSnr+' dB, '+Math.round(s.botAgo/60)+TR(' min ago · total ')+s.botTotal):(s.botName||s.kw?TR('Not heard yet'):TR('Set bot names or keywords in Settings to track a bot'));
 $('stopinfo').textContent=TR('Current stop #')+st.id+' "'+st.label+TR('" since ')+t(st.epoch)+(s.timeSrc==2?'':s.timeSrc==1?TR(' (time from the mesh)'):TR(' (time not synced)'))+(s.learning&&s.configured?TR(' · learning repeaters, direct counts start in ')+Math.ceil(s.learning/60)+' min':'');
 $('cnt').textContent=st.first;
 $('best').textContent=st.first?st.best:'--';$('avg').textContent=st.first?st.avg:'--';
 $('snr').textContent=st.first?st.snr:'--';$('mh').textContent=st.first?st.minh:'--';
 if(st.aimed!=null)$('dprob').textContent=TR('Share heard directly at this stop')+': '+st.dir+' / '+st.aimed+(st.aimed<10?' · '+TR('stay until 10 messages'):' = '+Math.round(100*st.dir/st.aimed)+'%');$('dmid').textContent=s.turn||midText(s.stops);$('dcnt').textContent=st.dir;$('dbest').textContent=st.dir?st.dirBest:'--';$('davg').textContent=st.dir?st.dirAvg:'--';
 $('bdir').textContent=st.botDir;$('bdbest').textContent=st.botDir?st.botDirBest:'--';
 const r=s.recent.find(x=>!x.bot);
 const w=r?Math.max(0,Math.min(100,(r.rssi+130)/90*100)):0;$('barv').style.width=w+'%';
 $('last').textContent=r?(TR('Last: ')+r.rssi+' dBm, '+r.snr+' dB, '+r.ago+TR(' s ago')):TR('No spam heard yet');
 const rb=$('rec');rb.innerHTML='';
 for(const x of s.recent){const tr=document.createElement('tr');
  for(const v of [t(x.epoch),x.bot?'BOT':x.ch,x.len,x.rssi,x.snr,x.hops,x.first?(x.direct?TR('1st direct'):TR('1st relayed')):'#'+x.copies]){const td=document.createElement('td');td.textContent=v;tr.appendChild(td)}
  rb.appendChild(tr)}
 const sb=$('stops');sb.innerHTML='';
 for(const x of s.stops.slice().reverse()){const tr=document.createElement('tr');
  for(const v of [x.id,x.label,x.first,x.dir,x.midN?x.mid+' ('+x.midN+')':'--',x.dir?x.dirBest:'--',x.first?x.best:'--',x.first?x.minh:'--',x.bot,x.botDir,x.bot?x.botBest:'--']){const td=document.createElement('td');td.textContent=v;tr.appendChild(td)}
  sb.appendChild(tr)}
 const hb=$('hops');hb.innerHTML='';
 for(const h of s.hops){const tr=document.createElement('tr');for(const v of [h.h,h.n,(s.hopN?Math.round(h.n*100/s.hopN):0)+'%',h.l]){const td=document.createElement('td');td.textContent=v;tr.appendChild(td)}hb.appendChild(tr)}
 if(!s.hops.length){const tr=document.createElement('tr'),td=document.createElement('td');td.colSpan=4;td.textContent=TR('No spam with a path heard since the board started');tr.appendChild(td);hb.appendChild(tr)}
 $('fs').textContent=TR('Packets ')+s.pk+TR(' · CRC errors ')+s.crc+TR(' · storage ')+s.fs+TR('% (when the log is full the oldest half is dropped)')+(s.full?TR(' · FULL - download and clear!'):'');
 }catch(e){}
 ldT=0;
}
// ---- compass maths (pure functions) ----
function cXY(P,lat0,lon0){const kx=111320*Math.cos(lat0*Math.PI/180),ky=110540;return P.map(p=>({x:(p.lo-lon0)*kx,y:(p.la-lat0)*ky,r:p.r}))}
// several senders: direct readings within 500 m of each other (also through a chain) are one target;
// the guide follows the target whose strongest reading is nearest to you (without GPS, the one heard last)
function cTarget(P,cur){const n=P.length;if(!n)return{P:P,count:0,active:0};
 const kx=111320*Math.cos(P[0].la*Math.PI/180),ky=110540,X=P.map(p=>(p.lo-P[0].lo)*kx),Y=P.map(p=>(p.la-P[0].la)*ky),g=P.map((p,i)=>i);
 const root=i=>{while(g[i]!=i){g[i]=g[g[i]];i=g[i]}return i};
 for(let i=1;i<n;i++)for(let j=0;j<i;j++){const dx=X[i]-X[j],dy=Y[i]-Y[j];if(dx*dx+dy*dy<=250000){const a=root(i),b=root(j);if(a!=b){if(a<b)g[b]=a;else g[a]=b}}}
 let pick=-1,pd=0,pt=0,count=0,active=0;const cx=cur?(cur.lon-P[0].lo)*kx:0,cy=cur?(cur.lat-P[0].la)*ky:0;
 for(let r=0;r<n;r++){if(root(r)!=r)continue;count++;let bi=r,last=P[r].t;
  for(let i=r+1;i<n;i++)if(root(i)==r){if(P[i].r>=P[bi].r)bi=i;last=P[i].t}
  let d=0,better;if(cur){d=(X[bi]-cx)**2+(Y[bi]-cy)**2;better=pick<0||d<pd}else better=pick<0||last>pt;
  if(better){pick=r;pd=d;pt=last;active=count}}
 return{P:P.filter((p,i)=>root(i)==pick),count:count,active:active}}
function cSolve(P,cur){
 if(P.length<1)return{n:0};
 let lat0=0,lon0=0;for(const p of P){lat0+=p.la;lon0+=p.lo}lat0/=P.length;lon0/=P.length;
 const Q=cXY(P,lat0,lon0);const n=Q.length;
 let mx=0,my=0,mr=0;for(const q of Q){mx+=q.x;my+=q.y;mr+=q.r}mx/=n;my/=n;mr/=n;
 let sxx=0,syy=0,sxy=0,sxr=0,syr=0,srr=0;
 for(const q of Q){const dx=q.x-mx,dy=q.y-my,dr=q.r-mr;sxx+=dx*dx;syy+=dy*dy;sxy+=dx*dy;sxr+=dx*dr;syr+=dy*dr;srr+=dr*dr}
 const spread=Math.sqrt((sxx+syy)/n);const det=sxx*syy-sxy*sxy;
 const out={n,spread,lat0,lon0};
 // strongest spot: smoothed RSSI at each point (neighbours within 60 m)
 let best=null;for(const a of Q){let s=0,c=0;for(const b of Q){if(Math.hypot(a.x-b.x,a.y-b.y)<60){s+=b.r;c++}}const v=s/c;if(!best||v>best.v)best={x:a.x,y:a.y,v,c}}
 out.best=best;
 if(cur){const c=cXY([{la:cur.lat,lo:cur.lon,r:0}],lat0,lon0)[0];out.cur=c;const dx=best.x-c.x,dy=best.y-c.y;out.bestDist=Math.hypot(dx,dy);out.bestBrg=(Math.atan2(dx,dy)*180/Math.PI+360)%360}
 // guide: rough direction from the middle of all readings towards the middle of the strong ones (3 readings or more)
 let gu=null;if(n>=3&&spread>=40){let rm=-1e9;for(const q of Q)rm=Math.max(rm,q.r);let sw=0,wx=0,wy=0;for(const q of Q){const w=Math.pow(10,(q.r-rm)/10);sw+=w;wx+=w*q.x;wy+=w*q.y}
  const dx=wx/sw-mx,dy=wy/sw-my,len=Math.hypot(dx,dy);if(len>=15)gu={x:dx/len,y:dy/len}}
 const fin=()=>{let nx=best.x,ny=best.y,kind=1,step=0;if(gu){step=Math.min(400,Math.max(50,400-(best.v+110)*8.75));nx+=gu.x*step;ny+=gu.y*step;kind=2}
  const kx=111320*Math.cos(lat0*Math.PI/180),ky=110540;out.next={lat:lat0+ny/ky,lon:lon0+nx/kx,kind,step,x:nx,y:ny};
  if(out.cur){const dx=nx-out.cur.x,dy=ny-out.cur.y;out.next.dist=Math.hypot(dx,dy);out.next.brg=(Math.atan2(dx,dy)*180/Math.PI+360)%360}return out};
 if(n<6||spread<40||det<=1e-6*Math.max(1,sxx*syy))return fin();
 const b=(sxr*syy-syr*sxy)/det,c=(syr*sxx-sxr*sxy)/det; // dB per metre east / north
 const ssr=b*sxr+c*syr;out.r2=srr>0?ssr/srr:0;
 out.slope=Math.hypot(b,c)*100;out.brg=(Math.atan2(b,c)*180/Math.PI+360)%360;
 // uncertainty of the direction, from the regression's standard errors
 const s2=Math.max(0,srr-ssr)/Math.max(1,n-3);const g=Math.hypot(b,c);
 const ux=b/g,uy=c/g; // variance of the gradient across its direction
 const vPerp=s2*(uy*uy*syy+ux*ux*sxx+2*ux*uy*sxy)/det;
 out.err=Math.min(90,Math.atan2(Math.sqrt(vPerp),g)*180/Math.PI*1.5);
 out.q=out.err<=15&&n>=8?'good':out.err<=30?'fair':'weak';
 if(out.q!='weak')gu={x:ux,y:uy}; // a trustworthy arrow replaces the rough direction
 return fin();
}
// ---- guide: one instruction, voice, and a link to navigate to the point ----
let gVo=false,gNx=null,gSayAt=0,gD={},gInit=false,gBest=-999;
const DIRW=['north','north-east','east','south-east','south','south-west','west','north-west'];function dirWord(b){return TR(DIRW[Math.round(b/45)%8])}
function say(t,now){if(!gVo||!window.speechSynthesis)return;try{const u=new SpeechSynthesisUtterance(t);u.lang=window.LG||'en';if(now)speechSynthesis.cancel();speechSynthesis.speak(u)}catch(e){}}
function gVoice(){gVo=$('gvo').checked;if(gVo)say(TR('Voice on'),1)}
function gHit(r){const nb=r>gBest;if(nb)gBest=r;try{if(navigator.vibrate)navigator.vibrate(nb?[200,100,200]:150)}catch(e){}
 say(TR('Direct signal, minus ')+Math.abs(r)+(nb?TR(', strongest so far'):''),1)}
function gRound(d){return d<1000?Math.round(d/10)*10:Math.round(d/100)*100}
function gDraw(o){const gd=$('gd');if(!gd)return;gd.style.display='';const nx=o.next,ln=$('gdl');
 if(!nx){$('gdt').textContent=TR('No direct signal yet. Keep moving.');$('gdc').textContent='';ln.style.display='none';return}
 const d=nx.dist,here=d!=null&&d<40;
 $('gdt').textContent=(nx.kind==2?TR('Next point: '):TR('Go to the strongest spot: '))+(d==null?'':here?TR('here'):gRound(d)+' m '+dirName(nx.brg));
 $('gdc').textContent=nx.lat.toFixed(5)+', '+nx.lon.toFixed(5)+' · '+TR('best ')+Math.round(o.best.v)+' dBm · '+o.n+TR(' direct')+(o.tc>1?' · '+o.ta+'/'+o.tc:'');
 ln.href='https://www.google.com/maps/dir/?api=1&destination='+nx.lat.toFixed(6)+','+nx.lon.toFixed(6)+'&travelmode=driving';ln.style.display='';
 if(d==null)return;
 // speak when the point moves, and again when you have driven 200 m further away from it
 const moved=!gNx||gNx.kind!=nx.kind||gDist(gNx,nx)>30,away=gNx&&d>gNx.d+200;
 if((moved||away)&&Date.now()-gSayAt>15000){gNx={lat:nx.lat,lon:nx.lon,kind:nx.kind,d};gSayAt=Date.now();
  if(!here)say((nx.kind==2?TR('Next point, '):TR('Go back to the strongest spot, '))+gRound(d)+TR(' metres, direction ')+dirWord(nx.brg))}
 else if(gNx&&d<gNx.d)gNx.d=d;
}
function angDiff(a,b){let d=((a-b)%360+540)%360-180;return Math.abs(d)}
function cSweep(S){
 const sec=Array.from({length:8},()=>({s:0,c:0}));
 for(const v of S){const i=Math.round(((v.h%360)+360)%360/45)%8;sec[i].s+=v.r;sec[i].c++}
 const ok=sec.map((x,i)=>({i,c:x.c,a:x.c?x.s/x.c:null})).filter(x=>x.c);
 if(S.length<5||ok.length<4)return{ok:false,n:S.length,sectors:ok.length};
 let hi=ok[0],lo=ok[0];for(const x of ok){if(x.a>hi.a)hi=x;if(x.a<lo.a)lo=x}
 const strong=hi.i*45,weakOpp=(lo.i*45+180)%360;
 // average the two estimates on the circle
 const rad=Math.PI/180,ex=Math.sin(strong*rad)+Math.sin(weakOpp*rad),ey=Math.cos(strong*rad)+Math.cos(weakOpp*rad);
 const brg=(Math.atan2(ex,ey)/rad+360)%360;
 return{ok:true,n:S.length,sectors:ok.length,brg,strong,weakOpp,agree:angDiff(strong,weakOpp)<=60,range:hi.a-lo.a};
}
const DIRS=['N','NE','E','SE','S','SW','W','NW'];function dirName(b){return DIRS[Math.round(b/45)%8]}
// The middle value of the last direct messages, and the last stop before this one that has 3 or more.
function midText(S){const a=S[S.length-1];if(!a||!a.midN)return '';
 let t=TR('Middle value of this stop')+': '+a.mid+' dBm ('+a.midN+')'+(a.midN<5?' · '+TR('needs 5 direct messages, a step or two apart'):'');
 let o=null;for(let i=S.length-2;i>=0&&!o;i--)if(S[i].midN>=3)o=S[i];
 if(o){const n=Math.min(a.midN,o.midN),need=n>=8?8:n>=5?10:15,d=a.mid-o.mid;
  t+=' · '+TR('stop')+' '+o.id+': '+o.mid+' dBm ('+o.midN+')'+(n<3?'':', '+(Math.abs(d)>=need?(d>0?'+':'−')+Math.abs(d)+' dB':TR('no clear difference')));}
 return t}
// ---- compass UI ----
let cPos=null,cHdg=null,cLastSeq=-1,cPts=[],cSw=null,cOn=false,cLast=null,cCrs=null,cCrsT=0;
try{cPts=JSON.parse(localStorage.getItem('pts')||'[]');for(const p of cPts)p.q=0}catch(e){cPts=[]}
function cEnable(){
 if(!window.isSecureContext||!navigator.geolocation){$('cst').textContent=TR('GPS and compass are blocked on this page.');$('chelp').style.display='block';return}
 navigator.geolocation.watchPosition(p=>{cPos={lat:p.coords.latitude,lon:p.coords.longitude,acc:p.coords.accuracy,spd:p.coords.speed,t:Date.now()};
   if(p.coords.heading!=null&&p.coords.speed>0.8){cCrs=p.coords.heading;cCrsT=Date.now()}
   if(p.coords.heading!=null&&p.coords.speed>2&&!cOri)cHdg=p.coords.heading},
  e=>{$('cst').textContent='GPS: '+e.message},{enableHighAccuracy:true,maximumAge:2000,timeout:20000});
 const start=()=>{window.addEventListener('deviceorientationabsolute',cOnOri,true);window.addEventListener('deviceorientation',cOnOri,true)};
 if(typeof DeviceOrientationEvent!=='undefined'&&DeviceOrientationEvent.requestPermission)DeviceOrientationEvent.requestPermission().then(start).catch(start);else start();
 cOn=true;$('cen').textContent=TR('GPS + compass on');
}
let cOri=false;
function cOnOri(e){let h=null;if(e.webkitCompassHeading!=null)h=e.webkitCompassHeading;else if(e.absolute&&e.alpha!=null)h=360-e.alpha;if(h==null)return;
 const so=(screen.orientation&&screen.orientation.angle)||0;cHdg=(h+so+360)%360;cOri=true}
const AIMV={both:0,bot:1,spam:2};let cAimInit=false;
function cAim(){const m=$('cmode').value;post('/api/aim',{v:m[0]=='L'?m.slice(1):AIMV[m]});cDraw()}
function cAimFill(s){if(cAimInit||s.aim===undefined)return;cAimInit=true;const sel=$('cmode');
 for(const l of String(s.lens||'').split(',')){const n=parseInt(l);if(n>=16){const o=document.createElement('option');o.value='L'+n;o.textContent=TR('Spam, length ')+n;sel.appendChild(o)}}
 const want=s.aim>2?'L'+s.aim:s.aim==1?'bot':s.aim==2?'spam':'both';if([...sel.options].some(o=>o.value==want))sel.value=want}
function cIngest(s){cAimFill(s);
 for(const x of s.recent){const k=x.seq+':'+x.rssi;if(x.first&&x.direct&&!gD[k]){gD[k]=1;if(gInit)gHit(x.rssi);else if(x.rssi>gBest)gBest=x.rssi}}gInit=true;
 // a reading becomes direct a few seconds after it was heard (confirmed by a repeater's copy), and stops being direct when its last hop turns out to be a repeater
 for(const x of s.recent){if(!x.first)continue;for(let i=cPts.length-1;i>=0&&i>=cPts.length-60;i--){const p=cPts[i];if(p.q===x.seq){p.d=x.direct?1:0;p.h=x.lh||'';break}}}
 if(s.und)for(const h of s.und.split(','))if(h)for(const p of cPts)if(p.d&&p.h===h)p.d=0;
 let mx=0;for(const x of s.recent)mx=Math.max(mx,x.seq||0);
 if(cLastSeq<0||mx<cLastSeq){cLastSeq=mx;for(const p of cPts)p.q=0;return} // first load or board restarted: don't re-use old readings
 const fix=cPos&&Date.now()-cPos.t<10000&&cPos.acc<60?cPos:null;
 for(const x of s.recent.slice().reverse()){if(x.seq<=cLastSeq)continue;
  if(!x.first)continue;
  if(cSw&&cHdg!=null&&x.direct)cSw.push({h:cHdg,r:x.rssi,b:x.bot?1:0});
  if(fix){cPts.push({la:fix.lat,lo:fix.lon,r:x.rssi,d:x.direct?1:0,b:x.bot?1:0,t:Date.now(),q:x.seq,l:x.len,h:x.lh||''});
   post('/api/pos',{seq:x.seq,lat:fix.lat.toFixed(6),lon:fix.lon.toFixed(6),acc:Math.round(fix.acc),hdg:cHdg==null?'':Math.round(cHdg),rssi:x.rssi})}}
 cLastSeq=mx;
 if(cPts.length>800)cPts=cPts.slice(-800);try{localStorage.setItem('pts',JSON.stringify(cPts))}catch(e){}
}
function cSel(){const m=$('cmode').value,now=Date.now(),win=+$('cwin').value*60000;
 let P=cPts.filter(p=>now-p.t<win&&(m=='both'||(m[0]=='L'?(!p.b&&p.l==+m.slice(1)):(m=='bot')==(p.b==1))));cAll=P.length;return P.filter(p=>p.d)}
let cAll=0;
function cDraw(){
 if(!cOn&&!cPts.length)return;
 const TG=cTarget(cSel(),cPos),P=TG.P,o=cSolve(P,cPos),hd=cHdg;o.tc=TG.count;o.ta=TG.active;cLast=o;
 const fixTxt=cPos?('GPS ±'+Math.round(cPos.acc)+' m'):TR('no GPS fix yet');
 $('cst').textContent=fixTxt+' · '+(hd==null?TR('no compass (map is north-up)'):TR('heading ')+Math.round(hd)+'°')+' · '+P.length+'/'+cAll+TR(' readings');
 const rot=v=>hd==null?v:v-hd;
 const arr=$('carr'),wedge=$('cwedge'),bst=$('cbest');
 if(o.brg!=null){arr.setAttribute('transform','rotate('+rot(o.brg)+')');arr.style.display='';
  arr.setAttribute('fill',o.q=='good'?'#3c3':o.q=='fair'?'#e8710a':'#777');
  const e=Math.max(5,o.err||45),r=50,a1=(rot(o.brg)-e-90)*Math.PI/180,a2=(rot(o.brg)+e-90)*Math.PI/180;
  wedge.setAttribute('d','M0,0 L'+(r*Math.cos(a1)).toFixed(1)+','+(r*Math.sin(a1)).toFixed(1)+' A'+r+','+r+' 0 '+(2*e>180?1:0)+' 1 '+(r*Math.cos(a2)).toFixed(1)+','+(r*Math.sin(a2)).toFixed(1)+' Z');wedge.style.display='';
  $('cdir').textContent=Math.round(o.brg)+'° '+dirName(o.brg)+(o.q=='weak'?TR(' (weak)'):'');
 }else{arr.style.display='none';wedge.style.display='none';$('cdir').textContent='--'}
 $('cnorth').setAttribute('transform','rotate('+rot(0)+')');
 if(o.bestBrg!=null&&o.bestDist>25){bst.style.display='';bst.setAttribute('transform','rotate('+rot(o.bestBrg)+')')}else bst.style.display='none';
 let t='';
 if(o.n<6)t=TR('Collecting: ')+o.n+TR(' of 6 direct readings with a GPS fix. Keep moving.')+(o.n==0&&cAll>0?TR(' Only relayed copies so far: they point at repeaters, so there is no arrow.'):'');
 else if(o.brg==null)t=TR('Spread out more: readings cover only ')+Math.round(o.spread||0)+TR(' m. Move 100–300 m in different directions.');
 else t=TR('Signal rises about ')+o.slope.toFixed(1)+TR(' dB per 100 m towards ')+Math.round(o.brg)+'° ('+dirName(o.brg)+'), ±'+Math.round(o.err)+'°. '+(o.q=='good'?'Reliable.':o.q=='fair'?TR('Rough, keep sampling.'):TR('Too noisy to trust yet: move around more, or use the strongest spot.'));
 if(o.best&&o.bestDist!=null)t+=TR(' Strongest spot so far (')+Math.round(o.best.v)+TR(' dBm) is ')+(o.bestDist<25?TR('here'):Math.round(o.bestDist)+TR(' m away at ')+Math.round(o.bestBrg)+'° ('+dirName(o.bestBrg)+')')+'.';
 $('cinfo').textContent=t;gDraw(o);
 // map
 const cv=$('cmap'),g=cv.getContext('2d'),W=cv.width;g.fillStyle='#000';g.fillRect(0,0,W,W);
 if(P.length&&o.lat0!=null){const Q=cXY(P,o.lat0,o.lon0),C=o.cur;let m=50;for(const q of Q)m=Math.max(m,Math.abs(q.x),Math.abs(q.y));if(C)m=Math.max(m,Math.abs(C.x),Math.abs(C.y));
  const sc=(W/2-14)/m,X=x=>W/2+x*sc,Y=y=>W/2-y*sc;let lo=1e9,hi=-1e9;for(const q of Q){lo=Math.min(lo,q.r);hi=Math.max(hi,q.r)}
  for(const q of Q){const f=hi>lo?(q.r-lo)/(hi-lo):1;g.fillStyle='hsl('+(240-240*f)+',90%,55%)';g.beginPath();g.arc(X(q.x),Y(q.y),5,0,7);g.fill()}
  if(o.brg!=null){g.strokeStyle='#fff';g.lineWidth=2;const a=o.brg*Math.PI/180;g.beginPath();g.moveTo(W/2,W/2);g.lineTo(W/2+Math.sin(a)*W*0.4,W/2-Math.cos(a)*W*0.4);g.stroke()}
  if(C){g.strokeStyle='#fff';g.lineWidth=2;g.beginPath();g.arc(X(C.x),Y(C.y),7,0,7);g.stroke()}
  if(o.next){g.strokeStyle='#3c3';g.lineWidth=2;g.strokeRect(X(o.next.x)-6,Y(o.next.y)-6,12,12)}
  g.fillStyle='#999';g.font='11px sans-serif';g.fillText('N↑  '+Math.round(m*2)+' m across  ·  red = strong, blue = weak  ·  ○ you',6,W-6)}
}
function cSweepY(S){
 const N=12,sec=Array.from({length:N},()=>({s:0,c:0}));
 for(const v of S){const i=Math.round(((v.h%360)+360)%360/30)%N;sec[i].s+=v.r;sec[i].c++}
 const A=sec.map(x=>x.c?x.s/x.c:null),ok=A.map((a,i)=>({i,a})).filter(x=>x.a!=null);
 if(S.length<6||ok.length<5)return{ok:false,n:S.length,sectors:ok.length};
 let hi=ok[0],lo=ok[0];for(const x of ok){if(x.a>hi.a)hi=x;if(x.a<lo.a)lo=x}
 // peak direction: the strongest 30-degree sector and its two neighbours, weighted by power
 let ex=0,ey=0;for(const d of [-1,0,1]){const i=(hi.i+d+N)%N;if(A[i]==null)continue;const w=Math.pow(10,(A[i]-hi.a)/10),r=i*30*Math.PI/180;ex+=w*Math.sin(r);ey+=w*Math.cos(r)}
 const op=A[(hi.i+6)%N];
 return{ok:true,n:S.length,sectors:ok.length,brg:(Math.atan2(ex,ey)*180/Math.PI+360)%360,strong:hi.i*30,range:hi.a-lo.a,fb:op==null?null:hi.a-op};
}
function ygSave(){localStorage.setItem('yg',$('yg').checked?'1':'0')}
function cSweepBtn(){
 const yg=$('yg').checked;
 if(!cSw){if(cHdg==null){$('swi').textContent=TR('No compass reading yet. Turn on GPS + compass first (and wave the phone in a figure 8).');return}
  cSw=[];$('swb').textContent=yg?TR('Finish Yagi sweep'):TR('Finish turn test');
  if(yg){$('swi').textContent=TR('Yagi sweep: hold the phone so its top points the same way as the antenna, at least 30 cm from it. Point, wait for two new readings, then turn about 30°. Go all the way round.');return}
  $('swi').textContent=TR('Hold the board flat against your chest, antenna up, phone in front of you. Turn a little (about 45°) after each new reading, until you have gone round once (4–6 min).');return}
 if(yg){const y=cSweepY(cSw);cSw=null;$('swb').textContent=TR('Start turn test');
  $('swi').textContent=y.ok?(TR('Yagi sweep: strongest towards ')+Math.round(y.brg)+'° ('+dirName(y.brg)+'), '+y.range.toFixed(0)+TR(' dB above the weakest direction')+(y.fb==null?'':', '+y.fb.toFixed(0)+TR(' dB above the opposite side'))+'. '+(y.range<6?TR('That is a small difference, so reflections are strong here: try again from another spot.'):TR('From ')+y.n+TR(' readings in ')+y.sectors+TR(' of 12 directions.'))):
   (TR('Not enough readings (')+y.n+TR(' readings in ')+y.sectors+TR(' directions). Stay longer in each direction and go all the way round.'));return}
 const o=cSweep(cSw);cSw=null;$('swb').textContent=TR('Start turn test');
 $('swi').textContent=o.ok?(TR('Turn test: transmitter most likely towards ')+Math.round(o.brg)+'° ('+dirName(o.brg)+TR('). Strongest facing ')+o.strong+TR('°, weakest with your back to ')+o.weakOpp+TR('°, difference ')+o.range.toFixed(0)+' dB'+(o.agree?TR('. Both agree.'):TR('. They disagree, so reflections are strong here: repeat it a bit further on.'))):
  (TR('Not enough readings (')+o.n+TR(' readings in ')+o.sectors+TR(' directions). Turn more slowly and try again.'));
}
function cClear(){if(!confirm(TR('Delete the GPS readings stored on this phone?')))return;cPts=[];localStorage.removeItem('pts');cDraw()}
// ---- downloads, settings file, firmware update, automatic stops ----
let ST={};function fbase(){return 'mst_'+(ST.board||'V3')+(ST.id?'-'+ST.id:'')+'_'}function ulabel(){return (ST.board||'V3')+(ST.id?'-'+ST.id:'')+' '+(ST.band||'')}
function dl(name,text,type){const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([text],{type}));a.download=name;document.body.appendChild(a);a.click();a.remove()}
function ptsKml(){
 if(!cPts.length){alert(TR('No GPS readings stored on this phone yet'));return}
 let lo=1e9,hi=-1e9;for(const p of cPts){lo=Math.min(lo,p.r);hi=Math.max(hi,p.r)}
 const col=['ffff0000','ffffaa00','ff00ffff','ff00aaff','ff0000ff'];
 let k='<?xml version="1.0" encoding="UTF-8"?><kml xmlns="http://www.opengis.net/kml/2.2"><Document><name>MeshSpamTracker readings '+ulabel()+'</name>';
 col.forEach((c,i)=>{k+='<Style id="s'+i+'"><IconStyle><color>'+c+'</color><scale>0.7</scale><Icon><href>http://maps.google.com/mapfiles/kml/shapes/shaded_dot.png</href></Icon></IconStyle><LabelStyle><scale>0.6</scale></LabelStyle></Style>'});
 for(const p of cPts){const i=hi>lo?Math.min(4,Math.floor((p.r-lo)/(hi-lo)*5)):4;
  k+='<Placemark><name>'+p.r+'</name><description>'+(p.b?'bot':'spam')+(p.d?', direct':', relayed')+', '+new Date(p.t).toISOString()+'</description><styleUrl>#s'+i+'</styleUrl><Point><coordinates>'+p.lo+','+p.la+',0</coordinates></Point></Placemark>'}
 dl(fbase()+'readings_'+(ST.band||'')+'.kml',k+'</Document></kml>','application/vnd.google-earth.kml+xml');
}
function ptsGpx(){
 if(!cPts.length){alert(TR('No GPS readings stored on this phone yet'));return}
 let g='<?xml version="1.0" encoding="UTF-8"?><gpx version="1.1" creator="MeshSpamTracker" xmlns="http://www.topografix.com/GPX/1/1"><metadata><name>MeshSpamTracker readings '+ulabel()+'</name></metadata>';
 for(const p of cPts)g+='<wpt lat="'+p.la+'" lon="'+p.lo+'"><time>'+new Date(p.t).toISOString()+'</time><name>'+p.r+'</name><desc>'+(p.b?'bot':'spam')+(p.d?', direct':', relayed')+', '+p.r+' dBm</desc></wpt>';
 g+='<trk><name>Path of the readings</name><trkseg>';
 for(const p of cPts)g+='<trkpt lat="'+p.la+'" lon="'+p.lo+'"><time>'+new Date(p.t).toISOString()+'</time></trkpt>';
 dl(fbase()+'readings_'+(ST.band||'')+'.gpx',g+'</trkseg></trk></gpx>','application/gpx+xml');
}
const SKEYS={fq:'freq',bw:'bw',sf:'sf',cr:'cr',ch:'chans',ln:'lens',hs:'hashSize',wm:'compassMinutes',bt:'botNames',kw:'keywords',ig:'ignore'};
function expS(){if(first){alert(TR('The settings of the board have not loaded yet. Wait a few seconds and try again.'));return}const o={app:'MeshSpamTracker',v:1};for(const k in SKEYS)o[SKEYS[k]]=$(k).value;dl(fbase()+'settings.json',JSON.stringify(o,null,1),'application/json')}
function impS(el){if(first){el.value='';alert(TR('The settings of the board have not loaded yet. Wait a few seconds and try again.'));return}const f=el.files[0];if(!f)return;const r=new FileReader();
 r.onload=()=>{try{const o=JSON.parse(r.result);if(o.app!='MeshSpamTracker')throw 0;for(const k in SKEYS)if(o[SKEYS[k]]!=null)$(k).value=String(o[SKEYS[k]]);matchPre();alert(TR('Settings loaded into the form. Check them, then press Save & restart.'))}catch(e){alert(TR('This is not a MeshSpamTracker settings file'))}el.value=''};
 r.readAsText(f)}
async function fwUp(){const f=$('fwf').files[0];if(!f){alert(TR('Choose the -update.bin file first'));return}
 if(!confirm(TR('Install ')+f.name+TR(' and restart?')))return;
 $('fwi').textContent=TR('Uploading, keep this page open...');const fd=new FormData();fd.append('fw',f,f.name);fwB=true;
 try{const r=await fetch('/update',{method:'POST',body:fd});const tx=await r.text();$('fwi').textContent=r.ok?TR('Installed. Restarting...'):TR('Failed: ')+tx;if(r.ok)setTimeout(()=>location.reload(),9000)}
 catch(e){$('fwi').textContent=TR('Upload failed: ')+e}fwB=false}
async function pDone(){await post('/api/portal',{});$('pban').style.display='none'}
let auA=null;
function auSave(){localStorage.setItem('au',$('au').checked?'1':'0');localStorage.setItem('aud',$('aud').value);auA=null;if($('au').checked&&!cOn)cEnable()}
function gDist(a,b){const k=Math.PI/180,x=(b.lon-a.lon)*k*Math.cos((a.lat+b.lat)/2*k),y=(b.lat-a.lat)*k;return Math.hypot(x,y)*6371000}
async function auTick(){
 if(!$('au').checked){$('aui').textContent='';return}
 if(!cOn){$('aui').textContent=TR('needs GPS: see the compass card');return}
 const fix=cPos&&Date.now()-cPos.t<10000&&cPos.acc<40?cPos:null;
 if(!fix){$('aui').textContent=TR('waiting for a good GPS fix');return}
 if(!auA){auA={lat:fix.lat,lon:fix.lon};return}
 const d=gDist(auA,fix);$('aui').textContent=Math.round(d)+TR(' m since the last stop');
 if(d>=+$('aud').value){auA={lat:fix.lat,lon:fix.lon};await post('/api/stop',{label:'auto',t:Date.now(),lat:fix.lat.toFixed(6),lon:fix.lon.toFixed(6)})}
}
// ---- feed for the board's own screens, and pocket mode ----
function navTick(){
 if(!cOn)return;
 const o=cLast||{},fx=cPos&&Date.now()-cPos.t<10000?cPos:null,b={fix:fx?1:0,n:o.n||0,au:$('au').checked?1:0};
 if(fx){b.acc=Math.round(fx.acc);b.lat=fx.lat.toFixed(6);b.lon=fx.lon.toFixed(6);if(fx.spd!=null)b.spd=Math.round(fx.spd*3.6)}
 if(cCrs!=null&&Date.now()-cCrsT<6000)b.crs=Math.round(cCrs)%360;
 if(o.brg!=null){b.brg=Math.round(o.brg)%360;b.err=Math.round(o.err);b.q=o.q=='good'?3:o.q=='fair'?2:1}
 if(o.best&&o.bestDist!=null){b.bdist=Math.round(o.bestDist);b.bbrg=Math.round(o.bestBrg)%360;b.brssi=Math.round(o.best.v)}
 if(auA&&fx&&$('au').checked)b.dstop=Math.round(gDist(auA,fx));
 b.tc=o.tc||0;b.ta=o.ta||0;if(o.next){b.nk=o.next.kind;b.nlat=o.next.lat.toFixed(6);b.nlon=o.next.lon.toFixed(6);if(o.next.dist!=null){b.ndist=Math.round(o.next.dist);b.nbrg=Math.round(o.next.brg)%360}}
 post('/api/nav',b).catch(()=>{});
}
let wl=null,pk=false,pkT=null;
async function wlOn(){try{wl=navigator.wakeLock?await navigator.wakeLock.request('screen'):null}catch(e){wl=null}}
document.addEventListener('visibilitychange',()=>{if(pk&&document.visibilityState=='visible')wlOn()});
async function pkOn(){
 if(!cOn)cEnable();
 if(!cOn){alert(TR('GPS is blocked on this page. See the one-time Chrome setup in the compass card.'));return}
 pk=true;await wlOn();$('pko').style.display='flex';
 $('pkm').textContent=wl?TR('The screen stays on. Put the phone in your pocket.'):TR('This phone did not allow keeping the screen on. Set the screen timeout to the longest value in the phone settings.');
 try{await document.documentElement.requestFullscreen()}catch(e){}
}
function pkOff(){pk=false;$('pko').style.display='none';try{if(wl)wl.release()}catch(e){}wl=null;try{if(document.fullscreenElement)document.exitFullscreen()}catch(e){}}
(function(){$('au').checked=localStorage.getItem('au')=='1';const d=localStorage.getItem('aud');if(d)$('aud').value=d;$('yg').checked=localStorage.getItem('yg')=='1';
 if($('au').checked&&window.isSecureContext&&navigator.geolocation)cEnable()})();

sync();load();setInterval(load,2000);setInterval(cDraw,500);setInterval(auTick,2000);setInterval(navTick,2000);
</script></body></html>)HTML";

String jsonStop(int i) {
  Stop& s = stops[i];
  String j = "{\"id\":";
  j += i;
  j += ",\"label\":\"";
  j += s.label;
  j += "\",\"epoch\":\"";
  j += fmtEpoch(s.epoch);
  j += "\",\"first\":";
  j += s.spamFirst;
  j += ",\"all\":";
  j += s.spamAll;
  j += ",\"best\":";
  j += s.spamFirst ? s.rssiMax : 0;
  j += ",\"avg\":";
  j += s.spamFirst ? (int)(s.rssiSumFirst / (int32_t)s.spamFirst) : 0;
  j += ",\"snr\":";
  j += s.spamFirst ? String(s.snrMax, 1) : String("0");
  j += ",\"minh\":";
  j += s.spamFirst ? s.minHops : 0;
  j += ",\"bot\":";
  j += s.botFirst;
  j += ",\"botBest\":";
  j += s.botFirst ? s.botRssiMax : 0;
  j += ",\"botSnr\":";
  j += s.botFirst ? String(s.botSnrMax, 1) : String("0");
  j += ",\"dir\":";
  j += s.spamDirect;
  j += ",\"dirBest\":";
  j += s.spamDirect ? s.rssiMaxDirect : 0;
  j += ",\"dirAvg\":";
  j += s.spamDirect ? (int)(s.rssiSumDirect / (int32_t)s.spamDirect) : 0;
  j += ",\"prob\":";
  j += s.spamProb;
  j += ",\"probBest\":";
  j += s.spamProb ? s.rssiMaxProb : 0;
  j += ",\"aimed\":";
  j += s.spamAimed;
  j += ",\"mid\":";
  j += stopLv[i].mid();
  j += ",\"midN\":";
  j += (int)stopLv[i].n;
  j += ",\"botDir\":";
  j += s.botDirect;
  j += ",\"botDirBest\":";
  j += s.botDirect ? s.botRssiMaxDirect : 0;
  j += "}";
  return j;
}

// "mst_V4-1A2B_" : start of every download name
static String fileBase() { return String("mst_" BOARD_NAME "-") + unitId() + "_"; }
static String unitLabel() { return String(BOARD_NAME "-") + unitId() + " " + band.mhz; }

void handleStatus() {
  String j;
  j.reserve(6000);
  j += "{\"fw\":\"" FW_VERSION "\",\"board\":\"" BOARD_NAME "\",\"id\":\"" + String(unitId()) + "\",\"aim\":";
  j += aimSet;
  j += ",\"ant\":";
  j += antW.state;
  j += ",\"floods\":[";
  {
    mst::FloodSug g[3];
    int n = floodNew(g, 3);
    for (int i = 0; i < n; i++) {
      char hx[4];
      j += String(i ? "," : "") + "{\"len\":" + g[i].len + ",\"rate\":" + g[i].perHour + ",\"ch\":\"";
      for (int k = 0; k < g[i].nch; k++) {
        snprintf(hx, sizeof(hx), "%02x", g[i].ch[k]);
        j += String(k ? "," : "") + hx;
      }
      j += "\"}";
    }
  }
  j += "]";
  j += ",\"und\":\"";
  for (uint32_t i = 0; i < 8 && i < undCount; i++) {
    char lh[3];
    hexOf(&undRing[i], 1, lh);
    if (i) j += ',';
    j += lh;
  }
  j += "\",\"band\":";
  j += band.mhz;
  j += ",\"configured\":";
  j += radioConfigured ? "true" : "false";
  j += ",\"freq\":";
  j += String(band.freq, 5);
  j += ",\"bw\":";
  j += String(band.bw, (band.bw == (int)band.bw) ? 0 : (band.bw * 10 == (int)(band.bw * 10) ? 1 : 2));
  j += ",\"sf\":";
  j += band.sf;
  j += ",\"cr\":";
  j += band.cr;
  j += ",\"timeSrc\":";
  j += timeSource;
  j += ",\"learning\":";
  j += millis() < DIRECT_WARMUP_MS ? (long)((DIRECT_WARMUP_MS - millis()) / 1000) : 0L;
  j += ",\"ign\":\"";
  j += ignStr;
  j += "\"";
  j += ",\"hs\":";
  j += spamHashSize;
  j += ",\"win\":";
  j += winMin;
  j += ",\"cp\":";
  j += portalOn ? "true" : "false";
  j += String(",\"lang\":\"") + MST_LANG_CODE[mstLang] + "\"";
  j += ",\"fl\":";
  j += flipOn ? "true" : "false";
  j += ",\"portal\":";
  j += (portalOn && !portalDone) ? "true" : "false";
  j += ",\"batMv\":";
  j += batMv;
  j += ",\"batPct\":";
  j += batPct;
  j += ",\"hopN\":";
  j += hopPkts;
  j += ",\"hops\":[";
  {
    bool used[256];
    memset(used, 0, sizeof(used));
    for (int k = 0; k < 8; k++) {
      int bi = -1;
      for (int i = 0; i < 256; i++)
        if (!used[i] && hopSpam[i] && (bi < 0 || hopSpam[i] > hopSpam[bi])) bi = i;
      if (bi < 0) break;
      used[bi] = true;
      uint8_t hb = (uint8_t)bi;
      char hx3[4];
      hexOf(&hb, 1, hx3);
      if (k) j += ',';
      j += "{\"h\":\"";
      j += hx3;
      j += "\",\"n\":";
      j += hopSpam[bi];
      j += ",\"l\":";
      j += hopSpamLast[bi];
      j += "}";
    }
  }
  j += "]";
  j += ",\"kw\":\"";
  j += listText(kwStr, 120);
  j += "\",\"xkey\":\"";
  j += hasExtraKey || extraKeyStr.length() ? extraKeyStr : String("");
  j += "\",\"xchan\":\"";
  if (hasExtraKey) { char hx2[4]; hexOf(&extraChan, 1, hx2); j += hx2; }
  j += "\"";
  j += ",\"synced\":";
  j += timeSynced ? "true" : "false";
  j += ",\"chans\":\"";
  j += chanStr;
  j += "\",\"lens\":\"";
  j += lenStr;
  j += "\",\"botName\":\"";
  j += listText(botName, 120);
  j += "\",\"botTotal\":";
  j += botTotal;
  j += ",\"botAgo\":";
  j += lastBotMs ? (long)((millis() - lastBotMs) / 1000) : -1L;
  j += ",\"botRssi\":";
  j += lastBotRssi;
  j += ",\"botSnr\":";
  j += String(lastBotSnr, 1);
  j += ",\"botLast\":\"";
  j += lastBotName;
  j += "\",\"pk\":";
  j += pktTotal;
  j += ",\"crc\":";
  j += pktCrc;
  size_t used = LittleFS.usedBytes(), tot = LittleFS.totalBytes();
  j += ",\"fs\":";
  j += tot ? (unsigned)(used * 100 / tot) : 0;
  j += ",\"heap\":";
  j += ESP.getFreeHeap();
  j += ",\"heapMin\":";
  j += ESP.getMinFreeHeap();
  j += ",\"full\":";
  j += logFull ? "true" : "false";
  j += ",\"recent\":[";
  for (int k = 0; k < recentCount; k++) {
    int idx = (recentHead - 1 - k + RECENT_N) % RECENT_N;
    Recent& r = recent[idx];
    if (k) j += ',';
    char c[3];
    hexOf(&r.chan, 1, c);
    j += "{\"epoch\":\"";
    j += fmtEpoch(r.epoch);
    j += "\",\"ago\":";
    j += (millis() - r.ms) / 1000;
    j += ",\"rssi\":";
    j += r.rssi;
    j += ",\"snr\":";
    j += String(r.snr, 1);
    j += ",\"hops\":";
    j += r.hops;
    j += ",\"ch\":\"";
    j += c;
    j += "\",\"len\":";
    j += r.ctLen;
    j += ",\"first\":";
    j += r.first ? "true" : "false";
    j += ",\"copies\":";
    j += r.copies;
    j += ",\"bot\":";
    j += r.bot ? "true" : "false";
    j += ",\"direct\":";
    j += r.direct ? "true" : "false";
    if (r.byPath) {
      char lh[3];
      hexOf(&r.hop, 1, lh);
      j += ",\"lh\":\"";
      j += lh;
      j += "\"";
    }
    j += ",\"seq\":";
    j += r.seq;
    j += "}";
  }
  j += "]";
  mst::CompareText ct;
  compareNow(ct);
  if (ct.dirs) {  // a finder is being turned: the page shows the lines of the COMPARE screen
    j += ",\"turn\":\"";
    for (int i = 0; i < 6; i++)
      if (ct.l[i][0]) { if (i) j += " · "; j += mstUtf8(ct.l[i]); }
    j += "\"";
  }
  j += ",\"stops\":[";
  // the page takes the last one of the list as the stop in use
  int from = lastStop > 40 ? lastStop - 40 : 0;
  for (int i = from; i <= lastStop; i++) {
    if (i == curStop) continue;
    j += jsonStop(i);
    j += ',';
  }
  j += jsonStop(curStop);
  j += "]}";
  server.send(200, "application/json", j);
}

void handleTime() {
  if (server.hasArg("t")) {
    int64_t t = atoll(server.arg("t").c_str());
    if (t > 1600000000000LL) {
      bool first = !timeSynced;
      first = first || timeSource != 2;
      syncEpochMs = t;
      syncMillis = millis();
      timeSynced = true;
      timeSource = 2;
      if (first) {
        if (stops[0].epoch == 0) stops[0].epoch = t - (int64_t)(millis() - stops[0].startMs);
        logLine(String("# TIMESYNC,") + fmtEpoch(t) + "," + millis() + "\n");
      }
    }
  }
  server.send(200, "text/plain", "ok");
}

// phone GPS fix attached to a reception (seq) or a plain track point (seq=0)
void handlePos() {
  String l = "# POS,";
  l += server.hasArg("seq") ? server.arg("seq") : String("0");
  l += ',';
  l += fmtEpoch(nowEpochMs());
  for (const char* k : {"lat", "lon", "acc", "hdg", "rssi"}) {
    l += ',';
    String v = server.hasArg(k) ? server.arg(k) : String("");
    String o;
    for (size_t i = 0; i < v.length() && o.length() < 14; i++)
      if (isdigit((unsigned char)v[i]) || v[i] == '.' || v[i] == '-') o += v[i];
    l += o;
  }
  l += '\n';
  logLine(l);
  if (server.hasArg("lat") && server.hasArg("lon") && stops[curStop].lat == 0 && stops[curStop].lon == 0) {
    float la = server.arg("lat").toFloat(), lo = server.arg("lon").toFloat();
    if (fabsf(la) <= 90 && fabsf(lo) <= 180 && (la != 0 || lo != 0)) {
      stops[curStop].lat = la;
      stops[curStop].lon = lo;
      stopsDirty = true;
    }
  }
  server.send(200, "text/plain", "ok");
}

int argInt(const char* k, int def) {
  return server.hasArg(k) && server.arg(k).length() ? (int)server.arg(k).toInt() : def;
}
// position and compass result from the phone page, every 2 s while its GPS is on
void handleNav() {
  nav.fix = argInt("fix", 0) == 1;
  nav.autoStops = argInt("au", 0) == 1;
  nav.acc = argInt("acc", 0);
  nav.spd = argInt("spd", -1);
  nav.crs = argInt("crs", -1);
  nav.n = argInt("n", 0);
  nav.brg = argInt("brg", -1);
  nav.err = argInt("err", 0);
  nav.q = argInt("q", 0);
  nav.bbrg = argInt("bbrg", -1);
  nav.brssi = argInt("brssi", 0);
  nav.bdist = argInt("bdist", 0);
  nav.dstop = argInt("dstop", -1);
  nav.nkind = argInt("nk", 0);
  nav.tcount = argInt("tc", 0);
  nav.tactive = argInt("ta", 0);
  nav.ndist = argInt("ndist", -1);
  nav.nbrg = argInt("nbrg", -1);
  nav.nlat = server.hasArg("nlat") ? server.arg("nlat").toFloat() : 0;
  nav.nlon = server.hasArg("nlon") ? server.arg("nlon").toFloat() : 0;
  nav.lat = server.hasArg("lat") ? server.arg("lat").toFloat() : 0;
  nav.lon = server.hasArg("lon") ? server.arg("lon").toFloat() : 0;
  if (fabsf(nav.lat) > 90 || fabsf(nav.lon) > 180) nav.fix = false;
  navMs = millis();
  if (nav.fix && (nav.lat != 0 || nav.lon != 0) && stops[curStop].lat == 0 && stops[curStop].lon == 0 &&
      millis() - stops[curStop].startMs < 300000UL && nav.spd < 15) {
    stops[curStop].lat = nav.lat;
    stops[curStop].lon = nav.lon;
    stopsDirty = true;
    logLine(String("# STOPPOS,") + curStop + "," + String(nav.lat, 6) + "," + String(nav.lon, 6) + "\n");
  }
  phoneNavMs = navMs;
  server.send(200, "text/plain", "ok");
}

void handleStop() {
  if (server.hasArg("t")) {
    int64_t t = atoll(server.arg("t").c_str());
    if (t > 1600000000000LL) {
      syncEpochMs = t;
      syncMillis = millis();
      timeSynced = true;
      timeSource = 2;
    }
  }
  float la = server.hasArg("lat") ? server.arg("lat").toFloat() : 0, lo = server.hasArg("lon") ? server.arg("lon").toFloat() : 0;
  if (fabsf(la) > 90 || fabsf(lo) > 180) la = lo = 0;
  newStop(server.hasArg("label") ? server.arg("label") : String("stop"), 0, la, lo);
  server.send(200, "text/plain", "ok");
}

// Stops that have a position, as a KML file for Google Earth / Google My Maps
void handleStopsKml() {
  server.setContentLength(CONTENT_LENGTH_UNKNOWN);
  server.sendHeader("Content-Disposition", String("attachment; filename=") + fileBase() + "stops_" + band.mhz + ".kml");
  server.send(200, "application/vnd.google-earth.kml+xml", "");
  String c = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><kml xmlns=\"http://www.opengis.net/kml/2.2\"><Document><name>MeshSpamTracker stops " + unitLabel() + "</name>";
  const char* cols[3] = {"ffffffff", "ff00ffff", "ff0000ff"};  // white: nothing, yellow: relayed only, red: heard directly
  for (int i = 0; i < 3; i++) {
    c += "<Style id=\"s";
    c += i;
    c += "\"><IconStyle><color>";
    c += cols[i];
    c += "</color><Icon><href>http://maps.google.com/mapfiles/kml/shapes/shaded_dot.png</href></Icon></IconStyle></Style>";
  }
  server.sendContent(c);
  for (int i = 0; i <= lastStop; i++) {
    Stop& s = stops[i];
    if (s.lat == 0 && s.lon == 0) continue;
    c = "<Placemark><name>#";
    c += i;
    c += ' ';
    c += s.label;
    if (stopLv[i].n) { c += " "; c += stopLv[i].mid(); c += " dBm ("; c += (int)stopLv[i].n; c += ")"; }
    c += "</name><description>spam ";
    c += s.spamFirst;
    c += ", direct ";
    c += s.spamDirect;
    if (s.spamDirect) { c += " (best "; c += s.rssiMaxDirect; c += " dBm)"; }
    if (stopLv[i].n) { c += ", middle "; c += stopLv[i].mid(); c += " dBm of "; c += (int)stopLv[i].n; }
    if (s.spamFirst) { c += ", best of all "; c += s.rssiMax; c += " dBm"; }
    c += ", bot ";
    c += s.botFirst;
    c += ", bot direct ";
    c += s.botDirect;
    c += "</description><styleUrl>#s";
    c += (s.spamDirect || s.botDirect) ? 2 : (s.spamFirst || s.botFirst) ? 1 : 0;
    c += "</styleUrl><Point><coordinates>";
    c += String(s.lon, 6);
    c += ',';
    c += String(s.lat, 6);
    c += ",0</coordinates></Point></Placemark>";
    server.sendContent(c);
  }
  server.sendContent("</Document></kml>");
  server.sendContent("");
}

// Stops as GPX waypoints (for mapping apps that do not read KML)
void handleStopsGpx() {
  server.setContentLength(CONTENT_LENGTH_UNKNOWN);
  server.sendHeader("Content-Disposition", String("attachment; filename=") + fileBase() + "stops_" + band.mhz + ".gpx");
  server.send(200, "application/gpx+xml", "");
  server.sendContent(String("<?xml version=\"1.0\" encoding=\"UTF-8\"?><gpx version=\"1.1\" creator=\"MeshSpamTracker\" xmlns=\"http://www.topografix.com/GPX/1/1\"><metadata><name>MeshSpamTracker stops ") + unitLabel() + "</name></metadata>");
  for (int i = 0; i <= lastStop; i++) {
    Stop& s = stops[i];
    if (s.lat == 0 && s.lon == 0) continue;
    String c = "<wpt lat=\"";
    c += String(s.lat, 6);
    c += "\" lon=\"";
    c += String(s.lon, 6);
    c += "\">";
    if (s.epoch > 0) {
      time_t t = (time_t)(s.epoch / 1000);
      struct tm tmv;
      gmtime_r(&t, &tmv);
      char tb[40];
      snprintf(tb, sizeof(tb), "<time>%04d-%02d-%02dT%02d:%02d:%02dZ</time>", tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday, tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
      c += tb;
    }
    c += "<name>#";
    c += i;
    c += ' ';
    c += s.label;
    if (stopLv[i].n) { c += " "; c += stopLv[i].mid(); c += " dBm ("; c += (int)stopLv[i].n; c += ")"; }
    c += "</name><desc>spam ";
    c += s.spamFirst;
    c += ", direct ";
    c += s.spamDirect;
    if (s.spamDirect) { c += " (best "; c += s.rssiMaxDirect; c += " dBm)"; }
    if (stopLv[i].n) { c += ", middle "; c += stopLv[i].mid(); c += " dBm of "; c += (int)stopLv[i].n; }
    if (s.spamFirst) { c += ", best of all "; c += s.rssiMax; c += " dBm"; }
    c += ", bot ";
    c += s.botFirst;
    c += ", bot direct ";
    c += s.botDirect;
    c += "</desc></wpt>";
    server.sendContent(c);
  }
  server.sendContent("</gpx>");
  server.sendContent("");
}

// Phones ask these addresses to find out if a Wi-Fi needs a sign-in page. Until the page says "keep
// connected" they are sent to the page, so it opens by itself; after that they get the normal answer.
void handlePortalCheck() {
  if (portalOn && !portalDone) {
    server.sendHeader("Location", "http://192.168.4.1/");
    server.send(302, "text/plain", "");
    return;
  }
  String u = server.uri();
  if (u.indexOf("204") >= 0) server.send(204, "text/plain", "");
  else if (u.indexOf("hotspot-detect") >= 0) server.send(200, "text/html", "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>");
  else if (u.indexOf("connecttest") >= 0) server.send(200, "text/plain", "Microsoft Connect Test");
  else if (u.indexOf("ncsi") >= 0) server.send(200, "text/plain", "Microsoft NCSI");
  else server.send(200, "text/plain", "success\n");
}

// The board does nothing else while a log or a firmware goes over the Wi-Fi, so its screen says so.
void drawBusy(const char* what, uint32_t done, uint32_t all) {
  static uint32_t at = 0;
  if (done && done < all && millis() - at < 500) return;
  at = millis();
  char l[24];
  int pc = all ? (int)min((uint64_t)100, (uint64_t)done * 100 / all) : 0;
  oled.clearBuffer();
  oled.setFont(u8g2_font_6x10_tf);
  ds(0, 10, what);
  oled.setFont(u8g2_font_10x20_tf);
  snprintf(l, sizeof(l), "%d%%", pc);
  ds((128 - oled.getStrWidth(l)) / 2, 34, l);
  oled.drawFrame(0, 40, 128, 8);
  oled.drawBox(0, 40, 128 * pc / 100, 8);
  oled.setFont(u8g2_font_6x10_tf);
  ds(0, 62, tr("Bluetooth is paused"));
  oled.sendBuffer();
}

// Firmware update from the phone page (the app image only, not the full USB image)
String otaErr;
bool otaStarted = false;
void handleUpdateUpload() {
  HTTPUpload& u = server.upload();
  if (u.status == UPLOAD_FILE_START) {
    otaErr = "";
    otaStarted = false;
    ble.pause(true);
    drawBusy(tr("UPDATING FIRMWARE"), 0, 1);
  } else if (u.status == UPLOAD_FILE_WRITE) {
    if (otaErr.length()) return;
    if (!otaStarted) {
      // an ESP32 application image starts with 0xE9 and has the app descriptor magic at byte 32
      bool app = u.currentSize >= 36 && u.buf[0] == 0xE9 && u.buf[32] == 0x32 && u.buf[33] == 0x54 && u.buf[34] == 0xCD && u.buf[35] == 0xAB;
      if (!app) { otaErr = "This is not an update file. Use the file ending in -update.bin."; return; }
      if (logFile) logFile.flush();
      saveStops();
      if (!Update.begin(UPDATE_SIZE_UNKNOWN)) { otaErr = String("Could not start: ") + Update.errorString(); return; }
      otaStarted = true;
    }
    if (Update.write(u.buf, u.currentSize) != u.currentSize) otaErr = String("Write failed: ") + Update.errorString();
    drawBusy(tr("UPDATING FIRMWARE"), u.totalSize + u.currentSize, server.http.clientContentLength());
  } else if (u.status == UPLOAD_FILE_END) {
    if (!otaErr.length()) {
      if (!otaStarted) otaErr = "Empty file";
      else if (!Update.end(true)) otaErr = String("Check failed: ") + Update.errorString();
    } else if (otaStarted) Update.abort();
  } else if (u.status == UPLOAD_FILE_ABORTED) {
    if (otaStarted) Update.abort();
    otaErr = "Upload interrupted";
  }
}
void handleUpdateDone() {
  if (otaErr.length() || !otaStarted) {
    server.send(400, "text/plain", otaErr.length() ? otaErr : String("No file received"));
    return;
  }
  logLine(String("# UPDATE,") + millis() + "\n");
  server.send(200, "text/plain", "ok");
  delay(800);
  ESP.restart();
}

void handleStopsCsv() {
  String c = "stop,label,start_epoch_ms,spam_first,spam_all,best_rssi,avg_rssi,best_snr,min_hops,bot_first,bot_best_rssi,bot_best_snr,spam_direct,direct_best_rssi,direct_avg_rssi,direct_best_snr,bot_direct,bot_direct_best_rssi,lat,lon,spam_probable,probable_best_rssi,spam_followed,direct_mid_rssi,direct_mid_n\n";
  for (int i = 0; i <= lastStop; i++) {
    Stop& s = stops[i];
    c += i;
    c += ',';
    c += s.label;
    c += ',';
    c += fmtEpoch(s.epoch);
    c += ',';
    c += s.spamFirst;
    c += ',';
    c += s.spamAll;
    c += ',';
    if (s.spamFirst) {
      c += s.rssiMax;
      c += ',';
      c += (int)(s.rssiSumFirst / (int32_t)s.spamFirst);
      c += ',';
      c += String(s.snrMax, 1);
      c += ',';
      c += s.minHops;
    } else {
      c += ",,,";
    }
    c += ',';
    c += s.botFirst;
    c += ',';
    if (s.botFirst) {
      c += s.botRssiMax;
      c += ',';
      c += String(s.botSnrMax, 1);
    } else {
      c += ',';
    }
    c += ',';
    c += s.spamDirect;
    c += ',';
    if (s.spamDirect) {
      c += s.rssiMaxDirect;
      c += ',';
      c += (int)(s.rssiSumDirect / (int32_t)s.spamDirect);
      c += ',';
      c += String(s.snrMaxDirect, 1);
    } else {
      c += ",,";
    }
    c += ',';
    c += s.botDirect;
    c += ',';
    if (s.botDirect) c += s.botRssiMaxDirect;
    c += ',';
    if (s.lat || s.lon) { c += String(s.lat, 6); c += ','; c += String(s.lon, 6); } else c += ',';
    c += ','; c += s.spamProb; c += ','; if (s.spamProb) c += s.rssiMaxProb; c += ','; c += s.spamAimed;
    c += ','; if (stopLv[i].n) c += stopLv[i].mid(); c += ','; c += (int)stopLv[i].n;
    c += '\n';
  }
  server.sendHeader("Content-Disposition", String("attachment; filename=") + fileBase() + "stops_" + band.mhz + ".csv");
  server.send(200, "text/csv", c);
}

void handleLog() {
  if (logFile) logFile.flush();
  const char* nm[2] = {LOG_OLD_PATH, LOG_PATH};
  size_t sz[2] = {0, 0};
  bool any = false;
  for (int i = 0; i < 2; i++) {
    if (!LittleFS.exists(nm[i])) continue;
    File f = LittleFS.open(nm[i], "r");
    if (f) { sz[i] = f.size(); any = true; }
    f.close();
  }
  if (!any) {
    server.send(404, "text/plain", "no log");
    return;
  }
  ble.pause(true);
  String hd = String("# BOARD," BOARD_NAME ",") + unitId() + "," FW_VERSION "," + band.mhz + "\n";
  uint32_t gen = logGen, total = hd.length() + sz[0] + sz[1], sent = hd.length();
  drawBusy(tr("SENDING THE LOG"), 0, 1);
  server.setContentLength(total);
  server.sendHeader("Content-Disposition", String("attachment; filename=") + fileBase() + "log_" + band.mhz + ".csv");
  server.send(200, "text/csv", "");
  server.sendContent(hd);
  static char cb[1460];
  WiFiClient c = server.http.client();
  bool good = true;
  for (int i = 0; i < 2 && good; i++) {
    File f;
    size_t pos = 0;
    while (good && pos < sz[i]) {
      if (!f) {
        f = LittleFS.open(nm[i], "r");
        if (!f || !f.seek(pos)) { good = false; break; }
      }
      int n = f.read((uint8_t*)cb, min(sizeof(cb), sz[i] - pos));
      if (n <= 0) { good = false; break; }
      good = c.write((const uint8_t*)cb, n) == (size_t)n;  // gives up after 10 s in which nothing gets through
      pos += n;
      sent += n;
      if (rxFlag) {  // a message came in: it is written to the same file, so open that again afterwards
        f.close();
        radioPoll();
        if (logGen != gen) good = false;  // the older half was dropped just now
      }
      drawBusy(tr("SENDING THE LOG"), sent, total);
    }
    if (f) f.close();
  }
  if (!good) c.stop();  // the browser then says "failed" instead of keeping a short file
}

// The log in parts, for Bluetooth: the whole log takes a minute or more there, and the board must go on listening.
// Without "from" it answers "<generation> <bytes> <file name>".
void handleLogPart() {
  if (logFile) logFile.flush();
  String hd = String("# BOARD," BOARD_NAME ",") + unitId() + "," FW_VERSION "," + band.mhz + "\n";
  size_t sz[2] = {0, 0};
  const char* nm[2] = {LOG_OLD_PATH, LOG_PATH};
  for (int i = 0; i < 2; i++) {
    if (!LittleFS.exists(nm[i])) continue;
    File f = LittleFS.open(nm[i], "r");
    if (f) sz[i] = f.size();
    f.close();
  }
  uint32_t total = hd.length() + sz[0] + sz[1];
  if (!server.hasArg("from")) {
    server.send(200, "text/plain", String(logGen) + " " + total + " " + fileBase() + "log_" + band.mhz + ".csv");
    return;
  }
  if (strtoul(server.arg("g").c_str(), nullptr, 10) != logGen) { server.send(409, "text/plain", "changed"); return; }
  uint32_t from = strtoul(server.arg("from").c_str(), nullptr, 10);
  size_t want = constrain(server.arg("n").toInt(), 1, 8192), got = 0;
  uint8_t* b = (uint8_t*)malloc(want);
  if (!b) { server.send(503, "text/plain", "memory"); return; }
  while (from < hd.length() && got < want) b[got++] = hd[from++];
  uint32_t base = hd.length();
  for (int i = 0; i < 2; i++) {
    if (got < want && from >= base && from < base + sz[i]) {
      File f = LittleFS.open(nm[i], "r");
      if (f && f.seek(from - base)) {
        size_t k = f.read(b + got, min((size_t)(base + sz[i] - from), want - got));
        got += k;
        from += k;
      }
      f.close();
    }
    base += sz[i];
  }
  server.setContentLength(got);
  server.send(200, "text/csv", "");
  server.sendContent((const char*)b, got);
  free(b);
}

void handleAim() {
  int a = server.hasArg("v") ? server.arg("v").toInt() : 0;
  aimSet = a <= 2 ? (a < 0 ? 0 : a) : constrain(a, 16, 254);
  prefs.begin("mst", false);
  prefs.putInt("aim", aimSet);
  prefs.end();
  server.send(200, "text/plain", "ok");
}

void handleClear() {
  logGen++;
  if (logFile) logFile.close();
  LittleFS.remove(LOG_PATH);
  LittleFS.remove(LOG_OLD_PATH);
  openLog();
  spaceOk();
  nPts = 0;
  solAt = 0;
  memset(hopSpam, 0, sizeof(hopSpam));
  memset(hopSpamLast, 0, sizeof(hopSpamLast));
  hopForget();
  floodW.forget();
  memset(hits, 0, sizeof(hits));
  memset(confHop, 0, sizeof(confHop));
  memset(pend, 0, sizeof(pend));
  hopPkts = 0;
  dirCount = 0;
  dirBest = -200;
  lastDirMs = 0;
  curStop = lastStop = 0;
    leftStop = -1;
  initStop(stops[0], "start", nowEpochMs());
  saveStops();
  server.send(200, "text/plain", "ok");
}

void handleSettings() {
  // A page that has not received the settings yet sends an empty form. Nothing of it is stored then.
  if (server.hasArg("freq") && radioConfigured) {
    float f = server.arg("freq").toFloat();
    if (!(f >= 150.0f && f <= 960.0f)) {
      server.send(400, "text/plain", "Not saved: no frequency");
      return;
    }
  }
  prefs.begin("mst", false);
  if (server.hasArg("freq")) {
    float f = server.arg("freq").toFloat();
    prefs.putFloat("freq", (f >= 150.0f && f <= 960.0f) ? f : 0.0f);
  }
  if (server.hasArg("bw")) {
    float b = server.arg("bw").toFloat();
    const float ok[] = {7.8f, 10.4f, 15.6f, 20.8f, 31.25f, 41.7f, 62.5f, 125.0f, 250.0f, 500.0f};
    for (float o : ok)
      if (fabsf(b - o) < 0.01f) prefs.putFloat("bw", o);
  }
  if (server.hasArg("sf")) prefs.putInt("sf", constrain(server.arg("sf").toInt(), 5, 12));
  if (server.hasArg("cr")) prefs.putInt("cr", constrain(server.arg("cr").toInt(), 5, 8));
  if (server.hasArg("chans")) prefs.putString("chans", listOnly(server.arg("chans"), true));
  if (server.hasArg("lens")) prefs.putString("lens", listOnly(server.arg("lens"), false));
  if (server.hasArg("bot")) prefs.putString("bot", listText(server.arg("bot"), 120));
  if (server.hasArg("ign")) prefs.putString("ign", listOnly(server.arg("ign"), true));
  if (server.hasArg("hs")) prefs.putInt("hs", constrain(server.arg("hs").toInt(), 0, 3));
  if (server.hasArg("win") && server.arg("win").toInt() > 0) prefs.putInt("win", constrain(server.arg("win").toInt(), 2, 600));
  if (server.hasArg("cp")) prefs.putInt("cp", server.arg("cp") == "1" ? 1 : 0);
  if (server.hasArg("lang")) prefs.putInt("lang", langOf(server.arg("lang").c_str()));
  if (server.hasArg("fl")) prefs.putInt("fl", server.arg("fl") == "1" ? 1 : 0);
  if (server.hasArg("kw")) prefs.putString("kw", listText(server.arg("kw"), 120));
  if (server.hasArg("xkey")) {
    String k = server.arg("xkey");
    String o;
    for (size_t i = 0; i < k.length() && o.length() < 48; i++)
      if (isalnum((unsigned char)k[i]) || k[i] == '+' || k[i] == '/' || k[i] == '=') o += k[i];
    prefs.putString("xkey", o);
  }
  if (server.hasArg("appass")) {
    String a = server.arg("appass");
    if (a.length() >= 8 && a.length() <= 63) prefs.putString("appass", a);
  }
  prefs.end();
  server.send(200, "text/plain", "restarting");
  delay(500);
  ESP.restart();
}

// ---------------- Setup / loop ----------------
void setup() {
  Serial.begin(115200);
  pinMode(LED_PIN, OUTPUT);
  digitalWrite(LED_PIN, LOW);
  pinMode(BTN_PIN, INPUT_PULLUP);
  pinMode(VEXT_CTRL, OUTPUT);
  digitalWrite(VEXT_CTRL, VEXT_ON);  // power the OLED (and the GNSS connector on the V4)
  delay(50);
  oled.begin();
  prefs.begin("mst", true);
  flipOn = prefs.getInt("fl", 0) != 0;
  mstLang = prefs.getInt("lang", 0);
  if (mstLang >= MST_LANGS) mstLang = 0;
  prefs.end();
  if (flipOn) oled.setDisplayRotation(U8G2_R2);
  oled.clearBuffer();
  oled.setFont(u8g2_font_6x10_tf);
  oled.drawStr(0, 10, FW_NAME);
  oled.setFont(u8g2_font_10x20_tf);
  oled.drawStr(0, 36, "v" FW_VERSION);
  oled.setFont(u8g2_font_6x10_tf);
  ds(0, 60, tr("starting..."));
  oled.sendBuffer();
  splashUntil = millis() + 4000;

  prefs.begin("mst", true);
  band.freq = prefs.getFloat("freq", 0.0f);
  band.bw = prefs.getFloat("bw", 62.5f);
  band.sf = prefs.getInt("sf", 7);
  band.cr = prefs.getInt("cr", 5);
  chanStr = prefs.getString("chans", chanStr);
  lenStr = prefs.getString("lens", lenStr);
  botName = prefs.getString("bot", botName);
  kwStr = prefs.getString("kw", kwStr);
  ignStr = prefs.getString("ign", ignStr);
  spamHashSize = prefs.getInt("hs", 0);
  winMin = (uint16_t)constrain(prefs.getInt("win", 240), 2, 600);
  aimSet = prefs.getInt("aim", 0);
  portalOn = prefs.getInt("cp", 1) != 0;
  extraKeyStr = prefs.getString("xkey", extraKeyStr);
  apPass = prefs.getString("appass", apPass);
  prefs.end();
  band.mhz = (int)band.freq;
  radioConfigured = band.freq > 0.0f;
  applySettings();

  LittleFS.begin(true);
  {
    // each half of the log may use a bit under half of the flash; the rest is for the stops file
    size_t tot = LittleFS.totalBytes();
    logMax = tot > 400000 ? (tot - 200000) / 2 : 100000;
  }
#ifndef BOARD_HELTEC_V4
  bool hadLog = LittleFS.exists(LOG_PATH) || LittleFS.exists(LOG_OLD_PATH);
  openLog();
  logColumns(hadLog);
#else
  openLog();
#endif
  spaceOk();
  readBattery();

  memset(legitCount, 0, sizeof(legitCount));
  memset(legitSeenIdx, 0xFF, sizeof(legitSeenIdx));
  bool resumed = loadStops();
  if (!resumed) stops.clear();
  if (!resumed) {
    curStop = lastStop = 0;
    leftStop = -1;
    initStop(stops[0], "start", 0);
  }
  bootNote = String("# BOOT,fw ") + FW_VERSION + " " BOARD_NAME "-" + unitId() + "," + band.mhz + "," + millis() + "\n";
  if (resumed) bootNote += String("# RESUME,") + curStop + "\n";
  const char* why[] = {"unknown", "power", "reset pin", "software", "crash", "watchdog", "watchdog", "watchdog", "sleep", "low voltage", "other"};
  bootNote += String("# RESET,") + why[min(10, max(0, (int)esp_reset_reason()))] + "\n";

#ifdef BOARD_HELTEC_V4
  // Front-end module: power it, find out which type is fitted, and leave it in receive mode for good.
  pinMode(FEM_POWER, OUTPUT);
  digitalWrite(FEM_POWER, HIGH);
  delay(2);
  pinMode(FEM_CSD, INPUT);
  delay(2);
  bool kct = digitalRead(FEM_CSD) == HIGH;  // KCT8103L pulls this pin up, GC1109 pulls it down
  pinMode(FEM_CSD, OUTPUT);
  digitalWrite(FEM_CSD, HIGH);
  if (kct) {
    pinMode(FEM_KCT_CTX, OUTPUT);
    digitalWrite(FEM_KCT_CTX, LOW);   // receive, LNA on
  } else {
    pinMode(FEM_GC1109_CPS, OUTPUT);
    digitalWrite(FEM_GC1109_CPS, LOW);
  }
  // GNSS module on the connector
  pinMode(GPS_RST_PIN, OUTPUT);
  digitalWrite(GPS_RST_PIN, HIGH);
  pinMode(GPS_EN_PIN, OUTPUT);
  digitalWrite(GPS_EN_PIN, LOW);
  pinMode(GPS_WAKE_PIN, OUTPUT);
  digitalWrite(GPS_WAKE_PIN, HIGH);
#endif
  gpsOpen();
  // Radio: receive only. Output power is set to the minimum and transmit() is never called.
  SPI.begin(LORA_SCK, LORA_MISO, LORA_MOSI, LORA_NSS);
  int st = RADIOLIB_ERR_UNKNOWN;
  if (radioConfigured) st = radio.begin(band.freq, band.bw, band.sf, band.cr, RADIOLIB_SX126X_SYNC_WORD_PRIVATE, -9, 8, 1.8, false);
  if (st == RADIOLIB_ERR_NONE) {
    radio.setDio2AsRfSwitch(true);
    radio.setCRC(2);
    radio.setRxBoostedGainMode(true);
    radio.setPacketReceivedAction(onRx);
    st = radio.startReceive();
  }
  radioOk = (st == RADIOLIB_ERR_NONE);
  Serial.printf("radio init %d on %.5f MHz\n", st, band.freq);

  String ssid = String("MeshSpamTracker-") + unitId();
  WiFi.mode(WIFI_AP);
  WiFi.softAP(ssid.c_str(), apPass.c_str());
  if (portalOn) dns.start(53, "*", WiFi.softAPIP());

  server.on("/", []() { server.send_P(200, "text/html", PAGE); });
  server.on("/lang.js", handleLang);
  server.both("/api/status", handleStatus);
  server.both("/api/time", HTTP_POST, handleTime);
  server.both("/api/stop", HTTP_POST, handleStop);
  server.both("/api/pos", HTTP_POST, handlePos);
  server.both("/api/nav", HTTP_POST, handleNav);
  server.both("/api/aim", HTTP_POST, handleAim);
  server.both("/api/settings", HTTP_POST, handleSettings);
  server.both("/api/clear", HTTP_POST, handleClear);
  server.on("/log.csv", handleLog);
  server.both("/stops.csv", handleStopsCsv);
  server.both("/stops.kml", handleStopsKml);
  server.both("/stops.gpx", handleStopsGpx);
  server.on("/api/portal", HTTP_POST, []() {
    portalDone = true;
    server.send(200, "text/plain", "ok");
  });
  for (const char* u : {"/generate_204", "/gen_204", "/hotspot-detect.html", "/connecttest.txt", "/ncsi.txt", "/success.txt", "/canonical.html"})
    server.on(u, handlePortalCheck);
  server.bleOnly("/api/log", handleLogPart);
  server.on("/update", HTTP_POST, handleUpdateDone, handleUpdateUpload);
  server.onNotFound([]() {  // captive-portal style: send everything to the page
    server.sendHeader("Location", "http://192.168.4.1/");
    server.send(302, "text/plain", "");
  });
  server.begin();
  logGen = esp_random() & 0xFFFFFF;
  prefs.begin("mst", true);
  bool btStart = prefs.getInt("bt", 1) != 0;
  prefs.end();
  ble.begin((String(BOARD_NAME "-") + unitId()).c_str(), btStart);
  bootNote += String("# BT,") + millis() + ",start," + (ble.ok ? ble.on ? "on" : "off" : "no memory") + "," + ble.keys(BLE_STORE_OBJ_TYPE_OUR_SEC) + "," + ble.keys(BLE_STORE_OBJ_TYPE_PEER_SEC) + "\n";
  Serial.printf("memory %u before Bluetooth, %u after start\n", (unsigned)ble.memBefore, (unsigned)ESP.getFreeHeap());
  drawOled();
}

uint8_t rxBuf[256];
uint32_t lastDraw = 0;
uint32_t btnDownAt = 0;
bool btnWas = false;
bool btnFired = false;

// Hold the button on the main screen while a flood is proposed: its channels and length go
// into the tracking settings and are saved, the same as "Add to tracking" on the setup page.
bool floodAccept() {
  mst::FloodSug g[1];
  if (!floodNew(g, 1)) return false;
  bool addLen = !(nSpamLens == 0 && nSpamChans > 0) && !(nSpamLens > 0 && isSpamLen(g[0].len));
  String c = chanStr, n = lenStr;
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
  chanStr = c;
  lenStr = n;
  prefs.begin("mst", false);
  prefs.putString("chans", chanStr);
  prefs.putString("lens", lenStr);
  prefs.end();
  applySettings();
  logLine(String("# TRACK,") + c + "," + g[0].len + "\n");
  snprintf(flashMsg, sizeof(flashMsg), tr("TRACKING L%u"), g[0].len);
  flashUntil = millis() + 2500;
  return true;
}

// Takes a received message out of the radio. Also called while a long answer goes out by Bluetooth.
void radioPoll() {
  if (rxFlag) {
    rxFlag = false;
    int len = radio.getPacketLength();
    if (len > 0 && len <= (int)sizeof(rxBuf)) {
      int st = radio.readData(rxBuf, len);
      int16_t rssi = (int16_t)radio.getRSSI();
#ifdef BOARD_HELTEC_V4
      rssi -= V4_RSSI_GAIN;  // measured against a board without amplifier: about 30 dB
#endif
      float snr = radio.getSNR();
      int32_t foff = lroundf(radio.getFrequencyError());  // read before the radio listens again
      radio.startReceive();  // before the work below, so the next packet is not missed
      if (st == RADIOLIB_ERR_NONE) {
        handlePacket(rxBuf, len, rssi, snr, foff);
      } else if (st == RADIOLIB_ERR_CRC_MISMATCH) {
        pktCrc++;
      }
    } else radio.startReceive();
  }
}

// Free memory once an hour, to see over a night that nothing leaks
void heapNote() {
  static uint32_t at = 0;
  if (millis() - at < (at ? 3600000UL : 60000UL)) return;
  at = millis();
  logLine(String("# HEAP,") + millis() + "," + ble.memBefore + "," + ESP.getFreeHeap() + "," + ESP.getMinFreeHeap() + "," + ESP.getMaxAllocHeap() + "\n");
}

// Free memory got clearly lower than ever before since the start: what was going on?
void lowNote() {
  static uint32_t seen = 0;
  uint32_t m = ESP.getMinFreeHeap();
  if (!seen) { seen = m; return; }
  if (m + 6000 > seen) return;
  seen = m;
  String u = server.http.uri();  // the board's own addresses only: other programs ask for their own things here
  if (!u.startsWith("/api/") && !u.startsWith("/stops.") && u != "/" && u != "/lang.js" && u != "/log.csv" && u != "/update") u = "other";
  logLine(String("# LOW,") + millis() + "," + m + "," + ESP.getFreeHeap() + "," + ESP.getMaxAllocHeap() + "," + WiFi.softAPgetStationNum() + "," + (ble.conn ? 1 : 0) + "," + u + "\n");
}

// Each step of a Bluetooth connection, without saying which phone. At most 60 lines an hour.
void bleNote() {
  static uint32_t at = 0;
  static int left = 60;
  if (millis() - at > 3600000UL) { at = millis(); left = 60; }
  BleLink::Step s;
  while (ble.nextStep(s)) if (left > 0) {
    left--;
    logLine(String("# BT,") + s.ms + "," + s.what + "," + s.v + "\n");
  }
}

void loop() {
  if (bootNote.length() && millis() > 10000) bootFlush();
  pollGps();
  server.handleClient();
  if (ble.paused) {  // the download or the update has ended
    ble.pause(false);
    lastDraw = 0;
  }
  if (ble.tick()) lastDraw = 0;
  if (ble.flash) {
    strlcpy(flashMsg, ble.flash, sizeof(flashMsg));
    flashUntil = millis() + 2000;
  }
  server.bleTick();
  heapNote();
  lowNote();
  if (!bootNote.length()) bleNote();
  pendTick();
  antTick();
  if (portalOn) dns.processNextRequest();
  if (millis() - batReadAt > 30000UL) {
    batReadAt = millis();
    readBattery();
  }

  radioPoll();

  // PRG button: short press = next screen, hold 1 s = new stop
  bool down = digitalRead(BTN_PIN) == LOW;
  if (down && !btnWas) {
    splashUntil = 0;
    btnDownAt = millis();
    btnFired = false;
  }
  static bool btHeld = false;
  if (down && !btnFired && millis() - btnDownAt > 1000 && screen == 7) {
    btnFired = true;
    ble.set(!ble.on);
    prefs.begin("mst", false);
    prefs.putInt("bt", ble.on ? 1 : 0);
    prefs.end();
    lastDraw = 0;
    btHeld = true;
  }
  if (!down) btHeld = false;
  if (btHeld && millis() - btnDownAt > 8000) {
    btHeld = false;
    bool gone = ble.forget();
    strcpy(flashMsg, gone ? tr("FORGOTTEN") : tr("TRY AGAIN"));
    logLine(String("# BT,") + millis() + ",forget," + (gone ? "ok" : "failed") + "\n");
    // the hold has switched Bluetooth on or off on its way: ready for the next phone in any case
    ble.oldAt = 0;
    ble.set(true);
    prefs.begin("mst", false);
    prefs.putInt("bt", 1);
    prefs.end();
    flashUntil = millis() + 2500;
    lastDraw = 0;
  }
  if (down && !btnFired && millis() - btnDownAt > 1000 && screen == 0 && floodAccept()) {
    btnFired = true;
    lastDraw = 0;
  }
  if (down && !btnFired && millis() - btnDownAt > 1000) {
    btnFired = true;
    bool gp = navFresh() && nav.fix;
    newStop(String("button ") + (lastStop + 1), 0, gp ? nav.lat : 0, gp ? nav.lon : 0);
    snprintf(flashMsg, sizeof(flashMsg), tr("NEW STOP %d"), curStop);
    flashUntil = millis() + 1500;
    lastDraw = 0;
  }
  if (!down && btnWas && !btnFired && (ble.pairAt || ble.oldAt) && millis() - btnDownAt > 40) {
    ble.pairAt = ble.oldAt = 0;  // a press puts the code or the notice away
    lastDraw = 0;
  } else if (!down && btnWas && !btnFired && millis() - btnDownAt > 40) {
    antW.ack(millis());
    screen = (screen + 1) % N_SCREENS;
    lastDraw = 0;
  }
  btnWas = down;

  if (ledOffAt && millis() > ledOffAt) {
    digitalWrite(LED_PIN, LOW);
    ledOffAt = 0;
  }
  if (stopsDirty && millis() - stopsSavedAt > 60000UL) saveStops();
  if (millis() - lastDraw > 500) {
    lastDraw = millis();
    drawOled();
  }
}

// Translations of the phone page: /lang.js?c=pt|es|fr|de|it|pl
void handleLang() {
  String c = server.arg("c");
  const char* p = nullptr;
  if (c == "pt") p = LANG_PT; else if (c == "es") p = LANG_ES; else if (c == "fr") p = LANG_FR;
  else if (c == "de") p = LANG_DE; else if (c == "it") p = LANG_IT; else if (c == "pl") p = LANG_PL;
  server.sendHeader("Cache-Control", "max-age=86400");
  if (p) server.send_P(200, "application/javascript; charset=utf-8", p);
  else server.send(200, "application/javascript", "");
}
