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
#define LED_PIN 35
#define BTN_PIN 0

#define FW_VERSION "2.5.4"
#define STOPS_PATH "/stops.bin"
#define STOPS_MAGIC 0x4D535432UL
#define FW_NAME "MeshSpamTracker"
#define LOG_PATH "/log.csv"
#define LOG_OLD_PATH "/log_old.csv"
#define BAT_ADC_PIN 1
#define BAT_CTRL_PIN 37
#define MIN_FREE_BYTES 32768

SX1262 radio = new Module(LORA_NSS, LORA_DIO1, LORA_RST, LORA_BUSY);
U8G2_SSD1306_128X64_NONAME_F_HW_I2C oled(U8G2_R0, OLED_RST, OLED_SCL, OLED_SDA);
WebServer server(80);
DNSServer dns;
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
};
#define MAX_STOPS 400
Stop stops[MAX_STOPS];
int curStop = 0;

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
String ignStr = "";
uint8_t spamHashSize = 0;  // optional rule: channel messages with this path hash size count as spam (0 = off)
#define DIRECT_WARMUP_MS 600000UL  // learn the local repeaters for 10 min before calling anything direct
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
float dirEma = 0;
int8_t dirTrend = 0;
bool lastDirBot = false;
uint32_t dirCount = 0;
int16_t dirBest = -200;
uint16_t batMv = 0;
uint8_t batPct = 0;
uint32_t batReadAt = 0;
size_t logMax = 600000;
bool lastSpamDirect = false;
// Board screens (PRG button: short press = next screen, hold 1 s = new stop)
#define N_SCREENS 5
uint8_t screen = 0;
uint32_t flashUntil = 0;
char flashMsg[22] = "";
// What the phone page last sent: its GPS fix and the result of the compass maths
struct Nav {
  bool fix, autoStops;
  int acc, spd, crs, n, brg, err, q, bbrg, brssi;
  long bdist, dstop;
  float lat, lon;
};
Nav nav;
uint32_t navMs = 0;
bool navFresh() { return navMs && millis() - navMs < 8000UL; }

void noteDirect(int16_t rssi, bool bot) {
  float d = dirCount ? (float)rssi - dirEma : 0;
  dirTrend = d >= 2 ? 1 : d <= -2 ? -1 : 0;
  dirEma = dirCount ? 0.6f * dirEma + 0.4f * rssi : rssi;
  dirCount++;
  if (rssi > dirBest) dirBest = rssi;
  lastDirRssi = rssi;
  lastDirMs = millis();
  lastDirBot = bot;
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

void openLog() {
  logFile = LittleFS.open(LOG_PATH, "a");
  if (logFile && logFile.size() == 0 && !LittleFS.exists(LOG_OLD_PATH)) {
    logFile.print("epoch_ms,uptime_ms,stop,band,rssi,snr,len,route,ptype,hash_size,hops,path,"
                  "transport1,channel,ct_len,spam,first_copy,copies,key,sender,bot,direct\n");
    logFile.flush();
  }
}

bool spaceOk() {
  size_t freeB = LittleFS.totalBytes() - LittleFS.usedBytes();
  logFull = freeB < MIN_FREE_BYTES;
  return !logFull;
}

// The log is kept in two halves. When the current half is full the older half is deleted, so a long
// run never fills the flash and the newest data is always kept. Downloads get both halves joined.
void rotateLog() {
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
  s.snrMaxDirect = -99;
  s.botRssiMaxDirect = -200;
}

// Stops are kept in flash so a restart (power bank, USB) doesn't lose them.
void saveStops() {
  File f = LittleFS.open(STOPS_PATH, "w");
  if (!f) return;
  uint32_t hdr[3] = {STOPS_MAGIC, (uint32_t)sizeof(Stop), (uint32_t)curStop};
  f.write((const uint8_t*)hdr, sizeof(hdr));
  f.write((const uint8_t*)stops, sizeof(Stop) * (curStop + 1));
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
  if (ok) ok = f.read((uint8_t*)stops, sizeof(Stop) * (hdr[2] + 1)) == sizeof(Stop) * (hdr[2] + 1);
  f.close();
  if (!ok) return false;
  curStop = hdr[2];
  for (int i = 0; i <= curStop; i++) stops[i].startMs = millis();
  return true;
}

void newStop(const String& label, int64_t epoch, float lat, float lon) {
  if (curStop >= MAX_STOPS - 1) return;
  curStop++;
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
  if (timeSource == 2) return;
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
    for (int i = 0; i <= curStop; i++)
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

void handlePacket(uint8_t* buf, int len, int16_t rssi, float snr) {
  pktTotal++;
  Parsed p;
  if (!parsePacket(buf, len, p)) {
    pktBad++;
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
  uint8_t key[12] = {0};
  key[0] = p.ptype;
  int kn = p.payloadLen < 11 ? p.payloadLen : 11;
  memcpy(key + 1, p.payload, kn);
  bool isNew;
  int si = lookupSeen(key, isNew);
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
    for (int h = s.firstPathLen; h + p.hashSize <= pb; h += p.hashSize) relayHash[p.path[h]] = true;
  }
  // likely heard straight from the transmitter: first copy whose last hop is not a known repeater
  if (p.hops > 0 && !spam && !bot) {
    uint8_t lh = p.path[(p.hops - 1) * p.hashSize];
    if (legitSeenIdx[lh] != si && legitCount[lh] < 255) {
      legitCount[lh]++;
      legitSeenIdx[lh] = si;
    }
  }
  bool direct = false;
  if (isNew) {
    if (p.hops == 0) direct = true;
    else {
      uint8_t lastHop = p.path[(p.hops - 1) * p.hashSize];
      direct = millis() > DIRECT_WARMUP_MS && !relayHash[lastHop] && !ignoreHash[lastHop] && legitCount[lastHop] < 2;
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
  line += direct ? 1 : 0;
  line += '\n';
  logLine(line);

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
    r.seq = ++recvSeq;
    recentHead = (recentHead + 1) % RECENT_N;
    if (recentCount < RECENT_N) recentCount++;
    digitalWrite(LED_PIN, HIGH);
    ledOffAt = millis() + 150;
  }
}

// ---------------- OLED ----------------
const char* dirName8(int b) {
  static const char* D[] = {"N", "NE", "E", "SE", "S", "SW", "W", "NW"};
  return D[((b % 360 + 360) % 360 * 2 + 45) / 90 % 8];
}

// Screen 2: the last signal in large digits
void drawBig(bool dirNow, const char* bt) {
  char l[32];
  if (!dirNow && !lastSpamMs) {
    oled.drawStr(0, 9, "SIGNAL 2/5");
    oled.drawStr(0, 36, "waiting for spam...");
    oled.sendBuffer();
    return;
  }
  int16_t v = dirNow ? lastDirRssi : lastRssi;
  uint32_t ago = (millis() - (dirNow ? lastDirMs : lastSpamMs)) / 1000;
  if (dirNow) snprintf(l, sizeof(l), "DIRECT %s %lus%s", lastDirBot ? "BOT" : "SPAM", (unsigned long)ago, bt);
  else snprintf(l, sizeof(l), "relayed h%u %lus%s", lastHops, (unsigned long)ago, bt);
  oled.drawStr(0, 9, l);
  oled.setFont(u8g2_font_logisoso30_tn);
  snprintf(l, sizeof(l), "%d", v);
  int tw = oled.getStrWidth(l);
  oled.drawStr(0, 47, l);
  oled.setFont(u8g2_font_6x10_tf);
  oled.drawStr(tw + 4, 47, "dBm");
  if (dirNow) {
    int ax = 112, ay = 30;
    if (dirTrend > 0) oled.drawTriangle(ax, ay - 12, ax - 10, ay + 4, ax + 10, ay + 4);        // stronger: arrow up
    else if (dirTrend < 0) oled.drawTriangle(ax, ay + 6, ax - 10, ay - 10, ax + 10, ay - 10);  // weaker: arrow down
    else oled.drawBox(ax - 9, ay - 4, 18, 4);                                                  // steady
    snprintf(l, sizeof(l), "best %d  n %lu  S%d", dirBest, (unsigned long)dirCount, curStop);
  } else {
    snprintf(l, sizeof(l), "direct: none yet  S%d", curStop);
  }
  oled.drawStr(0, 63, l);
  oled.sendBuffer();
}

// Screen 3: arrow to where the signal rises, worked out by the phone page from its GPS readings.
// Up on the screen is your direction of travel while you move, otherwise North.
void drawCompass() {
  char l[32];
  bool rel = navFresh() && nav.crs >= 0;
  oled.drawStr(0, 9, rel ? "COMPASS 3/5  up=ahead" : "COMPASS 3/5  up=North");
  const int cx = 26, cy = 38, r = 22;
  oled.drawCircle(cx, cy, r);
  if (!navFresh()) {
    oled.drawStr(54, 24, "phone silent");
    oled.drawStr(54, 36, "open page,");
    oled.drawStr(54, 48, "GPS on, keep");
    oled.drawStr(54, 60, "screen on");
    oled.sendBuffer();
    return;
  }
  int base = rel ? nav.crs : 0;
  if (!rel) oled.drawStr(cx - 2, cy - r + 9, "N");
  if (nav.brg >= 0) {
    float a = (nav.brg - base) * DEG_TO_RAD;
    int tx = cx + (int)(sinf(a) * (r - 3)), ty = cy - (int)(cosf(a) * (r - 3));
    int bx = cx - (int)(sinf(a) * 10), by = cy + (int)(cosf(a) * 10);
    oled.drawLine(bx, by, tx, ty);
    float a1 = a + 2.6f, a2 = a - 2.6f;
    oled.drawTriangle(tx, ty, tx + (int)(sinf(a1) * 10), ty - (int)(cosf(a1) * 10), tx + (int)(sinf(a2) * 10), ty - (int)(cosf(a2) * 10));
    snprintf(l, sizeof(l), "%d %s", nav.brg, dirName8(nav.brg));
    oled.drawStr(56, 21, l);
    snprintf(l, sizeof(l), "+-%d %s", nav.err, nav.q >= 3 ? "good" : nav.q == 2 ? "fair" : "weak");
    oled.drawStr(56, 32, l);
  } else {
    oled.drawDisc(cx, cy, 2);
    if (!nav.fix) oled.drawStr(56, 21, "no GPS fix");
    else if (nav.n < 6) { snprintf(l, sizeof(l), "collect %d/6", nav.n); oled.drawStr(56, 21, l); }
    else oled.drawStr(56, 21, "spread out");
    oled.drawStr(56, 32, "keep moving");
  }
  if (nav.bbrg >= 0) {
    float a = (nav.bbrg - base) * DEG_TO_RAD;
    if (nav.bdist > 25) oled.drawDisc(cx + (int)(sinf(a) * r), cy - (int)(cosf(a) * r), 3);
    snprintf(l, sizeof(l), "best %ddBm", nav.brssi);
    oled.drawStr(56, 47, l);
    if (nav.bdist <= 25) snprintf(l, sizeof(l), "is here");
    else snprintf(l, sizeof(l), "%ldm %s", nav.bdist, dirName8(nav.bbrg));
    oled.drawStr(56, 58, l);
  }
  oled.sendBuffer();
}

// Screen 4: the phone's GPS
void drawGps(const char* bt) {
  char l[32];
  if (!navFresh()) {
    oled.drawStr(0, 9, "GPS 4/5");
    oled.drawStr(0, 24, "no phone data");
    oled.drawStr(0, 36, "Open the page in");
    oled.drawStr(0, 48, "Chrome, turn GPS on,");
    oled.drawStr(0, 60, "then Pocket mode.");
    oled.sendBuffer();
    return;
  }
  snprintf(l, sizeof(l), "GPS 4/5 phone %lus%s", (unsigned long)((millis() - navMs) / 1000), bt);
  oled.drawStr(0, 9, l);
  if (nav.fix) snprintf(l, sizeof(l), "fix +-%dm  %d km/h", nav.acc, nav.spd < 0 ? 0 : nav.spd);
  else snprintf(l, sizeof(l), "no GPS fix yet");
  oled.drawStr(0, 20, l);
  if (nav.fix) {
    snprintf(l, sizeof(l), "%.5f %.5f", nav.lat, nav.lon);
    oled.drawStr(0, 31, l);
  }
  if (nav.crs >= 0) snprintf(l, sizeof(l), "course %d %s", nav.crs, dirName8(nav.crs));
  else snprintf(l, sizeof(l), "course -- (standing)");
  oled.drawStr(0, 42, l);
  snprintf(l, sizeof(l), "readings %d", nav.n);
  oled.drawStr(0, 53, l);
  if (nav.autoStops && nav.dstop >= 0) snprintf(l, sizeof(l), "S%d auto, %ldm ago", curStop, nav.dstop);
  else snprintf(l, sizeof(l), "S%d  auto stops %s", curStop, nav.autoStops ? "on" : "off");
  oled.drawStr(0, 63, l);
  oled.sendBuffer();
}

// Screen 5: repeaters seen most in spam paths
void drawHops() {
  char l[32];
  oled.drawStr(0, 9, "TOP REPEATERS 5/5");
  bool used[256];
  memset(used, 0, sizeof(used));
  int row = 0;
  for (; row < 5; row++) {
    int bi = -1;
    for (int i = 0; i < 256; i++)
      if (!used[i] && hopSpam[i] && (bi < 0 || hopSpam[i] > hopSpam[bi])) bi = i;
    if (bi < 0) break;
    used[bi] = true;
    snprintf(l, sizeof(l), "%02x  %3lu%%  last %u", bi, (unsigned long)(hopPkts ? hopSpam[bi] * 100UL / hopPkts : 0), hopSpamLast[bi]);
    oled.drawStr(0, 19 + row * 11, l);
  }
  if (!row) oled.drawStr(0, 36, "no spam heard yet");
  oled.sendBuffer();
}

void drawOled() {
  oled.clearBuffer();
  oled.setFont(u8g2_font_6x10_tf);
  char l[32];

  if (!radioConfigured) {
    char w[32];
    oled.drawStr(0, 10, "SETUP: join WiFi");
    oled.drawStr(0, 22, WiFi.softAPSSID().c_str());
    snprintf(w, sizeof(w), "pass %s", apPass.c_str());
    oled.drawStr(0, 34, w);
    oled.drawStr(0, 46, "open 192.168.4.1");
    oled.drawStr(0, 58, "set radio+targets");
    oled.sendBuffer();
    return;
  }
  if (!radioOk) {
    oled.drawStr(0, 10, "RADIO INIT FAILED");
    oled.drawStr(0, 24, "check radio settings");
    oled.sendBuffer();
    return;
  }

  char bt[8] = "";
  if (batMv) snprintf(bt, sizeof(bt), " %d%%", batPct);

  if (flashUntil && millis() < flashUntil) {
    oled.setFont(u8g2_font_10x20_tf);
    oled.drawStr((128 - oled.getStrWidth(flashMsg)) / 2, 38, flashMsg);
    oled.sendBuffer();
    return;
  }
  bool dirNow = lastDirMs && millis() - lastDirMs < 90000UL;
  if (screen == 1 || (screen == 0 && dirNow)) { drawBig(dirNow, bt); return; }
  if (screen == 2) { drawCompass(); return; }
  if (screen == 3) { drawGps(bt); return; }
  if (screen == 4) { drawHops(); return; }

  int64_t e = nowEpochMs();
  if (e) {
    time_t t = (time_t)(e / 1000);
    struct tm tmv;
    gmtime_r(&t, &tmv);
    snprintf(l, sizeof(l), "%d S%d %02d:%02dZ%s", band.mhz, curStop, tmv.tm_hour, tmv.tm_min, bt);
  } else {
    snprintf(l, sizeof(l), "%d S%d no time%s", band.mhz, curStop, bt);
  }
  oled.drawStr(0, 9, l);

  Stop& st = stops[curStop];
  snprintf(l, sizeof(l), "SPAM %lu  (copies %lu)", (unsigned long)st.spamFirst, (unsigned long)st.spamAll);
  oled.drawStr(0, 20, l);

  if (lastSpamMs) {
    uint32_t ago = (millis() - lastSpamMs) / 1000;
    snprintf(l, sizeof(l), "%ddBm %.1fdB h%u %lus", lastRssi, lastSnr, lastHops, (unsigned long)ago);
  } else {
    snprintf(l, sizeof(l), "waiting for spam...");
  }
  oled.drawStr(0, 31, l);

  // RSSI bar of last first-copy spam: -130 .. -40 dBm
  int w = 0;
  if (lastSpamMs) {
    w = map(constrain(lastRssi, -130, -40), -130, -40, 0, 126);
  }
  oled.drawFrame(0, 34, 128, 9);
  if (w > 0) oled.drawBox(1, 35, w, 7);

  if (st.spamDirect) {
    snprintf(l, sizeof(l), "DIRECT %lu best %d", (unsigned long)st.spamDirect, st.rssiMaxDirect);
  } else if (st.spamFirst) {
    snprintf(l, sizeof(l), "direct 0 best %d", st.rssiMax);
  } else {
    snprintf(l, sizeof(l), "best -- avg --");
  }
  oled.drawStr(0, 53, l);

  size_t used = LittleFS.usedBytes(), tot = LittleFS.totalBytes();
  if (lastBotMs && millis() - lastBotMs < 900000UL) {
    snprintf(l, sizeof(l), "BOT %d %ddBm %lum ago", (int)st.botFirst, lastBotRssi,
             (unsigned long)((millis() - lastBotMs) / 60000));
    oled.drawStr(0, 63, l);
    oled.sendBuffer();
    return;
  }
  snprintf(l, sizeof(l), "pk%lu crc%lu fs%u%%%s", (unsigned long)pktTotal, (unsigned long)pktCrc,
           tot ? (unsigned)(used * 100 / tot) : 0, logFull ? " FULL" : "");
  oled.drawStr(0, 63, l);
  oled.sendBuffer();
}

// ---------------- Web ----------------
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
</style></head><body>
<div id="pko" style="display:none;position:fixed;inset:0;z-index:99;background:#000;color:#444;flex-direction:column;align-items:center;justify-content:center;text-align:center;touch-action:none">
 <div>Pocket mode</div><div id="pkm" style="font-size:12px;margin:10px"></div>
 <button style="color:#666;border-color:#222;background:#000;padding:26px" onpointerdown="pkT=setTimeout(pkOff,3000)" onpointerup="clearTimeout(pkT)" onpointerleave="clearTimeout(pkT)" onpointercancel="clearTimeout(pkT)">Hold 3 seconds to exit</button></div>
<h1>MeshSpamTracker <span id="band" class="muted"></span></h1>
<div class="card" id="setup" style="display:none;border:1px solid #e8710a"><b>Setup needed.</b> Enter your mesh's radio settings and what you want to track under <b>Settings</b> at the bottom, then press Save &amp; restart. The radio stays off until then.</div>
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
 <div class="row" style="margin-top:6px">Follow <select id="cmode" onchange="cDraw()"><option value="spam">Spam</option><option value="bot">Bot</option><option value="both">Both</option></select>
 last <select id="cwin" onchange="cDraw()"><option>10</option><option selected>20</option><option>40</option><option>90</option></select> min
 <button class="p" id="cen" onclick="cEnable()">Turn on GPS + compass</button></div>
 <div id="chelp" class="muted" style="display:none;margin-top:6px;color:#fc6">One-time setup in Chrome on Android: open <b>chrome://flags</b>, search <b>Insecure origins treated as secure</b>, type <b>http://192.168.4.1</b>, set it to Enabled, press Relaunch. Then open http://192.168.4.1 in Chrome itself (not the Wi-Fi sign-in window) and allow location. iPhones can't do this.</div>
 <div style="text-align:center"><svg viewBox="-60 -60 120 120" width="210" height="210">
  <circle r="55" fill="#1a1a1a" stroke="#444"/>
  <g id="cnorth"><text y="-44" text-anchor="middle" fill="#e33" font-size="11" font-weight="700">N</text></g>
  <path id="cwedge" fill="rgba(232,113,10,.18)" style="display:none"/>
  <g id="cbest" style="display:none"><circle cy="-50" r="4" fill="#fff"/></g>
  <g id="carr" style="display:none"><path d="M0,-46 L9,-8 L3,-10 L3,22 L-3,22 L-3,-10 L-9,-8 Z"/></g>
  <circle r="3" fill="#ccc"/></svg></div>
 <div class="big" id="cdir" style="text-align:center">--</div>
 <div id="cinfo" style="margin:6px 0"></div>
 <div class="muted">Arrow: direction where the signal rises (wedge = uncertainty). White dot: strongest spot so far. Uses only receptions heard straight from the transmitter when there are enough.</div>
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
 <table><thead><tr><th>#</th><th>Place</th><th>Spam</th><th>Direct</th><th>Dir best</th><th>All best</th><th>Min h</th><th>Bot</th><th>Bot dir</th><th>Bot best</th></tr></thead><tbody id="stops"></tbody></table></div>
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
 <div class="muted" style="margin-top:10px">Your own or nearby repeaters (hex hashes, e.g. a1,b2). Copies relayed by them never count as "direct". The board also learns repeaters by itself during its first 10 minutes.</div>
 <div class="row" style="margin-top:6px">Ignore repeaters <input id="ig" placeholder="e.g. a1,b2" style="flex:1"></div>
 <div class="row" style="margin-top:6px">Wi-Fi password <input id="ap" placeholder="8 or more characters" style="flex:1"></div>
 <div style="margin-top:6px"><label><input type="checkbox" id="cp"> Open this page by itself when a phone joins the Wi-Fi</label></div>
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
const $=id=>document.getElementById(id);
function t(e){if(!e||e=="0")return"--";return new Date(Number(e)).toLocaleTimeString()}
async function post(u,b){return fetch(u,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams(b)})}
async function sync(){await post('/api/time',{t:Date.now()})}
async function stop(){const b={label:$('lbl').value||'stop',t:Date.now()};const fx=cPos&&Date.now()-cPos.t<10000?cPos:null;if(fx){b.lat=fx.lat.toFixed(6);b.lon=fx.lon.toFixed(6);auA={lat:fx.lat,lon:fx.lon}}await post('/api/stop',b);$('lbl').value='';load()}
async function save(){if(!confirm('Save settings and restart?'))return;const ap=$('ap').value;if(ap&&ap.length<8){alert('Wi-Fi password needs 8 or more characters');return}
 await post('/api/settings',{freq:$('fq').value,bw:$('bw').value,sf:$('sf').value,cr:$('cr').value,chans:$('ch').value,lens:$('ln').value,bot:$('bt').value,kw:$('kw').value,xkey:$('xk').value,ign:$('ig').value,hs:$('hs').value,cp:$('cp').checked?'1':'0',appass:ap});setTimeout(()=>location.reload(),6000)}
async function clr(){if(!confirm('Delete the whole log on the device? Download it first!'))return;await post('/api/clear',{});load()}
const PRESETS=[['Australia',915.8,250,10,5,2],['Australia (Narrow)',916.575,62.5,7,7,2],['Australia (Mid)',915.075,125,9,5,2],['Australia: SA, WA',923.125,62.5,8,8,2],['Australia: QLD',923.125,62.5,8,5,2],['Brazil',923.125,62.5,8,8,0],['Canada',910.525,62.5,7,5,3],['Costa Rica',910.525,125,11,5,0],['EU/UK (Narrow)',869.618,62.5,8,8,0],['EU/UK (Deprecated)',869.525,250,11,5,0],['Czech Republic (Narrow)',869.432,62.5,7,5,2],['EU 433MHz (Long Range)',433.65,250,11,5,0],['EU 433MHz (Narrow)',433.65,62.5,8,8,0],['Hungary',869.618,62.5,7,5,2],['Netherlands',869.618,62.5,7,5,0],['Netherlands (Limburg)',869.618,62.5,8,8,2],['New Zealand (Narrow)',917.375,62.5,7,5,2],['New Zealand (Gisborne)',917.375,250,11,5,1],['Portugal 433',433.375,62.5,9,6,2],['Portugal 868',869.618,62.5,7,6,2],['Slovakia',869.618,62.5,7,5,2],['Switzerland',869.618,62.5,8,8,0],['Thailand',921.0,62.5,7,5,0],['USA',910.525,62.5,7,5,0],['USA - Southern California',927.875,62.5,7,5,3],['Vietnam (Narrow)',920.25,62.5,8,5,0],['Vietnam (Deprecated)',920.25,250,11,5,0]];
(function(){const sel=$('pre');PRESETS.forEach((p,i)=>{const o=document.createElement('option');o.value=i;o.textContent=p[0]+' · '+p[1]+' MHz SF'+p[3]+' BW'+p[2]+' CR'+p[4];sel.appendChild(o)})})();
function preInfo(){const i=+$('pre').value;$('prei').textContent=i<0?'':('Suggested MeshCore preset (list as in the MeshCore app, Dec 2026).'+(PRESETS[i][5]?' This mesh uses '+PRESETS[i][5]+'-byte path hashes; the tracker reads any size.':''))}
function usePre(){const i=+$('pre').value;if(i>=0){const p=PRESETS[i];$('fq').value=p[1];$('bw').value=String(p[2]);$('sf').value=String(p[3]);$('cr').value=String(p[4])}preInfo()}
function matchPre(){const f=+$('fq').value,b=+$('bw').value,sf=+$('sf').value,cr=+$('cr').value;const i=PRESETS.findIndex(p=>Math.abs(p[1]-f)<0.001&&Math.abs(p[2]-b)<0.01&&p[3]==sf&&p[4]==cr);$('pre').value=String(i);preInfo()}
let first=true;
async function load(){
 try{
 const s=await (await fetch('/api/status')).json();
 cIngest(s);
 $('band').textContent=(s.configured?s.freq+' MHz SF'+s.sf+' BW'+s.bw:'not set up')+' · fw '+s.fw+(s.batMv?' · battery '+s.batPct+'% ('+(s.batMv/1000).toFixed(2)+' V)':'');$('pban').style.display=s.portal?'block':'none';$('setup').style.display=s.configured?'none':'block';
 if(first){if(s.configured)$('fq').value=s.freq;$('bw').value=String(s.bw);$('sf').value=String(s.sf);$('cr').value=String(s.cr);$('ch').value=s.chans;$('ln').value=s.lens;$('bt').value=s.botName;$('kw').value=s.kw;$('ig').value=s.ign;$('hs').value=String(s.hs);$('cp').checked=s.cp;matchPre();$('xk').value=s.xkey;$('xki').textContent=s.xchan?'Extra channel hash: '+s.xchan:(s.xkey?'Key not valid (needs 16 bytes)':'');first=false}
 const st=s.stops[s.stops.length-1];
 $('bn').textContent=s.botName||s.kw?[s.botName,s.kw].filter(x=>x).join(' / '):'none set';$('bcnt').textContent=st.bot;
 $('bbest').textContent=st.bot?st.botBest:'--';$('bsnr').textContent=st.bot?st.botSnr:'--';
 $('blast').textContent=s.botAgo>=0?('Last: "'+s.botLast+'" '+s.botRssi+' dBm, '+s.botSnr+' dB, '+Math.round(s.botAgo/60)+' min ago · total '+s.botTotal):(s.botName||s.kw?'Not heard yet':'Set bot names or keywords in Settings to track a bot');
 $('stopinfo').textContent='Current stop #'+st.id+' "'+st.label+'" since '+t(st.epoch)+(s.timeSrc==2?'':s.timeSrc==1?' (time from the mesh)':' (time not synced)')+(s.learning&&s.configured?' · learning repeaters, direct counts start in '+Math.ceil(s.learning/60)+' min':'');
 $('cnt').textContent=st.first;
 $('best').textContent=st.first?st.best:'--';$('avg').textContent=st.first?st.avg:'--';
 $('snr').textContent=st.first?st.snr:'--';$('mh').textContent=st.first?st.minh:'--';
 $('dcnt').textContent=st.dir;$('dbest').textContent=st.dir?st.dirBest:'--';$('davg').textContent=st.dir?st.dirAvg:'--';
 $('bdir').textContent=st.botDir;$('bdbest').textContent=st.botDir?st.botDirBest:'--';
 const r=s.recent.find(x=>!x.bot);
 const w=r?Math.max(0,Math.min(100,(r.rssi+130)/90*100)):0;$('barv').style.width=w+'%';
 $('last').textContent=r?('Last: '+r.rssi+' dBm, '+r.snr+' dB, '+r.ago+' s ago'):'No spam heard yet';
 const rb=$('rec');rb.innerHTML='';
 for(const x of s.recent){const tr=document.createElement('tr');
  for(const v of [t(x.epoch),x.bot?'BOT':x.ch,x.len,x.rssi,x.snr,x.hops,x.first?(x.direct?'1st direct':'1st relayed'):'#'+x.copies]){const td=document.createElement('td');td.textContent=v;tr.appendChild(td)}
  rb.appendChild(tr)}
 const sb=$('stops');sb.innerHTML='';
 for(const x of s.stops.slice().reverse()){const tr=document.createElement('tr');
  for(const v of [x.id,x.label,x.first,x.dir,x.dir?x.dirBest:'--',x.first?x.best:'--',x.first?x.minh:'--',x.bot,x.botDir,x.bot?x.botBest:'--']){const td=document.createElement('td');td.textContent=v;tr.appendChild(td)}
  sb.appendChild(tr)}
 const hb=$('hops');hb.innerHTML='';
 for(const h of s.hops){const tr=document.createElement('tr');for(const v of [h.h,h.n,(s.hopN?Math.round(h.n*100/s.hopN):0)+'%',h.l]){const td=document.createElement('td');td.textContent=v;tr.appendChild(td)}hb.appendChild(tr)}
 if(!s.hops.length){const tr=document.createElement('tr'),td=document.createElement('td');td.colSpan=4;td.textContent='No spam with a path heard since the board started';tr.appendChild(td);hb.appendChild(tr)}
 $('fs').textContent='Packets '+s.pk+' · CRC errors '+s.crc+' · storage '+s.fs+'% (when the log is full the oldest half is dropped)'+(s.full?' · FULL - download and clear!':'');
 }catch(e){}
}
// ---- compass maths (pure functions) ----
function cXY(P,lat0,lon0){const kx=111320*Math.cos(lat0*Math.PI/180),ky=110540;return P.map(p=>({x:(p.lo-lon0)*kx,y:(p.la-lat0)*ky,r:p.r}))}
function cSolve(P,cur){
 if(P.length<6)return{n:P.length};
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
 if(spread<40||det<=1e-6*Math.max(1,sxx*syy))return out;
 const b=(sxr*syy-syr*sxy)/det,c=(syr*sxx-sxr*sxy)/det; // dB per metre east / north
 const ssr=b*sxr+c*syr;out.r2=srr>0?ssr/srr:0;
 out.slope=Math.hypot(b,c)*100;out.brg=(Math.atan2(b,c)*180/Math.PI+360)%360;
 // uncertainty of the direction, from the regression's standard errors
 const s2=Math.max(0,srr-ssr)/Math.max(1,n-3);const g=Math.hypot(b,c);
 const ux=b/g,uy=c/g; // variance of the gradient across its direction
 const vPerp=s2*(uy*uy*syy+ux*ux*sxx+2*ux*uy*sxy)/det;
 out.err=Math.min(90,Math.atan2(Math.sqrt(vPerp),g)*180/Math.PI*1.5);
 out.q=out.err<=15&&n>=8?'good':out.err<=30?'fair':'weak';
 return out;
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
// ---- compass UI ----
let cPos=null,cHdg=null,cLastSeq=-1,cPts=[],cSw=null,cOn=false,cLast=null,cCrs=null,cCrsT=0;
try{cPts=JSON.parse(localStorage.getItem('pts')||'[]')}catch(e){cPts=[]}
function cEnable(){
 if(!window.isSecureContext||!navigator.geolocation){$('cst').textContent='GPS and compass are blocked on this page.';$('chelp').style.display='block';return}
 navigator.geolocation.watchPosition(p=>{cPos={lat:p.coords.latitude,lon:p.coords.longitude,acc:p.coords.accuracy,spd:p.coords.speed,t:Date.now()};
   if(p.coords.heading!=null&&p.coords.speed>0.8){cCrs=p.coords.heading;cCrsT=Date.now()}
   if(p.coords.heading!=null&&p.coords.speed>2&&!cOri)cHdg=p.coords.heading},
  e=>{$('cst').textContent='GPS: '+e.message},{enableHighAccuracy:true,maximumAge:2000,timeout:20000});
 const start=()=>{window.addEventListener('deviceorientationabsolute',cOnOri,true);window.addEventListener('deviceorientation',cOnOri,true)};
 if(typeof DeviceOrientationEvent!=='undefined'&&DeviceOrientationEvent.requestPermission)DeviceOrientationEvent.requestPermission().then(start).catch(start);else start();
 cOn=true;$('cen').textContent='GPS + compass on';
}
let cOri=false;
function cOnOri(e){let h=null;if(e.webkitCompassHeading!=null)h=e.webkitCompassHeading;else if(e.absolute&&e.alpha!=null)h=360-e.alpha;if(h==null)return;
 const so=(screen.orientation&&screen.orientation.angle)||0;cHdg=(h+so+360)%360;cOri=true}
function cIngest(s){
 let mx=0;for(const x of s.recent)mx=Math.max(mx,x.seq||0);
 if(cLastSeq<0||mx<cLastSeq){cLastSeq=mx;return} // first load or board restarted: don't re-use old readings
 const fix=cPos&&Date.now()-cPos.t<10000&&cPos.acc<60?cPos:null;
 for(const x of s.recent.slice().reverse()){if(x.seq<=cLastSeq)continue;
  if(!x.first)continue;
  if(cSw&&cHdg!=null&&x.direct)cSw.push({h:cHdg,r:x.rssi,b:x.bot?1:0});
  if(fix){cPts.push({la:fix.lat,lo:fix.lon,r:x.rssi,d:x.direct?1:0,b:x.bot?1:0,t:Date.now()});
   post('/api/pos',{seq:x.seq,lat:fix.lat.toFixed(6),lon:fix.lon.toFixed(6),acc:Math.round(fix.acc),hdg:cHdg==null?'':Math.round(cHdg),rssi:x.rssi})}}
 cLastSeq=mx;
 if(cPts.length>800)cPts=cPts.slice(-800);try{localStorage.setItem('pts',JSON.stringify(cPts))}catch(e){}
}
function cSel(){const m=$('cmode').value,now=Date.now(),win=+$('cwin').value*60000;
 let P=cPts.filter(p=>now-p.t<win&&(m=='both'||(m=='bot')==(p.b==1)));const D=P.filter(p=>p.d);return D.length>=6?D:P}
function cDraw(){
 if(!cOn&&!cPts.length)return;
 const P=cSel(),o=cSolve(P,cPos),hd=cHdg;cLast=o;
 const fixTxt=cPos?('GPS ±'+Math.round(cPos.acc)+' m'):'no GPS fix yet';
 $('cst').textContent=fixTxt+' · '+(hd==null?'no compass (map is north-up)':'heading '+Math.round(hd)+'°')+' · '+P.length+' readings';
 const rot=v=>hd==null?v:v-hd;
 const arr=$('carr'),wedge=$('cwedge'),bst=$('cbest');
 if(o.brg!=null){arr.setAttribute('transform','rotate('+rot(o.brg)+')');arr.style.display='';
  arr.setAttribute('fill',o.q=='good'?'#3c3':o.q=='fair'?'#e8710a':'#777');
  const e=Math.max(5,o.err||45),r=50,a1=(rot(o.brg)-e-90)*Math.PI/180,a2=(rot(o.brg)+e-90)*Math.PI/180;
  wedge.setAttribute('d','M0,0 L'+(r*Math.cos(a1)).toFixed(1)+','+(r*Math.sin(a1)).toFixed(1)+' A'+r+','+r+' 0 '+(2*e>180?1:0)+' 1 '+(r*Math.cos(a2)).toFixed(1)+','+(r*Math.sin(a2)).toFixed(1)+' Z');wedge.style.display='';
  $('cdir').textContent=Math.round(o.brg)+'° '+dirName(o.brg)+(o.q=='weak'?' (weak)':'');
 }else{arr.style.display='none';wedge.style.display='none';$('cdir').textContent='--'}
 $('cnorth').setAttribute('transform','rotate('+rot(0)+')');
 if(o.bestBrg!=null&&o.bestDist>25){bst.style.display='';bst.setAttribute('transform','rotate('+rot(o.bestBrg)+')')}else bst.style.display='none';
 let t='';
 if(o.n<6)t='Collecting: '+o.n+' of 6 readings with a GPS fix. Keep moving.';
 else if(o.brg==null)t='Spread out more: readings cover only '+Math.round(o.spread||0)+' m. Move 100–300 m in different directions.';
 else t='Signal rises about '+o.slope.toFixed(1)+' dB per 100 m towards '+Math.round(o.brg)+'° ('+dirName(o.brg)+'), ±'+Math.round(o.err)+'°. '+(o.q=='good'?'Reliable.':o.q=='fair'?'Rough, keep sampling.':'Too noisy to trust yet: move around more, or use the strongest spot.');
 if(o.best&&o.bestDist!=null)t+=' Strongest spot so far ('+Math.round(o.best.v)+' dBm) is '+(o.bestDist<25?'here':Math.round(o.bestDist)+' m away at '+Math.round(o.bestBrg)+'° ('+dirName(o.bestBrg)+')')+'.';
 $('cinfo').textContent=t;
 // map
 const cv=$('cmap'),g=cv.getContext('2d'),W=cv.width;g.fillStyle='#000';g.fillRect(0,0,W,W);
 if(P.length&&o.lat0!=null){const Q=cXY(P,o.lat0,o.lon0),C=o.cur;let m=50;for(const q of Q)m=Math.max(m,Math.abs(q.x),Math.abs(q.y));if(C)m=Math.max(m,Math.abs(C.x),Math.abs(C.y));
  const sc=(W/2-14)/m,X=x=>W/2+x*sc,Y=y=>W/2-y*sc;let lo=1e9,hi=-1e9;for(const q of Q){lo=Math.min(lo,q.r);hi=Math.max(hi,q.r)}
  for(const q of Q){const f=hi>lo?(q.r-lo)/(hi-lo):1;g.fillStyle='hsl('+(240-240*f)+',90%,55%)';g.beginPath();g.arc(X(q.x),Y(q.y),5,0,7);g.fill()}
  if(o.brg!=null){g.strokeStyle='#fff';g.lineWidth=2;const a=o.brg*Math.PI/180;g.beginPath();g.moveTo(W/2,W/2);g.lineTo(W/2+Math.sin(a)*W*0.4,W/2-Math.cos(a)*W*0.4);g.stroke()}
  if(C){g.strokeStyle='#fff';g.lineWidth=2;g.beginPath();g.arc(X(C.x),Y(C.y),7,0,7);g.stroke()}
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
 if(!cSw){if(cHdg==null){$('swi').textContent='No compass reading yet. Turn on GPS + compass first (and wave the phone in a figure 8).';return}
  cSw=[];$('swb').textContent=yg?'Finish Yagi sweep':'Finish turn test';
  if(yg){$('swi').textContent='Yagi sweep: hold the phone so its top points the same way as the antenna, at least 30 cm from it. Point, wait for two new readings, then turn about 30°. Go all the way round.';return}
  $('swi').textContent='Hold the board flat against your chest, antenna up, phone in front of you. Turn a little (about 45°) after each new reading, until you have gone round once (4–6 min).';return}
 if(yg){const y=cSweepY(cSw);cSw=null;$('swb').textContent='Start turn test';
  $('swi').textContent=y.ok?('Yagi sweep: strongest towards '+Math.round(y.brg)+'° ('+dirName(y.brg)+'), '+y.range.toFixed(0)+' dB above the weakest direction'+(y.fb==null?'':', '+y.fb.toFixed(0)+' dB above the opposite side')+'. '+(y.range<6?'That is a small difference, so reflections are strong here: try again from another spot.':'From '+y.n+' readings in '+y.sectors+' of 12 directions.')):
   ('Not enough readings ('+y.n+' readings in '+y.sectors+' directions). Stay longer in each direction and go all the way round.');return}
 const o=cSweep(cSw);cSw=null;$('swb').textContent='Start turn test';
 $('swi').textContent=o.ok?('Turn test: transmitter most likely towards '+Math.round(o.brg)+'° ('+dirName(o.brg)+'). Strongest facing '+o.strong+'°, weakest with your back to '+o.weakOpp+'°, difference '+o.range.toFixed(0)+' dB'+(o.agree?'. Both agree.':'. They disagree, so reflections are strong here: repeat it a bit further on.')):
  ('Not enough readings ('+o.n+' readings in '+o.sectors+' directions). Turn more slowly and try again.');
}
function cClear(){if(!confirm('Delete the GPS readings stored on this phone?'))return;cPts=[];localStorage.removeItem('pts');cDraw()}
// ---- downloads, settings file, firmware update, automatic stops ----
function dl(name,text,type){const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([text],{type}));a.download=name;document.body.appendChild(a);a.click();a.remove()}
function ptsKml(){
 if(!cPts.length){alert('No GPS readings stored on this phone yet');return}
 let lo=1e9,hi=-1e9;for(const p of cPts){lo=Math.min(lo,p.r);hi=Math.max(hi,p.r)}
 const col=['ffff0000','ffffaa00','ff00ffff','ff00aaff','ff0000ff'];
 let k='<?xml version="1.0" encoding="UTF-8"?><kml xmlns="http://www.opengis.net/kml/2.2"><Document><name>MeshSpamTracker readings</name>';
 col.forEach((c,i)=>{k+='<Style id="s'+i+'"><IconStyle><color>'+c+'</color><scale>0.7</scale><Icon><href>http://maps.google.com/mapfiles/kml/shapes/shaded_dot.png</href></Icon></IconStyle><LabelStyle><scale>0.6</scale></LabelStyle></Style>'});
 for(const p of cPts){const i=hi>lo?Math.min(4,Math.floor((p.r-lo)/(hi-lo)*5)):4;
  k+='<Placemark><name>'+p.r+'</name><description>'+(p.b?'bot':'spam')+(p.d?', direct':', relayed')+', '+new Date(p.t).toISOString()+'</description><styleUrl>#s'+i+'</styleUrl><Point><coordinates>'+p.lo+','+p.la+',0</coordinates></Point></Placemark>'}
 dl('meshspamtracker-readings.kml',k+'</Document></kml>','application/vnd.google-earth.kml+xml');
}
function ptsGpx(){
 if(!cPts.length){alert('No GPS readings stored on this phone yet');return}
 let g='<?xml version="1.0" encoding="UTF-8"?><gpx version="1.1" creator="MeshSpamTracker" xmlns="http://www.topografix.com/GPX/1/1"><metadata><name>MeshSpamTracker readings</name></metadata>';
 for(const p of cPts)g+='<wpt lat="'+p.la+'" lon="'+p.lo+'"><time>'+new Date(p.t).toISOString()+'</time><name>'+p.r+'</name><desc>'+(p.b?'bot':'spam')+(p.d?', direct':', relayed')+', '+p.r+' dBm</desc></wpt>';
 g+='<trk><name>Path of the readings</name><trkseg>';
 for(const p of cPts)g+='<trkpt lat="'+p.la+'" lon="'+p.lo+'"><time>'+new Date(p.t).toISOString()+'</time></trkpt>';
 dl('meshspamtracker-readings.gpx',g+'</trkseg></trk></gpx>','application/gpx+xml');
}
const SKEYS={fq:'freq',bw:'bw',sf:'sf',cr:'cr',ch:'chans',ln:'lens',hs:'hashSize',bt:'botNames',kw:'keywords',ig:'ignore'};
function expS(){const o={app:'MeshSpamTracker',v:1};for(const k in SKEYS)o[SKEYS[k]]=$(k).value;dl('meshspamtracker-settings.json',JSON.stringify(o,null,1),'application/json')}
function impS(el){const f=el.files[0];if(!f)return;const r=new FileReader();
 r.onload=()=>{try{const o=JSON.parse(r.result);if(o.app!='MeshSpamTracker')throw 0;for(const k in SKEYS)if(o[SKEYS[k]]!=null)$(k).value=String(o[SKEYS[k]]);matchPre();alert('Settings loaded into the form. Check them, then press Save & restart.')}catch(e){alert('This is not a MeshSpamTracker settings file')}el.value=''};
 r.readAsText(f)}
async function fwUp(){const f=$('fwf').files[0];if(!f){alert('Choose the -update.bin file first');return}
 if(!confirm('Install '+f.name+' and restart?'))return;
 $('fwi').textContent='Uploading, keep this page open...';const fd=new FormData();fd.append('fw',f,f.name);
 try{const r=await fetch('/update',{method:'POST',body:fd});const tx=await r.text();$('fwi').textContent=r.ok?'Installed. Restarting...':'Failed: '+tx;if(r.ok)setTimeout(()=>location.reload(),9000)}
 catch(e){$('fwi').textContent='Upload failed: '+e}}
async function pDone(){await post('/api/portal',{});$('pban').style.display='none'}
let auA=null;
function auSave(){localStorage.setItem('au',$('au').checked?'1':'0');localStorage.setItem('aud',$('aud').value);auA=null;if($('au').checked&&!cOn)cEnable()}
function gDist(a,b){const k=Math.PI/180,x=(b.lon-a.lon)*k*Math.cos((a.lat+b.lat)/2*k),y=(b.lat-a.lat)*k;return Math.hypot(x,y)*6371000}
async function auTick(){
 if(!$('au').checked){$('aui').textContent='';return}
 if(!cOn){$('aui').textContent='needs GPS: see the compass card';return}
 const fix=cPos&&Date.now()-cPos.t<10000&&cPos.acc<40?cPos:null;
 if(!fix){$('aui').textContent='waiting for a good GPS fix';return}
 if(!auA){auA={lat:fix.lat,lon:fix.lon};return}
 const d=gDist(auA,fix);$('aui').textContent=Math.round(d)+' m since the last stop';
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
 post('/api/nav',b).catch(()=>{});
}
let wl=null,pk=false,pkT=null;
async function wlOn(){try{wl=navigator.wakeLock?await navigator.wakeLock.request('screen'):null}catch(e){wl=null}}
document.addEventListener('visibilitychange',()=>{if(pk&&document.visibilityState=='visible')wlOn()});
async function pkOn(){
 if(!cOn)cEnable();
 if(!cOn){alert('GPS is blocked on this page. See the one-time Chrome setup in the compass card.');return}
 pk=true;await wlOn();$('pko').style.display='flex';
 $('pkm').textContent=wl?'The screen stays on. Put the phone in your pocket.':'This phone did not allow keeping the screen on. Set the screen timeout to the longest value in the phone settings.';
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
  j += ",\"botDir\":";
  j += s.botDirect;
  j += ",\"botDirBest\":";
  j += s.botDirect ? s.botRssiMaxDirect : 0;
  j += "}";
  return j;
}

void handleStatus() {
  String j;
  j.reserve(6000);
  j += "{\"fw\":\"" FW_VERSION "\",\"band\":";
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
  j += ",\"cp\":";
  j += portalOn ? "true" : "false";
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
    j += ",\"seq\":";
    j += r.seq;
    j += "}";
  }
  j += "],\"stops\":[";
  int from = curStop > 40 ? curStop - 40 : 0;
  for (int i = from; i <= curStop; i++) {
    if (i > from) j += ',';
    j += jsonStop(i);
  }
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
  nav.lat = server.hasArg("lat") ? server.arg("lat").toFloat() : 0;
  nav.lon = server.hasArg("lon") ? server.arg("lon").toFloat() : 0;
  if (fabsf(nav.lat) > 90 || fabsf(nav.lon) > 180) nav.fix = false;
  navMs = millis();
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
  server.sendHeader("Content-Disposition", String("attachment; filename=stops_") + band.mhz + ".kml");
  server.send(200, "application/vnd.google-earth.kml+xml", "");
  String c = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><kml xmlns=\"http://www.opengis.net/kml/2.2\"><Document><name>MeshSpamTracker stops</name>";
  const char* cols[3] = {"ffffffff", "ff00ffff", "ff0000ff"};  // white: nothing, yellow: relayed only, red: heard directly
  for (int i = 0; i < 3; i++) {
    c += "<Style id=\"s";
    c += i;
    c += "\"><IconStyle><color>";
    c += cols[i];
    c += "</color><Icon><href>http://maps.google.com/mapfiles/kml/shapes/shaded_dot.png</href></Icon></IconStyle></Style>";
  }
  server.sendContent(c);
  for (int i = 0; i <= curStop; i++) {
    Stop& s = stops[i];
    if (s.lat == 0 && s.lon == 0) continue;
    c = "<Placemark><name>#";
    c += i;
    c += ' ';
    c += s.label;
    if (s.spamDirect) { c += " "; c += s.rssiMaxDirect; c += " dBm"; }
    c += "</name><description>spam ";
    c += s.spamFirst;
    c += ", direct ";
    c += s.spamDirect;
    if (s.spamDirect) { c += " (best "; c += s.rssiMaxDirect; c += " dBm)"; }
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
  server.sendHeader("Content-Disposition", String("attachment; filename=stops_") + band.mhz + ".gpx");
  server.send(200, "application/gpx+xml", "");
  server.sendContent("<?xml version=\"1.0\" encoding=\"UTF-8\"?><gpx version=\"1.1\" creator=\"MeshSpamTracker\" xmlns=\"http://www.topografix.com/GPX/1/1\"><metadata><name>MeshSpamTracker stops</name></metadata>");
  for (int i = 0; i <= curStop; i++) {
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
    if (s.spamDirect) { c += " "; c += s.rssiMaxDirect; c += " dBm"; }
    c += "</name><desc>spam ";
    c += s.spamFirst;
    c += ", direct ";
    c += s.spamDirect;
    if (s.spamDirect) { c += " (best "; c += s.rssiMaxDirect; c += " dBm)"; }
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

// Firmware update from the phone page (the app image only, not the full USB image)
String otaErr;
bool otaStarted = false;
void handleUpdateUpload() {
  HTTPUpload& u = server.upload();
  if (u.status == UPLOAD_FILE_START) {
    otaErr = "";
    otaStarted = false;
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
  String c = "stop,label,start_epoch_ms,spam_first,spam_all,best_rssi,avg_rssi,best_snr,min_hops,bot_first,bot_best_rssi,bot_best_snr,spam_direct,direct_best_rssi,direct_avg_rssi,direct_best_snr,bot_direct,bot_direct_best_rssi\n";
  for (int i = 0; i <= curStop; i++) {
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
    c += '\n';
  }
  server.sendHeader("Content-Disposition", String("attachment; filename=stops_") + band.mhz + ".csv");
  server.send(200, "text/csv", c);
}

void handleLog() {
  if (logFile) logFile.flush();
  File fo = LittleFS.open(LOG_OLD_PATH, "r");
  File f = LittleFS.open(LOG_PATH, "r");
  if (!f && !fo) {
    server.send(404, "text/plain", "no log");
    return;
  }
  server.setContentLength((fo ? fo.size() : 0) + (f ? f.size() : 0));
  server.sendHeader("Content-Disposition", String("attachment; filename=meshspamtracker_") + band.mhz + ".csv");
  server.send(200, "text/csv", "");
  static char cb[1460];
  for (File* x : {&fo, &f}) {
    if (!*x) continue;
    int n;
    while ((n = x->read((uint8_t*)cb, sizeof(cb))) > 0) server.sendContent(cb, n);
    x->close();
  }
}

void handleClear() {
  if (logFile) logFile.close();
  LittleFS.remove(LOG_PATH);
  LittleFS.remove(LOG_OLD_PATH);
  openLog();
  spaceOk();
  memset(hopSpam, 0, sizeof(hopSpam));
  memset(hopSpamLast, 0, sizeof(hopSpamLast));
  hopPkts = 0;
  dirCount = 0;
  dirBest = -200;
  lastDirMs = 0;
  curStop = 0;
  initStop(stops[0], "start", nowEpochMs());
  saveStops();
  server.send(200, "text/plain", "ok");
}

void handleSettings() {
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
  if (server.hasArg("cp")) prefs.putInt("cp", server.arg("cp") == "1" ? 1 : 0);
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
  digitalWrite(VEXT_CTRL, LOW);  // power the OLED
  delay(50);
  oled.begin();
  oled.clearBuffer();
  oled.setFont(u8g2_font_6x10_tf);
  oled.drawStr(0, 12, FW_NAME " " FW_VERSION);
  oled.drawStr(0, 26, "starting...");
  oled.sendBuffer();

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
  openLog();
  spaceOk();
  readBattery();

  memset(legitCount, 0, sizeof(legitCount));
  memset(legitSeenIdx, 0xFF, sizeof(legitSeenIdx));
  memset(stops, 0, sizeof(stops));
  bool resumed = loadStops();
  if (!resumed) {
    curStop = 0;
    initStop(stops[0], "start", 0);
  }
  logLine(String("# BOOT,fw ") + FW_VERSION + "," + band.mhz + "," + millis() + "\n");
  if (resumed) logLine(String("# RESUME,") + curStop + "\n");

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

  uint64_t mac = ESP.getEfuseMac();
  char sfx[6];
  snprintf(sfx, sizeof(sfx), "%04X", (unsigned)((mac >> 32) & 0xFFFF));
  String ssid = String("MeshSpamTracker-") + sfx;
  WiFi.mode(WIFI_AP);
  WiFi.softAP(ssid.c_str(), apPass.c_str());
  if (portalOn) dns.start(53, "*", WiFi.softAPIP());

  server.on("/", []() { server.send_P(200, "text/html", PAGE); });
  server.on("/api/status", handleStatus);
  server.on("/api/time", HTTP_POST, handleTime);
  server.on("/api/stop", HTTP_POST, handleStop);
  server.on("/api/pos", HTTP_POST, handlePos);
  server.on("/api/nav", HTTP_POST, handleNav);
  server.on("/api/settings", HTTP_POST, handleSettings);
  server.on("/api/clear", HTTP_POST, handleClear);
  server.on("/log.csv", handleLog);
  server.on("/stops.csv", handleStopsCsv);
  server.on("/stops.kml", handleStopsKml);
  server.on("/stops.gpx", handleStopsGpx);
  server.on("/api/portal", HTTP_POST, []() {
    portalDone = true;
    server.send(200, "text/plain", "ok");
  });
  for (const char* u : {"/generate_204", "/gen_204", "/hotspot-detect.html", "/connecttest.txt", "/ncsi.txt", "/success.txt", "/canonical.html"})
    server.on(u, handlePortalCheck);
  server.on("/update", HTTP_POST, handleUpdateDone, handleUpdateUpload);
  server.onNotFound([]() {  // captive-portal style: send everything to the page
    server.sendHeader("Location", "http://192.168.4.1/");
    server.send(302, "text/plain", "");
  });
  server.begin();
  drawOled();
}

uint8_t rxBuf[256];
uint32_t lastDraw = 0;
uint32_t btnDownAt = 0;
bool btnWas = false;
bool btnFired = false;

void loop() {
  server.handleClient();
  if (portalOn) dns.processNextRequest();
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
      if (st == RADIOLIB_ERR_NONE) {
        handlePacket(rxBuf, len, rssi, snr);
      } else if (st == RADIOLIB_ERR_CRC_MISMATCH) {
        pktCrc++;
      }
    }
    radio.startReceive();
  }

  // PRG button: short press = next screen, hold 1 s = new stop
  bool down = digitalRead(BTN_PIN) == LOW;
  if (down && !btnWas) {
    btnDownAt = millis();
    btnFired = false;
  }
  if (down && !btnFired && millis() - btnDownAt > 1000) {
    btnFired = true;
    bool gp = navFresh() && nav.fix;
    newStop(String("button ") + (curStop + 1), 0, gp ? nav.lat : 0, gp ? nav.lon : 0);
    snprintf(flashMsg, sizeof(flashMsg), "NEW STOP %d", curStop);
    flashUntil = millis() + 1500;
    lastDraw = 0;
  }
  if (!down && btnWas && !btnFired && millis() - btnDownAt > 40) {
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
