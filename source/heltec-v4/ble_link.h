// Bluetooth for the Heltec V3 and V4: the page at https://meshspamtracker.org/v3/ asks for the same addresses
// as the board's own Wi-Fi page, and the same handlers answer. "server" below is a thin front: it hands each
// answer either to the Wi-Fi web server or to the phone connected by Bluetooth.
//
// Asking:    one line, "<number> <address>?<form fields>\n". Empty lines are ignored.
// Answering: packets of [count][kind][data]. count goes up by one per packet, so a lost or doubled packet is
//            noticed. kind 1 = first packet, "<number> <code> <type>\n<file name>", 2 = data, 3 = end, "<bytes>".
//
// Pairing: a phone or computer has to type the six digits shown on the board's screen, once. Without that it can
// neither read nor send anything. Every pairing gets new random digits; a paired phone reconnects without them.
#pragma once
#include <vector>
#include <NimBLEDevice.h>
#include <freertos/stream_buffer.h>

void radioPoll();  // keeps receiving LoRa while a long answer is on its way

#define NUS_SERVICE "6e400001-b5a3-f393-e0a9-e50e24dcca9e"
#define NUS_WRITE "6e400002-b5a3-f393-e0a9-e50e24dcca9e"
#define NUS_NOTIFY "6e400003-b5a3-f393-e0a9-e50e24dcca9e"
#define BLE_LINE_MAX 3000

struct BleLink {
  bool ok = false, on = false;
  bool paused = false;             // silent while something big goes over the Wi-Fi
  bool wifiUser = false;           // somebody has joined the board's Wi-Fi
  char name[12] = "";
  // The callbacks run in the Bluetooth task, so they only leave notes here; tick() acts on them.
  volatile bool conn = false, secure = false, lineLost = false;
  volatile uint16_t handle = 0xFFFF;
  volatile uint32_t connNo = 0;    // counts connections, so old input is never mixed with new
  volatile uint32_t code = 0;
  volatile bool pairNew = false;
  volatile uint8_t pairDone = 0;   // 1 = paired, 2 = failed
  volatile int encStatus = 0;      // not 0 = the phone refused after the code, although the link is encrypted
  volatile bool keyBad = false;    // paired without the code: its key must go
  ble_addr_t keyPeer;
  uint32_t pairAt = 0;             // code on the screen since (0 = none)
  uint32_t connAt = 0;
  uint32_t seenConn = 0;
  uint32_t tuneAt = 0;
  uint32_t wifiAt = 0;
  StreamBufferHandle_t in = nullptr;
  NimBLEServer* srv = nullptr;
  NimBLECharacteristic* tx = nullptr;
  String line;
  uint8_t cnt = 0;
  uint32_t memBefore = 0;
  volatile bool oldKey = false;    // the phone came with a key this board no longer has
  uint32_t oldAt = 0;              // the screen says so since (0 = no)
  // What happened, for the log. Written in the Bluetooth task, read in the main loop.
  struct Step { uint32_t ms; const char* what; int v; };
  Step steps[16];
  volatile uint8_t stepIn = 0, stepOut = 0;
  void step(const char* what, int v) {
    uint8_t n = (stepIn + 1) % 16;
    if (n == stepOut) return;
    steps[stepIn] = {(uint32_t)millis(), what, v};
    stepIn = n;
  }
  bool nextStep(Step& s) {
    if (stepOut == stepIn) return false;
    s = steps[stepOut];
    stepOut = (stepOut + 1) % 16;
    return true;
  }
  int keys(int type) { int n = 0; return ok && ble_store_util_count(type, &n) == 0 ? n : -1; }

  void begin(const char* n, bool start);
  void set(bool want);
  void pause(bool p);
  void advert();
  bool forget();                   // false = a key is still there
  bool tick();                     // true = the screen has something new to show
  const char* flash = nullptr;     // text for the screen, set by tick()
  bool readLine(String& out);
  bool put(const uint8_t* p, size_t n);
  bool packet(uint8_t kind, const uint8_t* p, size_t n);
  void drop() { if (conn && srv) srv->disconnect(handle); }
};
BleLink ble;

struct BleServerCb : public NimBLEServerCallbacks {
  void onConnect(NimBLEServer*, ble_gap_conn_desc* d) override {
    ble.secure = false;
    ble.handle = d->conn_handle;
    ble.connNo++;
    ble.conn = true;
  }
  void onDisconnect(NimBLEServer*, ble_gap_conn_desc*) override {
    ble.conn = false;
    ble.secure = false;
  }
  uint32_t onPassKeyRequest() override {
    uint32_t c = esp_random() % 1000000UL;
    ble.step("code", 0);
    ble.code = c;
    ble.pairNew = true;
    return c;
  }
  bool onConfirmPIN(uint32_t) override { return false; }  // comparing numbers is never offered, so never confirm one
  void onAuthenticationComplete(ble_gap_conn_desc* d) override {
    bool typed = d->sec_state.encrypted && d->sec_state.authenticated;  // encrypted, and the code was typed
    bool good = typed && ble.encStatus == 0;
    if (!typed && d->sec_state.encrypted && d->sec_state.bonded) {
      ble.keyPeer = d->peer_id_addr;
      ble.keyBad = true;
    }
    ble.secure = good;
    ble.pairDone = good ? 1 : 2;
  }
};
struct BleWriteCb : public NimBLECharacteristicCallbacks {
  void onWrite(NimBLECharacteristic* c) override {
    NimBLEAttValue v = c->getValue();
    if (!ble.secure || !ble.in) return;
    if (xStreamBufferSpacesAvailable(ble.in) < v.length()) { ble.lineLost = true; return; }
    xStreamBufferSend(ble.in, v.data(), v.length(), 0);
  }
};

// All looks at the stored keys pass here.
// - A write without encryption is refused either with "encrypt first" (this board has a key for the phone) or with
//   "pair first". Chrome on Windows gives up on the first one ("Not paired") when the computer has lost its key, and
//   asks for a new code on the second. So the board always says "pair first": a phone that still has its key
//   encrypts after that answer too. Only that answer depends on the flag cleared here.
// - A phone that wants to encrypt with a key this board does not have (any more) is stuck until the board is removed
//   in the phone's Bluetooth settings. The stack tells nobody, so the screen has to.
ble_store_read_fn* bleStoreRead = nullptr;
int bleReadKey(int type, const union ble_store_key* key, union ble_store_value* val) {
  int rc = bleStoreRead(type, key, val);
  if (type == BLE_STORE_OBJ_TYPE_PEER_SEC && rc == 0) val->sec.ltk_present = 0;
  if (type == BLE_STORE_OBJ_TYPE_OUR_SEC && rc == BLE_HS_ENOENT && key->sec.ediv_rand_present) {
    ble.oldKey = true;
    ble.step("old key", 0);
  }
  return rc;
}
int bleGapEvent(ble_gap_event* e, void*) {
  if (e->type == BLE_GAP_EVENT_CONNECT) ble.step("connected", e->connect.status);
  if (e->type == BLE_GAP_EVENT_ENC_CHANGE) {  // comes before onAuthenticationComplete
    ble.encStatus = e->enc_change.status;
    ble.step(ble.encStatus ? "refused" : "encrypted", ble.encStatus);
  }
  if (e->type == BLE_GAP_EVENT_DISCONNECT) ble.step("ended", e->disconnect.reason);
  return 0;
}

void BleLink::begin(const char* n, bool start) {
  strlcpy(name, n, sizeof(name));
  // Without enough memory the Bluetooth stack restarts the board; better to go on with the Wi-Fi alone.
  memBefore = ESP.getFreeHeap();
  if (memBefore < 65000) return;
  in = xStreamBufferCreate(BLE_LINE_MAX + 100, 1);
  if (!in) return;
  NimBLEDevice::init(name);
  bleStoreRead = ble_hs_cfg.store_read_cb;
  ble_hs_cfg.store_read_cb = bleReadKey;
  NimBLEDevice::setCustomGapHandler(bleGapEvent);
  NimBLEDevice::setPower(ESP_PWR_LVL_P3);
  NimBLEDevice::setMTU(247);
  NimBLEDevice::setSecurityAuth(true, true, true);
  // Every board with this library would give the phone the same identity key. Windows takes two such boards for one
  // and refuses the second right after its code was typed. A board that never hides its address needs no such key.
  NimBLEDevice::setSecurityInitKey(BLE_SM_PAIR_KEY_DIST_ENC);
  NimBLEDevice::setSecurityIOCap(BLE_HS_IO_DISPLAY_ONLY);  // a screen, no keys: the phone types the code
  srv = NimBLEDevice::createServer();
  srv->setCallbacks(new BleServerCb(), false);
  srv->advertiseOnDisconnect(false);
  NimBLEService* s = srv->createService(NUS_SERVICE);
  NimBLECharacteristic* rx = s->createCharacteristic(NUS_WRITE, NIMBLE_PROPERTY::WRITE | NIMBLE_PROPERTY::WRITE_NR | NIMBLE_PROPERTY::WRITE_ENC | NIMBLE_PROPERTY::WRITE_AUTHEN);
  rx->setCallbacks(new BleWriteCb());
  tx = s->createCharacteristic(NUS_NOTIFY, NIMBLE_PROPERTY::NOTIFY | NIMBLE_PROPERTY::READ_ENC | NIMBLE_PROPERTY::READ_AUTHEN);
  s->start();
  NimBLEAdvertising* a = NimBLEDevice::getAdvertising();
  a->addServiceUUID(NUS_SERVICE);
  a->setScanResponse(true);
  ok = true;
  set(start);
}

void BleLink::set(bool want) {
  if (!ok || want == on) return;
  on = want;
  if (want) advert();
  else {
    NimBLEDevice::stopAdvertising();
    drop();
  }
}

// Calls out every 100 to 200 ms so that a phone finds the board quickly, or every 500 to 1000 ms while somebody
// uses the Wi-Fi: both share one antenna.
void BleLink::advert() {
  if (!ok || !on || conn || paused) return;
  NimBLEAdvertising* a = NimBLEDevice::getAdvertising();
  if (a->isAdvertising()) NimBLEDevice::stopAdvertising();
  a->setMinInterval(wifiUser ? 800 : 160);
  a->setMaxInterval(wifiUser ? 1600 : 320);
  NimBLEDevice::startAdvertising();
}

// Wi-Fi and Bluetooth take turns on the one antenna, and the Wi-Fi then stalls or loses the connection. So
// Bluetooth is silent while a log or a new firmware goes over the Wi-Fi. The phone page reconnects by itself.
void BleLink::pause(bool p) {
  if (!ok || p == paused) return;
  paused = p;
  if (!on) return;
  if (!p) { advert(); return; }
  NimBLEDevice::stopAdvertising();
  if (conn) {
    drop();
    for (int i = 0; i < 50 && conn; i++) delay(10);
  }
}

// Every phone and computer has to type a new code after this. The settings are kept in another place and stay.
bool BleLink::forget() {
  if (!ok) return false;
  if (conn) {
    drop();
    for (int i = 0; i < 40 && conn; i++) delay(10);
  }
  // The stack stops at the first key it cannot delete and tells nobody, so look at what is left.
  for (int i = 0; i < 3; i++) {
    NimBLEDevice::deleteAllBonds();
    if (keys(BLE_STORE_OBJ_TYPE_OUR_SEC) == 0 && keys(BLE_STORE_OBJ_TYPE_PEER_SEC) == 0) return true;
    delay(50);
  }
  return false;
}

bool BleLink::tick() {
  flash = nullptr;
  if (!ok) return false;
  bool draw = false;
  uint32_t now = millis();
  if (seenConn != connNo) {  // a new phone: throw away what the last one left half said
    seenConn = connNo;
    connAt = now;
    tuneAt = now + 800;
    line = "";
    draw = true;
  }
  static bool was = false;
  if (was && !conn) { draw = true; line = ""; xStreamBufferReset(in); }
  was = conn;
  if (now - wifiAt > 1000) {
    wifiAt = now;
    bool w = WiFi.softAPgetStationNum() > 0;
    if (w != wifiUser) { wifiUser = w; advert(); }
  }
  if (on && !conn && !paused && !NimBLEDevice::getAdvertising()->isAdvertising()) advert();
  if (keyBad) {
    keyBad = false;
    NimBLEDevice::deleteBond(NimBLEAddress(keyPeer));
  }
  if (pairNew) {
    pairNew = false;
    oldKey = false;
    oldAt = 0;
    pairAt = now | 1;
    draw = true;
  }
  if (pairDone) {
    uint8_t d = pairDone;
    pairDone = 0;
    if (d == 2) drop();
    if (pairAt || d == 2) flash = d == 1 ? tr("PHONE OK") : tr("PAIR FAILED");
    pairAt = 0;
    draw = true;
  }
  if (pairAt && (!conn || (int32_t)(now - pairAt) > 40000)) {
    pairAt = 0;
    draw = true;
  }
  // Some phones ask for a new code by themselves after an old key, so wait for the end of the connection, or 5 s.
  if (oldKey && (!conn || secure || now - connAt > 5000UL)) {
    oldKey = false;
    if (!secure) { oldAt = now | 1; draw = true; }
  }
  if (oldAt && (secure || (int32_t)(now - oldAt) > 30000)) {
    oldAt = 0;
    draw = true;
  }
  // a stranger without the code must not keep the only connection busy
  if (conn && !pairAt && !secure && now - connAt > 60000UL) {
    connAt = now;
    drop();
  }
  // Shortly after a phone connects, ask it for a faster link. It may refuse; the link then stays as it was.
  if (conn && tuneAt && (int32_t)(now - tuneAt) >= 0) {
    tuneAt = 0;
    srv->setDataLen(handle, 251);
    srv->updateConnParams(handle, 12, 24, 0, 400);  // 15 to 30 ms
  }
  return draw;
}

bool BleLink::readLine(String& out) {
  if (!ok || !secure) return false;
  char c;
  if (lineLost) {
    // emptied from this side: a reset would collide with a phone that is writing at this moment
    lineLost = false;
    line = "";
    while (xStreamBufferReceive(in, &c, 1, 0) == 1) {}
    return false;
  }
  while (xStreamBufferReceive(in, &c, 1, 0) == 1) {
    if (c == '\r') continue;
    if (c != '\n') {
      if (line.length() < BLE_LINE_MAX) line += c;
      continue;
    }
    if (!line.length()) continue;
    out = line;
    line = "";
    return true;
  }
  return false;
}

// Hands one packet to the Bluetooth stack. Its buffers are few, so this waits for free ones (and always leaves
// some for incoming data) instead of losing the packet. The LoRa radio is served meanwhile.
bool BleLink::put(const uint8_t* p, size_t n) {
  uint32_t t0 = millis(), no = connNo;
  while (conn && secure && connNo == no) {
    if (os_msys_num_free() > 4) {
      os_mbuf* om = ble_hs_mbuf_from_flat(p, n);
      if (om) {
        int rc = ble_gattc_notify_custom(handle, tx->getHandle(), om);
        if (rc == 0) return true;
        if (rc != BLE_HS_ENOMEM && rc != BLE_HS_EBUSY && rc != BLE_HS_EAGAIN) return false;
      }
    }
    if (millis() - t0 > 6000UL) { drop(); return false; }  // stuck: a new connection starts clean
    radioPoll();
    delay(2);
  }
  return false;
}

bool BleLink::packet(uint8_t kind, const uint8_t* p, size_t n) {
  uint8_t b[256];
  b[0] = cnt++;
  b[1] = kind;
  memcpy(b + 2, p, n);
  return put(b, n + 2);
}

// ---------------- One front for Wi-Fi and Bluetooth ----------------
struct Web {
  WebServer http;
  typedef std::function<void()> Fn;
  std::vector<std::pair<const char*, Fn>> routes;  // what Bluetooth may ask for
  bool viaBle = false;
  Web(int port) : http(port) {}

  // Wi-Fi only: the page itself, its languages, the sign-in checks and the firmware update
  void on(const char* p, Fn f) { http.on(p, f); }
  void on(const char* p, HTTPMethod m, Fn f) { http.on(p, m, f); }
  void on(const char* p, HTTPMethod m, Fn f, Fn up) { http.on(p, m, f, up); }
  // both ways
  void both(const char* p, Fn f) { http.on(p, f); routes.push_back({p, f}); }
  void both(const char* p, HTTPMethod m, Fn f) { http.on(p, m, f); routes.push_back({p, f}); }
  void bleOnly(const char* p, Fn f) { routes.push_back({p, f}); }
  void onNotFound(Fn f) { http.onNotFound(f); }
  void begin() { http.begin(); }
  void handleClient() { http.handleClient(); }
  HTTPUpload& upload() { return http.upload(); }

  std::vector<std::pair<String, String>> args;
  String path, no, file;
  long left = -1;       // bytes still to come, -1 = not told, -2 = until an empty piece
  uint32_t sent = 0;
  bool good = true, begun = false, ended = false;
  uint8_t buf[250];
  size_t bufN = 0;

  String uri() { return viaBle ? path : http.uri(); }
  bool hasArg(const String& k) {
    if (!viaBle) return http.hasArg(k);
    for (auto& a : args) if (a.first == k) return true;
    return false;
  }
  String arg(const String& k) {
    if (!viaBle) return http.arg(k);
    for (auto& a : args) if (a.first == k) return a.second;
    return String();
  }
  void sendHeader(const String& k, const String& v) {
    if (!viaBle) { http.sendHeader(k, v); return; }
    int i = v.indexOf("filename=");
    if (i >= 0) file = v.substring(i + 9);
  }
  void setContentLength(size_t n) {
    if (!viaBle) { http.setContentLength(n); return; }
    left = n == CONTENT_LENGTH_UNKNOWN ? -2 : (long)n;
  }
  void send(int code, const char* type, const String& body = String()) {
    if (!viaBle) { http.send(code, type, body); return; }
    start(code, type);
    data((const uint8_t*)body.c_str(), body.length());
    if (left == -1) end();
  }
  void send_P(int code, const char* type, const char* body) {
    if (!viaBle) { http.send_P(code, type, body); return; }
    start(code, type);
    data((const uint8_t*)body, strlen_P(body));
    end();
  }
  void sendContent(const String& s) {
    if (!viaBle) { http.sendContent(s); return; }
    if (s.length()) data((const uint8_t*)s.c_str(), s.length());
    else end();
  }
  void sendContent(const char* p, size_t n) {
    if (!viaBle) { http.sendContent(p, n); return; }
    data((const uint8_t*)p, n);
  }

  size_t room() {
    int m = (int)ble_att_mtu(ble.handle) - 3 - 2;
    return constrain(m, 18, (int)sizeof(buf));
  }
  void start(int code, const char* type) {
    if (begun) return;
    begun = true;
    String h = no + " " + code + " " + type + "\n" + file;
    ble.cnt = 0;
    // on a short link (first moments of a connection) the first packet is split; the page joins kind 1 packets
    for (size_t i = 0; good && i < h.length(); i += room()) good = ble.packet(1, (const uint8_t*)h.c_str() + i, min(room(), (size_t)(h.length() - i)));
  }
  void data(const uint8_t* p, size_t n) {
    while (n && good) {
      size_t r = room();
      if (bufN >= r) { flush(); continue; }
      size_t k = min(n, r - bufN);
      memcpy(buf + bufN, p, k);
      bufN += k; p += k; n -= k; sent += k;
      if (bufN >= r) flush();
    }
  }
  void flush() {
    if (bufN && good) good = ble.packet(2, buf, bufN);
    bufN = 0;
  }
  void end() {
    if (ended) return;
    ended = true;
    flush();
    char t[12];
    int n = snprintf(t, sizeof(t), "%lu", (unsigned long)sent);
    if (good) good = ble.packet(3, (const uint8_t*)t, n);
  }

  static String decode(const String& s) {
    String o;
    o.reserve(s.length());
    for (size_t i = 0; i < s.length(); i++) {
      if (s[i] == '+') o += ' ';
      else if (s[i] == '%' && i + 2 < s.length() && isxdigit((unsigned char)s[i + 1]) && isxdigit((unsigned char)s[i + 2])) {
        char h[3] = {s[i + 1], s[i + 2], 0};
        char c = (char)strtol(h, nullptr, 16);
        if (c) o += c;
        i += 2;
      } else o += s[i];
    }
    return o;
  }

  // One question from the phone: "<number> <address>?<form fields>"
  void bleHandle(const String& q) {
    int sp = q.indexOf(' ');
    if (sp < 1 || sp > 8) return;
    no = q.substring(0, sp);
    int qm = q.indexOf('?', sp);
    path = qm < 0 ? q.substring(sp + 1) : q.substring(sp + 1, qm);
    args.clear();
    if (qm >= 0) {
      int a = qm + 1;
      while (a < (int)q.length()) {
        int e = q.indexOf('&', a);
        if (e < 0) e = q.length();
        int eq = q.indexOf('=', a);
        if (eq < 0 || eq > e) eq = e;
        if (e > a) args.push_back({decode(q.substring(a, eq)), eq < e ? decode(q.substring(eq + 1, e)) : String()});
        a = e + 1;
      }
    }
    file = "";
    left = -1;
    sent = 0;
    bufN = 0;
    good = true;
    begun = ended = false;
    viaBle = true;
    bool found = false;
    for (auto& r : routes)
      if (path == r.first) { found = true; r.second(); break; }
    if (!found) send(404, "text/plain", "unknown");
    if (begun) end();
    viaBle = false;
    args.clear();
  }
  void bleTick() {
    String q;
    if (ble.readLine(q)) bleHandle(q);
  }
};
