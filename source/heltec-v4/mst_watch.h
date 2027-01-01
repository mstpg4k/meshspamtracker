// MeshSpamTracker: two small watchers shared by all boards. No board code in here, so the same file
// is compiled into the host tests.
//
// AntWatch   notices when reception collapses (antenna loose or unplugged).
// FloodWatch notices a flood of group messages that nobody has set up for tracking yet, and
//            proposes it. It never starts tracking by itself: the user confirms on the setup page.
#pragma once
#include <stdint.h>
#include <string.h>

namespace mst {

// ---------------- antenna ----------------
// Two signs:
//  drop:    the level of a 3-minute period is 45 dB or more below that of the period before (at least
//           3 packets in each). Moving away from a repeater rarely does that so fast; a connector
//           coming off does. The level is that of the second strongest packet, so one message from
//           somebody walking past does not set it. Tracked messages do not count: close to a sender
//           they are far stronger than everything else, and it pauses for minutes. But one that comes in
//           about as strong as the level before shows that the antenna is fine: a repeater close by may
//           have passed on nothing else for a while.
//  (silence counts every packet)
//  silence: nothing received for 10 minutes after a steady half hour (30 packets or more).
// The warning ends when the level comes back, when packets arrive again, after 15 minutes, or when
// the user presses the button (ack).
#define MST_ANT_DROP_DB 45
#define MST_ANT_BUCKET_MS 180000UL
#define MST_ANT_MIN_PK 3
#define MST_ANT_SILENT_MS 600000UL
#define MST_ANT_STEADY_PK 30
#define MST_ANT_HOLD_MS 900000UL
struct AntWatch {
  uint8_t state = 0;  // 0 fine, 1 drop, 2 silence
  int16_t before = 0, after = 0;
  uint32_t since = 0;
  bool changed = false;  // set on every change of state, cleared by the caller

  uint32_t curMin = 0;
  uint16_t curN = 0, prevN = 0;
  int16_t curMax = -32768, prevMax = -32768;  // the second strongest of the period
  int16_t curTop = -32768;
  int16_t curTr = -32768, prevTr = -32768;  // the strongest tracked message
  uint32_t prevMin = 0;
  uint32_t lastPk = 0;
  bool any = false;
  uint16_t bin[6] = {0, 0, 0, 0, 0, 0};  // packets per 5 minutes, the last half hour
  uint32_t binAt = 0;

  void set(uint8_t s, uint32_t ms) {
    if (s == state) return;
    state = s;
    since = ms;
    changed = true;
  }
  // A tracked message near the level ref, and not itself much weaker than the tracked ones before.
  bool proof(int16_t ref) const {
    return curTr > -32768 && curTr >= ref - MST_ANT_DROP_DB / 2 && (prevTr == -32768 || curTr >= prevTr - MST_ANT_DROP_DB / 2);
  }
  void roll(uint32_t ms) {
    uint32_t m = ms / MST_ANT_BUCKET_MS;
    if (m == curMin) return;
    bool low = prevN >= MST_ANT_MIN_PK && curMin - prevMin <= 2 && curMax <= prevMax - MST_ANT_DROP_DB;
    if (state == 1 && proof(before)) set(0, ms);
    else if (state == 0 && low && proof(prevMax)) prevMin = curMin;  // nothing wrong, the reference stays
    else if (curN >= MST_ANT_MIN_PK) {
      if (state == 0 && prevN >= MST_ANT_MIN_PK && curMin - prevMin <= 2 && curMax <= prevMax - MST_ANT_DROP_DB) {
        before = prevMax;
        after = curMax;
        set(1, ms);
      } else if (state == 1 && curMax >= before - MST_ANT_DROP_DB / 2) set(0, ms);
      if (state != 1) {  // while the warning is on, the level before the drop stays the reference
        prevN = curN;
        prevMax = curMax;
        prevMin = curMin;
      }
    }
    if (state != 1 && curTr > -32768) prevTr = curTr;
    curMin = m;
    curN = 0;
    curTr = -32768;
    curMax = curTop = -32768;
    uint32_t b = ms / 300000UL;
    while (binAt < b) {
      binAt++;
      bin[binAt % 6] = 0;
      if (b - binAt > 6) binAt = b - 6;
    }
  }
  void note(uint32_t ms, int16_t rssi, bool tracked) {
    roll(ms);
    if (!tracked) {
      curN++;
      if (rssi > curTop) {
        curMax = curTop;
        curTop = rssi;
      } else if (rssi > curMax) curMax = rssi;
    } else if (rssi > curTr) curTr = rssi;
    bin[(ms / 300000UL) % 6]++;
    lastPk = ms;
    any = true;
    if (state == 2) set(0, ms);
  }
  void tick(uint32_t ms) {
    roll(ms);
    if (state == 0 && any && ms - lastPk > MST_ANT_SILENT_MS) {
      unsigned n = 0;
      for (int i = 0; i < 6; i++) n += bin[i];
      if (n >= MST_ANT_STEADY_PK) {
        before = prevMax;
        after = 0;
        set(2, ms);
      }
      any = false;  // judged once per silence
    }
    if (state == 1 && ms - since > MST_ANT_HOLD_MS) {
      prevN = 0;  // the new level is the reference from here on
      set(0, ms);
    }
  }
  void ack(uint32_t ms) {
    if (!state) return;
    prevN = 0;
    set(0, ms);
  }
};

// ---------------- flood ----------------
// A flood is many different group messages with one ciphertext length (on one channel or spread over
// several), where almost every message starts its path with a different first hop AND that start is
// made up. Many people writing at the same time (holiday greetings) also give many different first
// hops, but those are real repeaters that other traffic uses too. A made-up start is one that the
// rest of the traffic does not know:
//  1-byte ids: neither the step from hop 1 to hop 2 nor the one from hop 2 to hop 3 has been seen in
//              two other messages. One byte alone says nothing, on a big mesh every value belongs to
//              some repeater.
//  2 or 3 bytes: neither hop 1 nor hop 2 has been seen in another message.
// Two places are checked because the first repeater of a real message can be far away and new here,
// while the next one is usually known. A path too short for that is not counted as made up.
// A single ordinary message of the same length on another channel is not part of the flood. So a
// channel is listed only after two messages with a made-up start; they may be 20 minutes apart,
// because slow spam spread over several channels brings each one only about one message in 8 minutes.
// The pattern also has to hold for MST_FL_HOLD_MS without a break. note() gets the path of every new
// packet, feed() then the first copy of every group message that has a path.
#define MST_FL_SLOTS 8
#define MST_FL_RING 24
#define MST_FL_WIN_MS 600000UL
#define MST_FL_MIN 8
#define MST_FL_HOLD_MS 120000UL
#define MST_FL_CH 8
#define MST_FL_CH_WIN_MS 1200000UL  // a channel belongs to a flood when it carried this many messages with a
#define MST_FL_CH_MIN 2              // made-up start in this time
#define MST_FL_STEP 3     // a step between 1-byte ids is known when seen in this many messages, itself included
#define MST_FL_ID 2       // the same for a 2 or 3-byte id
#define MST_FL_IDS 8192   // bytes, four 2-bit counters each
struct FloodSug {
  uint16_t len;
  uint16_t perHour;
  uint8_t nch;
  uint8_t ch[MST_FL_CH];  // the channels that carry it, most used first
};
struct FloodWatch {
  struct Slot {
    bool used = false;
    uint16_t len = 0;
    uint8_t n = 0, head = 0;
    uint32_t ms[MST_FL_RING];
    uint8_t hop[MST_FL_RING];   // first hop, folded to one byte
    uint8_t hs[MST_FL_RING];    // bytes per hop, 0 = path too short to judge
    uint16_t a[MST_FL_RING];    // 1-byte ids: hops 1 and 2; longer ids: hop 1 as a slot in ids[]
    uint16_t b[MST_FL_RING];    // the same one hop later
    uint8_t chan[MST_FL_RING];
    uint32_t last = 0;
    uint32_t since = 0;  // from when it has looked like a flood without a break (0 = it does not)
  } slot[MST_FL_SLOTS];

  // How often a step between two 1-byte hops was seen, 0 to 3 (the board keeps that table).
  int (*pairSeen)(uint8_t a, uint8_t b) = nullptr;
  uint8_t ids[MST_FL_IDS];  // how often a 2 or 3-byte id was seen, 0 to 3
  uint32_t idsAt = 0;
  uint8_t idsPart = 0;
  FloodWatch() { memset(ids, 0, sizeof(ids)); }

  static uint16_t idSlot(const uint8_t* h, uint8_t hs) {
    uint32_t x = 2166136261UL;
    for (int i = 0; i < hs; i++) x = (x ^ h[i]) * 16777619UL;
    return (uint16_t)((x ^ (x >> 15)) % (MST_FL_IDS * 4UL));
  }
  int idGet(uint16_t k) const { return (ids[k >> 2] >> ((k & 3) * 2)) & 3; }
  // Path of a new packet of any type. Every id loses one count in 6 hours, a 64th of the table at a time.
  void note(uint32_t ms, const uint8_t* path, int hops, uint8_t hs) {
    if (ms - idsAt > 337500UL) {
      idsAt = ms;
      for (size_t i = idsPart; i < sizeof(ids); i += 64) {
        uint8_t v = ids[i], r = 0;
        for (int b = 0; b < 8; b += 2) {
          uint8_t c = (v >> b) & 3;
          if (c) r |= (uint8_t)((c - 1) << b);
        }
        ids[i] = r;
      }
      idsPart = (uint8_t)((idsPart + 1) & 63);
    }
    if (hs < 2) return;
    for (int i = 0; i < hops; i++) {
      bool dup = false;
      for (int j = 0; j < i && !dup; j++) dup = !memcmp(path + i * hs, path + j * hs, hs);
      if (dup) continue;
      uint16_t k = idSlot(path + i * hs, hs);
      int b = (k & 3) * 2, v = idGet(k);
      if (v < 3) ids[k >> 2] = (uint8_t)((ids[k >> 2] & ~(3 << b)) | ((v + 1) << b));
    }
  }
  void forget() {
    memset(ids, 0, sizeof(ids));
    for (int i = 0; i < MST_FL_SLOTS; i++) slot[i].used = false, slot[i].since = 0;
  }
  bool madeUp(const Slot& s, int i) const {
    if (s.hs[i] == 0) return false;
    if (s.hs[i] == 1)
      return pairSeen && pairSeen((uint8_t)(s.a[i] >> 8), (uint8_t)s.a[i]) < MST_FL_STEP &&
             pairSeen((uint8_t)(s.b[i] >> 8), (uint8_t)s.b[i]) < MST_FL_STEP;
    return idGet(s.a[i]) < MST_FL_ID && idGet(s.b[i]) < MST_FL_ID;
  }

  void feed(uint32_t ms, uint8_t chan, uint16_t len, const uint8_t* path, int hops, uint8_t hs) {
    int f = -1, free_ = -1, old = 0;
    for (int i = 0; i < MST_FL_SLOTS; i++) {
      if (slot[i].used && slot[i].len == len) {
        f = i;
        break;
      }
      if (!slot[i].used) {
        if (free_ < 0) free_ = i;
      } else if (!slot[old].used || ms - slot[i].last > ms - slot[old].last) old = i;
    }
    if (f < 0) f = free_ >= 0 ? free_ : old;
    Slot& s = slot[f];
    if (!s.used || s.len != len) {
      s.used = true;
      s.len = len;
      s.n = 0;
      s.head = 0;
      s.since = 0;
    }
    s.ms[s.head] = ms;
    s.hop[s.head] = hs == 1 ? path[0] : (uint8_t)idSlot(path, hs);
    s.hs[s.head] = hops < (hs == 1 ? 3 : 2) ? 0 : hs;
    if (s.hs[s.head]) {
      s.a[s.head] = hs == 1 ? (uint16_t)((path[0] << 8) | path[1]) : idSlot(path, hs);
      s.b[s.head] = hs == 1 ? (uint16_t)((path[1] << 8) | path[2]) : idSlot(path + hs, hs);
    }
    s.chan[s.head] = chan;
    s.head = (uint8_t)((s.head + 1) % MST_FL_RING);
    if (s.n < MST_FL_RING) s.n++;
    s.last = ms;
    FloodSug g;
    if (!judge(s, ms, g)) s.since = 0;
    else if (!s.since) s.since = ms ? ms : 1;
  }
  // Fills g and returns true when this slot looks like a flood now.
  bool judge(const Slot& s, uint32_t ms, FloodSug& g) const {
    if (!s.used) return false;
    uint8_t seen[32];
    memset(seen, 0, sizeof(seen));
    uint8_t cc[MST_FL_RING], cn[MST_FL_RING];
    int n = 0, d = 0, m = 0, nc = 0;
    uint32_t oldest = 0;
    for (int i = 0; i < s.n; i++) {
      uint32_t age = ms - s.ms[i];
      if (age > MST_FL_CH_WIN_MS) continue;
      bool mu = madeUp(s, i);
      if (mu) {
        int j = 0;
        while (j < nc && cc[j] != s.chan[i]) j++;
        if (j < nc) cn[j]++;
        else {
          cc[nc] = s.chan[i];
          cn[nc++] = 1;
        }
      }
      if (age > MST_FL_WIN_MS) continue;
      n++;
      if (mu) m++;
      if (age > oldest) oldest = age;
      if (!(seen[s.hop[i] >> 3] & (1 << (s.hop[i] & 7)))) {
        seen[s.hop[i] >> 3] |= (uint8_t)(1 << (s.hop[i] & 7));
        d++;
      }
    }
    if (n < MST_FL_MIN || d * 4 < n * 3 || m * 4 < n * 3) return false;
    // a full ring filled in less than the window: the rate comes from the time it took
    uint32_t span = (n == MST_FL_RING && oldest > 30000UL) ? oldest : MST_FL_WIN_MS;
    uint32_t r = (uint32_t)n * 3600000UL / span;
    g.len = s.len;
    g.perHour = (uint16_t)(r > 9999 ? 9999 : r);
    for (int a = 1; a < nc; a++)  // most used channel first
      for (int b = a; b > 0 && cn[b] > cn[b - 1]; b--) {
        uint8_t t = cn[b];
        cn[b] = cn[b - 1];
        cn[b - 1] = t;
        t = cc[b];
        cc[b] = cc[b - 1];
        cc[b - 1] = t;
      }
    // one stray message does not make a channel part of it, unless no channel has more than one
    while (nc > 1 && cn[nc - 1] < MST_FL_CH_MIN && cn[0] >= MST_FL_CH_MIN) nc--;
    if (nc > MST_FL_CH) nc = MST_FL_CH;
    g.nch = (uint8_t)nc;
    memcpy(g.ch, cc, nc);
    return true;
  }
  // Floods seen now, strongest first. Returns how many were written (at most max).
  int suggest(uint32_t ms, FloodSug* out, int max) const {
    int k = 0;
    for (int i = 0; i < MST_FL_SLOTS; i++) {
      FloodSug g;
      if (!slot[i].since || ms - slot[i].since < MST_FL_HOLD_MS || !judge(slot[i], ms, g)) continue;
      int j = k;
      if (k < max) k++;
      else if (out[max - 1].perHour >= g.perHour) continue;
      else j = max - 1;
      while (j > 0 && out[j - 1].perHour < g.perHour) {
        out[j] = out[j - 1];
        j--;
      }
      out[j] = g;
    }
    return k;
  }
};

}  // namespace mst
