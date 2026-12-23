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
// Two signs, both taken from everything the radio receives:
//  drop:    the strongest packet of a 3-minute period is 45 dB or more below the strongest of the
//           period before (at least 3 packets in each). Moving away from a repeater rarely does
//           that so fast; a connector coming off does.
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
  int16_t curMax = -32768, prevMax = -32768;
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
  void roll(uint32_t ms) {
    uint32_t m = ms / MST_ANT_BUCKET_MS;
    if (m == curMin) return;
    if (curN >= MST_ANT_MIN_PK) {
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
    curMin = m;
    curN = 0;
    curMax = -32768;
    uint32_t b = ms / 300000UL;
    while (binAt < b) {
      binAt++;
      bin[binAt % 6] = 0;
      if (b - binAt > 6) binAt = b - 6;
    }
  }
  void note(uint32_t ms, int16_t rssi) {
    roll(ms);
    curN++;
    if (rssi > curMax) curMax = rssi;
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
// several), where almost every message starts its path with a different first hop. Real
// conversations come from a few people through a few first repeaters; a flooder that invents path
// prefixes does not. It must also last: the pattern has to hold for 10 minutes without a break, so
// a short burst of ordinary chat is not proposed. Fed with the first copy of every group message
// that has a path.
#define MST_FL_SLOTS 8
#define MST_FL_RING 24
#define MST_FL_WIN_MS 600000UL
#define MST_FL_MIN 8
#define MST_FL_HOLD_MS 120000UL
#define MST_FL_CH 8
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
    uint8_t hop[MST_FL_RING];
    uint8_t chan[MST_FL_RING];
    uint32_t last = 0;
    uint32_t since = 0;  // from when it has looked like a flood without a break (0 = it does not)
  } slot[MST_FL_SLOTS];

  void feed(uint32_t ms, uint8_t chan, uint16_t len, uint8_t firstHop) {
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
    s.hop[s.head] = firstHop;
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
    uint8_t cc[MST_FL_CH], cn[MST_FL_CH];
    int n = 0, d = 0, nc = 0;
    uint32_t oldest = 0;
    for (int i = 0; i < s.n; i++) {
      uint32_t age = ms - s.ms[i];
      if (age > MST_FL_WIN_MS) continue;
      n++;
      if (age > oldest) oldest = age;
      if (!(seen[s.hop[i] >> 3] & (1 << (s.hop[i] & 7)))) {
        seen[s.hop[i] >> 3] |= (uint8_t)(1 << (s.hop[i] & 7));
        d++;
      }
      int j = 0;
      while (j < nc && cc[j] != s.chan[i]) j++;
      if (j < nc) cn[j]++;
      else if (nc < MST_FL_CH) {
        cc[nc] = s.chan[i];
        cn[nc++] = 1;
      }
    }
    if (n < MST_FL_MIN || d * 4 < n * 3) return false;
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
