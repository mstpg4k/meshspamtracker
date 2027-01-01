// Which readings come from the sender's own radio, and what one stop measured.
// No platform dependencies, tested on a PC.
#pragma once
#include "mst_lang.h"  // tr()
#include <stdint.h>
#include <stdio.h>
#include <string.h>

namespace mst {

// ---------------- the sender's radio ----------------
// Every radio sits a little beside the exact frequency, and this board measures by how much. Within
// a few minutes one radio repeats within a few Hz, and slowly drifts as it or this board warms up.
// A repeater sends with its own radio, so its copies show another offset. The made-up hops of a
// sender change with every message, its offset does not.
// Learned only from tracked messages that were heard directly, never from other traffic.
#define MST_RAD_N 4
#define MST_RAD_LEARN 3            // direct messages needed before an offset counts as known
#define MST_RAD_AGE_MS 2700000UL   // forgotten after 45 minutes without a message
#define MST_RAD_FRESH_MS 720000UL  // recognising by the offset alone needs a message in the last 12 minutes
#define MST_RAD_NEAR 9             // Hz, plus half a Hz for every minute since the last message
#define MST_RAD_NEAR_MAX 14
#define MST_RAD_FAR 60             // Hz: this far from every known offset is another radio
// On the road this board itself warms up and cools down, and its own frequency moves by 10 to 25 Hz within
// minutes. So a message up to MST_RAD_WIDE beside the known offset still counts as the sender's own when
// more speaks for it: about as strong as the last direct one, a few minutes ago at most, and its last hop is
// no repeater that could have sent it.
#define MST_RAD_WIDE 25            // Hz
#define MST_RAD_WIDE_MS 360000UL   // 6 minutes
#define MST_RAD_WIDE_DB 15

// ---------------- what repeaters sound like ----------------
// The offset at which each last hop is heard, to tell a real last hop from a made-up one that happens to be
// the same byte: a repeater sends with its own radio, so its messages come in at its own offset. Kept in
// memory only, to answer this one question. It is never shown, logged or sent.
#define MST_REP_NEAR 15   // Hz: the repeater may have sent this
#define MST_REP_FAR 40    // Hz: it did not
#define MST_REP_MIN 90    // minutes until it is forgotten
struct RepId {
  struct R {
    int16_t f;
    uint16_t at;     // minutes
    uint8_t n;       // messages in a row at this offset
    bool mixed;      // two repeaters with the same byte: needs more messages in a row
  } r[256];
  RepId() { forget(); }
  void forget() { memset(r, 0, sizeof(r)); }
  static uint16_t mins(uint32_t ms) { return (uint16_t)(ms / 60000UL); }
  static bool fits(int foff) { return foff > -15000 && foff < 15000; }
  void note(uint32_t ms, uint8_t hop, int foff) {
    R& a = r[hop];
    if (!fits(foff)) return;
    if (a.n && (uint16_t)(mins(ms) - a.at) > MST_REP_MIN) a.n = 0, a.mixed = false;
    if (a.n && (foff - a.f > 30 || a.f - foff > 30)) a.n = 0, a.mixed = true;
    a.f = (int16_t)foff;
    a.at = mins(ms);
    if (a.n < 200) a.n++;
  }
  // Can the repeater with this byte have sent it? 1 = yes, -1 = no, 2 = cannot say, 0 = no such repeater heard
  int says(uint32_t ms, uint8_t hop, int foff) const {
    const R& a = r[hop];
    if (!a.n || (uint16_t)(mins(ms) - a.at) > MST_REP_MIN) return 0;
    if (!fits(foff)) return 2;
    int d = foff > a.f ? foff - a.f : a.f - foff;
    if (d <= MST_REP_NEAR) return 1;
    return d >= MST_REP_FAR && a.n >= (a.mixed ? 5 : 2) ? -1 : 2;
  }
};

struct RadioId {
  struct Track {
    bool used;
    int16_t f[3];     // the last offsets
    uint8_t k, head;
    uint8_t hop[4];   // last hops of the last messages: a sender's change, a repeater's stay the same
    uint8_t nh, hh;
    uint16_t n;
    uint32_t ms, born;
    int16_t last, rssi;  // offset and level of the newest message
  } t[MST_RAD_N];
  struct Took { uint8_t hop; uint32_t ms; } took[16];  // last hops of messages recognised by the offset alone
  uint8_t tookAt;
  RadioId() { forget(); }
  void forget() {
    memset(t, 0, sizeof(t));
    memset(took, 0, sizeof(took));
    tookAt = 0;
  }
  static int mid(const Track& a) {
    if (a.k < 3) return a.k == 2 ? (a.f[0] + a.f[1]) / 2 : a.f[0];
    int x = a.f[0], y = a.f[1], z = a.f[2];
    int lo = x < y ? x : y, hi = x < y ? y : x;
    return z < lo ? lo : z > hi ? hi : z;
  }
  static int iabs(int v) { return v < 0 ? -v : v; }
  bool alive(const Track& a, uint32_t ms) const { return a.used && ms - a.ms < MST_RAD_AGE_MS; }
  // Known = enough direct messages, and not all through one and the same last hop.
  static bool known(const Track& a) {
    if (a.n < MST_RAD_LEARN) return false;
    for (int i = 1; i < a.nh; i++)
      if (a.hop[i] != a.hop[0]) return true;
    return false;
  }
  int nearest(uint32_t ms, int foff) const {
    int b = -1;
    for (int i = 0; i < MST_RAD_N; i++)
      if (alive(t[i], ms) && (b < 0 || iabs(foff - mid(t[i])) < iabs(foff - mid(t[b])))) b = i;
    return b;
  }
  static int tol(const Track& a, uint32_t ms) {
    int v = MST_RAD_NEAR + (int)((ms - a.ms) / 120000UL);
    return v > MST_RAD_NEAR_MAX ? MST_RAD_NEAR_MAX : v;
  }
  // 1 = a known sender's radio, -1 = another radio than every known one, 0 = cannot say
  int judge(uint32_t ms, int foff) const {
    bool any = false, far_ = true;
    for (int i = 0; i < MST_RAD_N; i++) {
      if (!alive(t[i], ms)) continue;
      int d = iabs(foff - mid(t[i]));
      if (known(t[i])) {
        any = true;
        if (d <= tol(t[i], ms)) return 1;
      }
      if (d <= MST_RAD_FAR) far_ = false;
    }
    return any && far_ ? -1 : 0;
  }
  // Is a message the sender's own although its path does not say so? Stricter than judge().
  // says = RepId::says() for its last hop, isRep = that byte belongs to a repeater heard here lately.
  bool alone(uint32_t ms, int foff, uint8_t hop, int rssi, int says, bool isRep) const {
    int b = nearest(ms, foff);
    if (b < 0 || !known(t[b]) || ms - t[b].ms > MST_RAD_FRESH_MS) return false;
    if (says == 1) return false;  // the repeater of that name sounds the same
    int d = iabs(foff - mid(t[b])), e = iabs(foff - t[b].last);
    if (d > tol(t[b], ms)) {
      if ((e < d ? e : d) > MST_RAD_WIDE || ms - t[b].ms > MST_RAD_WIDE_MS || iabs(rssi - t[b].rssi) > MST_RAD_WIDE_DB) return false;
      if (says == 2 || (says == 0 && isRep)) return false;
    }
    // made-up last hops hardly ever repeat: the same one a third time is a repeater with a similar offset
    int c = 0;
    for (int i = 0; i < 16; i++)
      if (took[i].ms && took[i].hop == hop && ms - took[i].ms < MST_RAD_AGE_MS) c++;
    return c < 2;
  }
  void noteAlone(uint32_t ms, uint8_t hop) {
    took[tookAt].hop = hop;
    took[tookAt].ms = ms | 1;
    tookAt = (uint8_t)((tookAt + 1) & 15);
  }
  // A message that was heard directly. count = false moves the offset along without adding evidence.
  void learn(uint32_t ms, int foff, uint8_t hop, bool count, int rssi) {
    int b = nearest(ms, foff);
    if (b >= 0 && iabs(foff - mid(t[b])) > (count ? MST_RAD_WIDE : 2 * MST_RAD_WIDE)) b = -1;
    if (b < 0) {
      if (!count) return;
      b = 0;
      for (int i = 0; i < MST_RAD_N; i++) {
        if (!alive(t[i], ms)) { b = i; break; }
        if (t[i].n < t[b].n) b = i;
      }
      memset(&t[b], 0, sizeof(Track));
      t[b].used = true;
      t[b].born = ms;
    }
    Track& a = t[b];
    a.last = (int16_t)(foff > 32000 ? 32000 : foff < -32000 ? -32000 : foff);
    a.rssi = (int16_t)rssi;
    a.f[a.head] = a.last;
    a.head = (uint8_t)((a.head + 1) % 3);
    if (a.k < 3) a.k++;
    if (count) {
      a.hop[a.hh] = hop;
      a.hh = (uint8_t)((a.hh + 1) & 3);
      if (a.nh < 4) a.nh++;
      if (a.n < 65000) a.n++;
    }
    a.ms = ms;
    // After a long pause the same radio can come back at a drifted offset: the old entry goes.
    if (count && a.n == MST_RAD_LEARN)
      for (int i = 0; i < MST_RAD_N; i++)
        if (i != b && t[i].used && (int32_t)(t[i].ms - a.born) <= 0 && iabs(mid(t[i]) - mid(a)) <= MST_RAD_FAR) t[i].used = false;
  }
  // How many senders are known now; out gets the most used one, or the one still being learned.
  int count(uint32_t ms, const Track** out) const {
    int c = 0;
    *out = nullptr;
    for (int i = 0; i < MST_RAD_N; i++) {
      if (!alive(t[i], ms)) continue;
      if (known(t[i])) c++;
      if (!*out || known(t[i]) > known(**out) || (known(t[i]) == known(**out) && t[i].n > (*out)->n)) *out = &t[i];
    }
    return c;
  }
};

// ---------------- the level of one stop ----------------
// Single messages at one place swing by 10 dB and more, so a stop is judged by the middle value of
// its last direct messages, never by its strongest one.
#define MST_LEVELS 12
#define MST_ENOUGH 5   // direct messages a stop needs
struct Levels {
  int8_t v[MST_LEVELS];
  uint8_t n, head;
  static int8_t clip(int r) { return (int8_t)(r < -127 ? -127 : r > 0 ? 0 : r); }
  void add(int rssi) {
    v[head] = clip(rssi);
    head = (uint8_t)((head + 1) % MST_LEVELS);
    if (n < MST_LEVELS) n++;
  }
  void drop(int rssi) {  // a reading that turned out not to be direct
    int8_t s[MST_LEVELS];  // oldest first: once the ring is full the oldest one is at head
    for (int i = 0; i < n; i++) s[i] = v[(head + MST_LEVELS - n + i) % MST_LEVELS];
    for (int i = n - 1; i >= 0; i--)
      if (s[i] == clip(rssi)) {
        for (int j = i; j + 1 < n; j++) s[j] = s[j + 1];
        n--;
        memcpy(v, s, n);
        head = n;
        return;
      }
  }
  int mid() const {
    if (!n) return 0;
    int8_t s[MST_LEVELS];
    memcpy(s, v, n);
    for (int i = 1; i < n; i++)
      for (int j = i; j > 0 && s[j - 1] > s[j]; j--) { int8_t x = s[j]; s[j] = s[j - 1]; s[j - 1] = x; }
    return n & 1 ? s[n / 2] : (s[n / 2 - 1] + s[n / 2] - 1) / 2;
  }
};
// How far apart two stops must be before the difference means something, 0 = too few messages.
// Measured: messages a few steps apart at one place differ by 7 dB (standard deviation).
static int levelNeed(int n1, int n2) {
  int n = n1 < n2 ? n1 : n2;
  return n >= 8 ? 8 : n >= MST_ENOUGH ? 10 : n >= 3 ? 15 : 0;
}

// The stop to compare the current one with: the newest other one with enough messages to say something.
template <class LV> static int compareWith(const LV& lv, int cur, int last) {
  for (int want = 3; want > 0; want -= 2)
    for (int i = last; i >= 0; i--)
      if (i != cur && lv[i].n >= want) return i;
  return -1;
}
// The stop with the highest middle value, -1 = none with 3 direct messages or more.
template <class LV> static int bestStop(const LV& lv, int last) {
  int b = -1;
  for (int i = 0; i <= last; i++)
    if (lv[i].n >= 3 && (b < 0 || lv[i].mid() > lv[b].mid())) b = i;
  return b;
}
// The six lines of the COMPARE screen, at most 20 characters each.
struct CompareText {
  char l[6][24];
  int8_t clear;  // 1 = this stop is stronger, -1 = the other one is, 0 = cannot say
  bool dirs;     // these are the directions of a finder at one place, not two places
};
template <class LV> static void compareText(const LV& lv, int cur, int last, const RadioId& rad, uint32_t ms, CompareText& o) {
  const Levels& a = lv[cur];
  int j = compareWith(lv, cur, last), b = bestStop(lv, last);
  memset(&o, 0, sizeof(o));
  if (a.n) snprintf(o.l[0], 24, tr("S%d mid %d n%d"), cur, a.mid(), a.n);
  else snprintf(o.l[0], 24, tr("S%d no direct yet"), cur);
  if (j >= 0) snprintf(o.l[1], 24, tr("S%d mid %d n%d"), j, lv[j].mid(), lv[j].n);
  else snprintf(o.l[1], 24, tr("no other stop yet"));
  if (j >= 0 && a.n) {
    int need = levelNeed(a.n, lv[j].n), d = a.mid() - lv[j].mid(), m = a.n < lv[j].n ? a.n : lv[j].n;
    if (need && d >= need) { o.clear = 1; snprintf(o.l[2], 24, tr("S%d STRONGER +%d"), cur, d); }
    else if (need && -d >= need) { o.clear = -1; snprintf(o.l[2], 24, tr("S%d STRONGER +%d"), j, -d); }
    else if (m >= MST_ENOUGH) snprintf(o.l[2], 24, tr("NO CLEAR DIFFERENCE"));
    else snprintf(o.l[2], 24, tr("S%d needs %d more"), a.n < MST_ENOUGH ? cur : j, MST_ENOUGH - (a.n < MST_ENOUGH ? a.n : lv[j].n));
  } else if (a.n && a.n < MST_ENOUGH) snprintf(o.l[2], 24, tr("S%d needs %d more"), cur, MST_ENOUGH - a.n);
  if (b >= 0) snprintf(o.l[3], 24, tr("best S%d mid %d n%d"), b, lv[b].mid(), lv[b].n);
  // standing still repeats the same value: the readings only add something a step or two apart
  snprintf(o.l[4], 24, a.n < MST_ENOUGH ? tr("step 2 m each time") : tr("hold 1s = new stop"));
  const RadioId::Track* t;
  int c = rad.count(ms, &t);
  if (c > 1) snprintf(o.l[5], 24, tr("%d SENDERS HERE"), c);
  else if (c == 1) snprintf(o.l[5], 24, tr("sender %dHz n%d"), RadioId::mid(*t), t->n);
  else if (t) snprintf(o.l[5], 24, tr("sender learning %d/%d"), t->n < MST_RAD_LEARN ? t->n : MST_RAD_LEARN, MST_RAD_LEARN);
  else snprintf(o.l[5], 24, tr("sender not heard yet"));
}
// The same screen for a direction finder: the directions at this place, the strongest first. The
// result says how far the strongest is above the weakest, because neighbouring directions of a small
// antenna differ little. A direction with fewer than 3 messages does not count for the result, and
// there is no result while the direction in use is one of those.
// all = followed messages of each direction, heard directly or not.
template <class LV> static void directionText(const LV& lv, const int* id, const uint32_t* all, int n, int cur, CompareText& o) {
  int s[8], k = 0;
  memset(&o, 0, sizeof(o));
  o.dirs = true;
  for (int i = 0; i < n && k < 8; i++)
    if (lv[id[i]].n) s[k++] = id[i];
  for (int i = 1; i < k; i++)
    for (int j = i; j > 0 && lv[s[j - 1]].mid() < lv[s[j]].mid(); j--) { int x = s[j]; s[j] = s[j - 1]; s[j - 1] = x; }
  int top = -1, low = -1, at = -1;  // strongest and weakest with 3 or more, and the rank of the one in use
  for (int i = 0; i < k; i++) {
    if (s[i] == cur) at = i;
    if (lv[s[i]].n < 3) continue;
    if (top < 0) top = s[i];
    low = s[i];
  }
  int c = lv[cur].n, d = top == low ? 0 : lv[top].mid() - lv[low].mid();
  int need = top == low ? 0 : levelNeed(lv[top].n, lv[low].n);
  if (!c) snprintf(o.l[0], 24, tr("S%d no direct yet"), cur);
  else if (c >= 3 && need && d >= need) { o.clear = 1; snprintf(o.l[0], 24, tr("S%d STRONGEST +%d"), top, d); }
  else if (c < MST_ENOUGH) snprintf(o.l[0], 24, tr("S%d needs %d more"), cur, MST_ENOUGH - c);
  else if (top == low) snprintf(o.l[0], 24, tr("S%d, now turn"), cur);
  else snprintf(o.l[0], 24, tr("NO CLEAR DIRECTION"));
  int row = 1;
  for (int i = 0; i < 4 && i < k; i++) {
    int x = i == 3 && at > 3 ? at : i;  // the one in use is always on the screen
    snprintf(o.l[row++], 24, "%d. S%d %d n%d%s", x + 1, s[x], lv[s[x]].mid(), lv[s[x]].n, s[x] == cur ? " <" : "");
  }
  // messages came in by a repeater, but none directly while the finder pointed there
  for (int i = 0; i < n && row < 5; i++)
    if (!lv[id[i]].n && all[i]) snprintf(o.l[row++], 24, tr("S%d none of %u%s"), id[i], (unsigned)(all[i] > 99 ? 99 : all[i]), id[i] == cur ? " <" : "");
  if (k > 4) snprintf(o.l[5], 24, tr("weakest S%d %d n%d"), s[k - 1], lv[s[k - 1]].mid(), lv[s[k - 1]].n);
  else snprintf(o.l[5], 24, tr("turn, then hold 1s"));
}

}  // namespace mst
