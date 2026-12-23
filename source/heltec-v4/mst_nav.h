// NMEA parsing and the "signal compass" maths. No platform dependencies, tested on a PC.
#pragma once
#include <math.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

namespace mst {

struct Gps {
  bool fix = false;        // position valid in the last GGA/RMC
  double lat = 0, lon = 0;
  float hdop = 99;
  int sats = 0;
  float spdKmh = 0;
  float course = -1;       // degrees, -1 unknown
  uint32_t fixMs = 0;      // millis() of the last valid position
  uint32_t courseMs = 0;   // millis() of the last course taken while moving
  uint32_t utc = 0;        // unix seconds from the last RMC with a valid date
  uint32_t utcMs = 0;      // millis() when utc was read
  uint32_t sentences = 0;  // sentences with a good checksum
  uint32_t lastMs = 0;     // millis() of the last good sentence
  char buf[100];
  int n = 0;
};

static int hexv(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  return -1;
}

static double nmeaDeg(const char* f, const char* hemi) {
  if (!f[0]) return NAN;
  double v = atof(f);
  int d = (int)(v / 100);
  double r = d + (v - d * 100) / 60.0;
  if (hemi[0] == 'S' || hemi[0] == 'W') r = -r;
  return r;
}

static uint32_t daysFromCivil(int y, unsigned m, unsigned d) {
  y -= m <= 2;
  const int era = y / 400;
  const unsigned yoe = (unsigned)(y - era * 400);
  const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
  const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return (uint32_t)(era * 146097 + (int)doe - 719468);
}

// Parses one complete sentence (without the line end). Returns true if it was valid.
static bool nmeaSentence(Gps& g, char* s, uint32_t nowMs) {
  if (s[0] != '$') return false;
  char* star = strchr(s, '*');
  if (!star || !star[1] || !star[2]) return false;
  uint8_t cs = 0;
  for (char* p = s + 1; p < star; p++) cs ^= (uint8_t)*p;
  int h1 = hexv(star[1]), h2 = hexv(star[2]);
  if (h1 < 0 || h2 < 0 || cs != (uint8_t)(h1 * 16 + h2)) return false;
  *star = 0;
  g.sentences++;
  g.lastMs = nowMs;
  const char* f[20];
  int nf = 0;
  f[nf++] = s + 1;
  for (char* p = s + 1; *p && nf < 20; p++)
    if (*p == ',') {
      *p = 0;
      f[nf++] = p + 1;
    }
  if (strlen(f[0]) < 5) return true;
  const char* type = f[0] + 2;
  if (!strcmp(type, "GGA") && nf >= 9) {
    int q = atoi(f[6]);
    double la = nmeaDeg(f[2], f[3]), lo = nmeaDeg(f[4], f[5]);
    g.sats = atoi(f[7]);
    g.hdop = f[8][0] ? (float)atof(f[8]) : 99;
    if (q > 0 && !isnan(la) && !isnan(lo)) {
      g.fix = true;
      g.lat = la;
      g.lon = lo;
      g.fixMs = nowMs;
    } else {
      g.fix = false;
    }
  } else if (!strcmp(type, "RMC") && nf >= 10) {
    bool ok = f[2][0] == 'A';
    double la = nmeaDeg(f[3], f[4]), lo = nmeaDeg(f[5], f[6]);
    if (ok && !isnan(la) && !isnan(lo)) {
      g.fix = true;
      g.lat = la;
      g.lon = lo;
      g.fixMs = nowMs;
      g.spdKmh = f[7][0] ? (float)(atof(f[7]) * 1.852) : 0;
      if (f[8][0] && g.spdKmh >= 3.0f) {
        g.course = (float)atof(f[8]);
        g.courseMs = nowMs;
      }
    } else {
      g.fix = false;
    }
    if (strlen(f[1]) >= 6 && strlen(f[9]) == 6) {
      int hh = (f[1][0] - '0') * 10 + (f[1][1] - '0'), mi = (f[1][2] - '0') * 10 + (f[1][3] - '0'),
          ss = (f[1][4] - '0') * 10 + (f[1][5] - '0');
      int dd = (f[9][0] - '0') * 10 + (f[9][1] - '0'), mo = (f[9][2] - '0') * 10 + (f[9][3] - '0'),
          yy = (f[9][4] - '0') * 10 + (f[9][5] - '0');
      if (yy >= 25 && yy < 80 && mo >= 1 && mo <= 12 && dd >= 1 && dd <= 31 && hh < 24 && mi < 60 && ss < 61) {
        g.utc = daysFromCivil(2000 + yy, (unsigned)mo, (unsigned)dd) * 86400UL + (uint32_t)hh * 3600 + (uint32_t)mi * 60 + (uint32_t)ss;
        g.utcMs = nowMs;
      }
    }
  }
  return true;
}

// Feed one received character. Returns true when a valid sentence was completed.
static bool nmeaFeed(Gps& g, char c, uint32_t nowMs) {
  if (c == '$') {
    g.n = 0;
    g.buf[g.n++] = c;
    return false;
  }
  if (c == '\r' || c == '\n') {
    bool ok = false;
    if (g.n > 6) {
      g.buf[g.n] = 0;
      ok = nmeaSentence(g, g.buf, nowMs);
    }
    g.n = 0;
    return ok;
  }
  if (g.n > 0 && g.n < (int)sizeof(g.buf) - 1) g.buf[g.n++] = c;
  else g.n = 0;
  return false;
}

static double distM(double lat1, double lon1, double lat2, double lon2) {
  const double k = M_PI / 180.0;
  double x = (lon2 - lon1) * k * cos((lat1 + lat2) / 2 * k), y = (lat2 - lat1) * k;
  return sqrt(x * x + y * y) * 6371000.0;
}

// ---- signal compass ----
struct Pt {
  int32_t la, lo;  // degrees * 1e7
  int16_t r;       // RSSI dBm
  uint8_t flags;   // bit0 direct, bit1 bot, bit2 direct decided from the path
  uint8_t hop;     // last hop of the first copy (when bit2)
  uint32_t ms;
};

struct Solve {
  int n = 0;
  float spread = 0;
  bool hasBrg = false;
  float brg = 0, err = 90, slope = 0, r2 = 0;
  int q = 0;  // 1 weak, 2 fair, 3 good
  bool hasBest = false;
  float bestV = 0, bestDist = 0, bestBrg = 0;
  // guide: where the strongest spot is, and the point to try next
  bool hasPos = false;
  double bestLat = 0, bestLon = 0, nextLat = 0, nextLon = 0;
  int nextKind = 0;  // 1 = the strongest spot itself, 2 = a step beyond it, towards where the signal grows
  float step = 0;
  bool hasNext = false;  // nextDist / nextBrg valid (needs a current position)
  float nextDist = 0, nextBrg = 0;
};

#define MST_SOLVE_MAX 300
static float sx_[MST_SOLVE_MAX], sy_[MST_SOLVE_MAX], sr_[MST_SOLVE_MAX];

// ---- several senders ----
// Direct readings that lie within MST_TGT_M of each other (directly or through a chain of readings)
// belong to one target. Two senders in different places give two targets, and the guide follows one
// of them: the one whose strongest reading is nearest to where you are now (without a position, the
// one heard last). Targets are numbered in the order in which they were first heard.
// Keeps in P only the readings of that target and returns how many they are.
#define MST_TGT_M 500.0f
static int16_t tg_[MST_SOLVE_MAX];
static int tgRoot(int i) {
  while (tg_[i] != i) {
    tg_[i] = tg_[tg_[i]];
    i = tg_[i];
  }
  return i;
}
static int pickTarget(Pt* P, int n, bool haveCur, double curLat, double curLon, int& count, int& active) {
  count = 0;
  active = 0;
  if (n < 1) return 0;
  if (n > MST_SOLVE_MAX) {
    memmove(P, P + (n - MST_SOLVE_MAX), sizeof(Pt) * MST_SOLVE_MAX);
    n = MST_SOLVE_MAX;
  }
  const double kx = 111320.0 * cos(P[0].la * 1e-7 * M_PI / 180.0), ky = 110540.0;
  for (int i = 0; i < n; i++) {
    sx_[i] = (float)((P[i].lo - P[0].lo) * 1e-7 * kx);
    sy_[i] = (float)((P[i].la - P[0].la) * 1e-7 * ky);
    tg_[i] = (int16_t)i;
  }
  for (int i = 1; i < n; i++)
    for (int j = 0; j < i; j++) {
      float dx = sx_[i] - sx_[j], dy = sy_[i] - sy_[j];
      if (dx * dx + dy * dy <= MST_TGT_M * MST_TGT_M) {
        int a = tgRoot(i), b = tgRoot(j);
        if (a != b) {  // the earlier reading stays the root, so the numbering is stable
          if (a < b) tg_[b] = (int16_t)a;
          else tg_[a] = (int16_t)b;
        }
      }
    }
  int pick = -1;
  double pickD = 1e18;
  uint32_t pickMs = 0;
  const double cx = haveCur ? (curLon - P[0].lo * 1e-7) * kx : 0, cy = haveCur ? (curLat - P[0].la * 1e-7) * ky : 0;
  for (int r = 0; r < n; r++) {
    if (tgRoot(r) != r) continue;
    count++;
    int bi = r;
    uint32_t last = P[r].ms;
    for (int i = r + 1; i < n; i++)
      if (tgRoot(i) == r) {
        if (P[i].r >= P[bi].r) bi = i;
        last = P[i].ms;
      }
    bool better;
    double d = 0;
    if (haveCur) {
      double dx = sx_[bi] - cx, dy = sy_[bi] - cy;
      d = dx * dx + dy * dy;
      better = pick < 0 || d < pickD;
    } else better = pick < 0 || (int32_t)(last - pickMs) > 0;
    if (better) {
      pick = r;
      pickD = d;
      pickMs = last;
      active = count;
    }
  }
  int k = 0;
  for (int i = 0; i < n; i++)
    if (tgRoot(i) == pick) P[k++] = P[i];
  return k;
}

// Same maths as the phone page of the Heltec V3 version: a plane fitted through RSSI over position
// gives the direction in which the signal rises; the strongest smoothed spot is reported too.
static Solve solve(const Pt* P, int n, bool haveCur, double curLat, double curLon) {
  Solve o;
  if (n > MST_SOLVE_MAX) {
    P += n - MST_SOLVE_MAX;
    n = MST_SOLVE_MAX;
  }
  o.n = n;
  if (n < 1) return o;  // strongest spot from the first reading, rough direction from 3, arrow from 6
  double lat0 = 0, lon0 = 0;
  for (int i = 0; i < n; i++) {
    lat0 += P[i].la * 1e-7;
    lon0 += P[i].lo * 1e-7;
  }
  lat0 /= n;
  lon0 /= n;
  const double kx = 111320.0 * cos(lat0 * M_PI / 180.0), ky = 110540.0;
  double mx = 0, my = 0, mr = 0;
  for (int i = 0; i < n; i++) {
    sx_[i] = (float)((P[i].lo * 1e-7 - lon0) * kx);
    sy_[i] = (float)((P[i].la * 1e-7 - lat0) * ky);
    sr_[i] = P[i].r;
    mx += sx_[i];
    my += sy_[i];
    mr += sr_[i];
  }
  mx /= n;
  my /= n;
  mr /= n;
  double sxx = 0, syy = 0, sxy = 0, sxr = 0, syr = 0, srr = 0;
  for (int i = 0; i < n; i++) {
    double dx = sx_[i] - mx, dy = sy_[i] - my, dr = sr_[i] - mr;
    sxx += dx * dx;
    syy += dy * dy;
    sxy += dx * dy;
    sxr += dx * dr;
    syr += dy * dr;
    srr += dr * dr;
  }
  o.spread = (float)sqrt((sxx + syy) / n);
  double det = sxx * syy - sxy * sxy;
  // strongest spot: smoothed RSSI at each point (neighbours within 60 m)
  int bi = -1;
  float bv = -1e9f;
  for (int a = 0; a < n; a++) {
    float s = 0;
    int c = 0;
    for (int b = 0; b < n; b++) {
      float dx = sx_[a] - sx_[b], dy = sy_[a] - sy_[b];
      if (dx * dx + dy * dy < 3600.0f) {
        s += sr_[b];
        c++;
      }
    }
    float v = s / c;
    if (v > bv) {
      bv = v;
      bi = a;
    }
  }
  if (bi >= 0) {
    o.bestV = bv;
    if (haveCur) {
      double cx = (curLon - lon0) * kx, cy = (curLat - lat0) * ky;
      double dx = sx_[bi] - cx, dy = sy_[bi] - cy;
      o.hasBest = true;
      o.bestDist = (float)sqrt(dx * dx + dy * dy);
      o.bestBrg = (float)fmod(atan2(dx, dy) * 180.0 / M_PI + 360.0, 360.0);
    }
  }
  // rough direction for the guide: from the middle of all readings towards the middle of the strong ones
  double gux = 0, guy = 0;
  bool hd = false;
  if (n >= 3 && o.spread >= 40) {
    float rmax = -1e9f;
    for (int i = 0; i < n; i++)
      if (sr_[i] > rmax) rmax = sr_[i];
    double sw = 0, wx = 0, wy = 0;
    for (int i = 0; i < n; i++) {
      double w = pow(10.0, (sr_[i] - rmax) / 10.0);
      sw += w;
      wx += w * sx_[i];
      wy += w * sy_[i];
    }
    double dx = wx / sw - mx, dy = wy / sw - my, len = sqrt(dx * dx + dy * dy);
    if (len >= 15) {
      gux = dx / len;
      guy = dy / len;
      hd = true;
    }
  }
  auto fin = [&]() -> Solve {
    if (bi < 0) return o;
    double bx = sx_[bi], by = sy_[bi], nx = bx, ny = by;
    o.hasPos = true;
    o.bestLat = lat0 + by / ky;
    o.bestLon = lon0 + bx / kx;
    o.nextKind = 1;
    if (hd) {  // weak signal: long step; strong signal: short step
      double st = 400.0 - (o.bestV + 110.0) * 8.75;
      if (st < 50) st = 50;
      if (st > 400) st = 400;
      nx += gux * st;
      ny += guy * st;
      o.step = (float)st;
      o.nextKind = 2;
    }
    o.nextLat = lat0 + ny / ky;
    o.nextLon = lon0 + nx / kx;
    if (haveCur) {
      double cx = (curLon - lon0) * kx, cy = (curLat - lat0) * ky;
      double dx = nx - cx, dy = ny - cy;
      o.hasNext = true;
      o.nextDist = (float)sqrt(dx * dx + dy * dy);
      o.nextBrg = (float)fmod(atan2(dx, dy) * 180.0 / M_PI + 360.0, 360.0);
    }
    return o;
  };
  if (n < 6) return fin();
  double lim = sxx * syy;
  if (lim < 1) lim = 1;
  if (o.spread < 40 || det <= 1e-6 * lim) return fin();
  double b = (sxr * syy - syr * sxy) / det, c = (syr * sxx - sxr * sxy) / det;  // dB per metre east / north
  double ssr = b * sxr + c * syr;
  o.r2 = srr > 0 ? (float)(ssr / srr) : 0;
  double g = sqrt(b * b + c * c);
  if (g <= 0) return fin();
  o.slope = (float)(g * 100);
  o.brg = (float)fmod(atan2(b, c) * 180.0 / M_PI + 360.0, 360.0);
  o.hasBrg = true;
  double res = srr - ssr;
  if (res < 0) res = 0;
  double s2 = res / (n - 3 > 1 ? n - 3 : 1);
  double ux = b / g, uy = c / g;
  double vPerp = s2 * (uy * uy * syy + ux * ux * sxx + 2 * ux * uy * sxy) / det;
  double e = atan2(sqrt(vPerp), g) * 180.0 / M_PI * 1.5;
  o.err = (float)(e > 90 ? 90 : e);
  o.q = (o.err <= 15 && n >= 8) ? 3 : o.err <= 30 ? 2 : 1;
  if (o.q >= 2) {  // a trustworthy arrow replaces the rough direction
    gux = ux;
    guy = uy;
    hd = true;
  }
  return fin();
}

}  // namespace mst
