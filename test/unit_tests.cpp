/*
 * unit_tests.cpp — hand-rolled unit tests for pping internals.
 *
 * Compile:
 *   g++ $(CPPFLAGS) $(CXXFLAGS) -o test/unit_tests test/unit_tests.cpp $(LDFLAGS)
 *
 * The file includes pping.cpp directly so static functions can be tested
 * without refactoring the source.  The `main` symbol in pping.cpp is renamed
 * to `pping_main` to avoid a collision with this file's own main().
 */

#include <cstdio>
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <vector>
#include <pcap.h>
#include <unistd.h>

/* -------------------------------------------------------------------------
 * Minimal test framework
 * ---------------------------------------------------------------------- */

struct TestCase {
    const char* name;
    std::function<void()> fn;
};

static std::vector<TestCase> g_tests;
static int g_failures = 0;
static const char* g_current_test = nullptr;

#define REGISTER_TEST(fn) \
    static bool _reg_##fn = (g_tests.push_back({#fn, fn}), true)

#define ASSERT_EQ(a, b) \
    do { \
        if ((a) != (b)) { \
            std::fprintf(stderr, "  ASSERT_EQ failed in %s: " #a " != " #b "\n", \
                         g_current_test); \
            ++g_failures; \
        } \
    } while (0)

#define ASSERT_TRUE(expr) \
    do { \
        if (!(expr)) { \
            std::fprintf(stderr, "  ASSERT_TRUE failed in %s: " #expr "\n", \
                         g_current_test); \
            ++g_failures; \
        } \
    } while (0)

#define ASSERT_STR_EQ(a, b) \
    do { \
        std::string _a(a), _b(b); \
        if (_a != _b) { \
            std::fprintf(stderr, "  ASSERT_STR_EQ failed in %s: \"%s\" != \"%s\"\n", \
                         g_current_test, _a.c_str(), _b.c_str()); \
            ++g_failures; \
        } \
    } while (0)

// Stands in for pcap_stats(), which fails on a savefile.
static struct pcap_stat fakeStats;
static int fakeStatsResult = 0;
static int fake_pcap_stats(pcap_t*, struct pcap_stat* ps)
{
    *ps = fakeStats;
    return fakeStatsResult;
}

// Stands in for alarm(), whose signal would kill the test runner.
static unsigned alarmSeconds = 0;
static unsigned fake_alarm(unsigned seconds)
{
    alarmSeconds = seconds;
    return 0;
}

/* -------------------------------------------------------------------------
 * Pull in pping.cpp with its main() renamed so it doesn't conflict.
 * ---------------------------------------------------------------------- */
#define main pping_main
#define pcap_stats fake_pcap_stats
#define alarm fake_alarm
#include "../pping.cpp"
#include "tins/loopback.h"
#undef alarm
#undef pcap_stats
#undef main

/* -------------------------------------------------------------------------
 * Test functions
 * ---------------------------------------------------------------------- */

static void test_fmtTimeDiff()
{
    // Sub-millisecond, scaled*1e6 < 10: 0.000001s → 1.0us (%.2lf → "1.00us")
    ASSERT_STR_EQ(fmtTimeDiff(0.000001), "1.00us");

    // Sub-millisecond, scaled*1e6 in [10,100): 0.0000123s → 12.3us ("12.3us")
    ASSERT_STR_EQ(fmtTimeDiff(0.0000123), "12.3us");

    // Sub-millisecond, scaled*1e6 >= 100: 0.000456s → 456us (" %.0lf" → " 456us")
    ASSERT_STR_EQ(fmtTimeDiff(0.000456), " 456us");

    // Exactly 1ms boundary: scaled*1e3 = 1.0 (%.2lf → "1.00ms")
    ASSERT_STR_EQ(fmtTimeDiff(0.001), "1.00ms");

    // Mid-millisecond, scaled in [10,100): 0.0123s → 12.3ms ("12.3ms")
    ASSERT_STR_EQ(fmtTimeDiff(0.0123), "12.3ms");

    // Sub-second, scaled >= 100: 0.5s → 500ms (" %.0lf" → " 500ms")
    ASSERT_STR_EQ(fmtTimeDiff(0.5), " 500ms");

    // Exactly 1s boundary: dt stays 1.0, prefix="" (%.2lf → "1.00s")
    ASSERT_STR_EQ(fmtTimeDiff(1.0), "1.00s");

    // ~10s boundary: 9.99s uses %.2lf, 10.0s switches to %.1lf
    ASSERT_STR_EQ(fmtTimeDiff(9.99), "9.99s");
    ASSERT_STR_EQ(fmtTimeDiff(10.0), "10.0s");

    // ~100s boundary: 99.9s uses %.1lf, 100.0s switches to " %.0lf" (leading space)
    ASSERT_STR_EQ(fmtTimeDiff(99.9), "99.9s");
    ASSERT_STR_EQ(fmtTimeDiff(100.0), " 100s");
}
REGISTER_TEST(test_fmtTimeDiff);

static void test_printnz()
{
    // Zero input → empty string (condition is v > 0)
    ASSERT_STR_EQ(printnz(0, " packets, "), "");

    // Positive values → concatenation of decimal and suffix
    ASSERT_STR_EQ(printnz(5, " no TS opt, "), "5 no TS opt, ");
    ASSERT_STR_EQ(printnz(1234, " packets, "), "1234 packets, ");

    // Negative value → empty string (v > 0 is false)
    ASSERT_STR_EQ(printnz(-7, " no TS opt, "), "");
}
REGISTER_TEST(test_printnz);

/* -------------------------------------------------------------------------
 * Helpers for building keys in tests.
 * ---------------------------------------------------------------------- */

static FlowKey makeFlow4(uint8_t s_a, uint8_t s_b, uint8_t s_c, uint8_t s_d,
                         uint8_t d_a, uint8_t d_b, uint8_t d_c, uint8_t d_d,
                         uint16_t sport, uint16_t dport)
{
    FlowKey k;
    k.srcIP = {{s_a, s_b, s_c, s_d}};
    k.dstIP = {{d_a, d_b, d_c, d_d}};
    k.sport = sport;
    k.dport = dport;
    k.af = 4;
    return k;
}

static TsKey makeTs4(uint8_t s_a, uint8_t s_b, uint8_t s_c, uint8_t s_d,
                     uint8_t d_a, uint8_t d_b, uint8_t d_c, uint8_t d_d,
                     uint16_t sport, uint16_t dport, uint32_t tsv)
{
    TsKey k;
    k.flow = makeFlow4(s_a, s_b, s_c, s_d, d_a, d_b, d_c, d_d, sport, dport);
    k.tsval = tsv;
    return k;
}

/* -------------------------------------------------------------------------
 * FlowKey / TsKey / CRC32Hash invariants
 * ---------------------------------------------------------------------- */

static void test_flowkey_padding()
{
    // Same logical key constructed via two independent default-init paths
    // must be byte-identical. If padding leaks stack garbage, this fails.
    FlowKey k1 = makeFlow4(10, 0, 0, 1, 10, 0, 0, 2, 1234, 80);
    FlowKey k2 = makeFlow4(10, 0, 0, 1, 10, 0, 0, 2, 1234, 80);

    ASSERT_EQ(std::memcmp(&k1, &k2, sizeof(FlowKey)), 0);
    ASSERT_EQ(k1 == k2, true);

    CRC32Hash h;
    ASSERT_EQ(h(k1), h(k2));
    // dstIP sits in the second 8-byte word; a change there must reach the hash.
    ASSERT_TRUE(h(k1) != h(makeFlow4(10, 0, 0, 1, 10, 0, 0, 3, 1234, 80)));

    // The pad bytes themselves: walk from `af` forward and verify all-zero.
    const uint8_t* p = reinterpret_cast<const uint8_t*>(&k1);
    // af is at offset 16+16+2+2 = 36; pad starts at 37
    for (size_t i = 37; i < sizeof(FlowKey); ++i) {
        ASSERT_EQ((int)p[i], 0);
    }

    // Same for TsKey: tsval at offset 40-43, pad at 44-47.
    TsKey t1 = makeTs4(10, 0, 0, 1, 10, 0, 0, 2, 1234, 80, 555);
    const uint8_t* tp = reinterpret_cast<const uint8_t*>(&t1);
    for (size_t i = 44; i < sizeof(TsKey); ++i) {
        ASSERT_EQ((int)tp[i], 0);
    }
}
REGISTER_TEST(test_flowkey_padding);

static void test_flowkey_reversed()
{
    FlowKey k = makeFlow4(10, 0, 0, 1, 192, 168, 1, 1, 12345, 443);
    FlowKey r = k.reversed();

    ASSERT_EQ(r.srcIP == k.dstIP, true);
    ASSERT_EQ(r.dstIP == k.srcIP, true);
    ASSERT_EQ((int)r.sport, (int)k.dport);
    ASSERT_EQ((int)r.dport, (int)k.sport);
    ASSERT_EQ((int)r.af,    (int)k.af);

    // round-trip: reversed().reversed() == original (byte-exact)
    FlowKey rr = r.reversed();
    ASSERT_EQ(std::memcmp(&rr, &k, sizeof(FlowKey)), 0);
}
REGISTER_TEST(test_flowkey_reversed);

static void test_flowkey_v4_v6_disambig()
{
    // Same first 4 IP bytes; only `af` differs. memcmp must NOT report equal.
    // Without the af field, a v4 key 1.2.3.4 and a v6 key starting 01:02:03:04::
    // would collide (both have zero in the trailing 12 bytes for v4).
    FlowKey v4;
    v4.srcIP = {{1, 2, 3, 4}};
    v4.dstIP = {{5, 6, 7, 8}};
    v4.sport = 100;
    v4.dport = 200;
    v4.af = 4;

    FlowKey v6 = v4;     // copy entire struct including padding
    v6.af = 6;           // only difference

    ASSERT_EQ(v4 == v6, false);

    CRC32Hash h;
    ASSERT_TRUE(h(v4) != h(v6));
}
REGISTER_TEST(test_flowkey_v4_v6_disambig);

static void test_ipToStr_v4()
{
    auto fmt = [](uint8_t a, uint8_t b, uint8_t c, uint8_t d) -> std::string {
        std::array<uint8_t, 16> bytes{};
        bytes[0] = a; bytes[1] = b; bytes[2] = c; bytes[3] = d;
        IpStr s = ipToStr(bytes, 4);
        return std::string(s.data());
    };

    ASSERT_STR_EQ(fmt(0,   0,   0,   0),   "0.0.0.0");
    ASSERT_STR_EQ(fmt(255, 255, 255, 255), "255.255.255.255");
    ASSERT_STR_EQ(fmt(192, 168, 1,   1),   "192.168.1.1");
    ASSERT_STR_EQ(fmt(10,  0,   0,   1),   "10.0.0.1");
    ASSERT_STR_EQ(fmt(8,   8,   8,   8),   "8.8.8.8");
}
REGISTER_TEST(test_ipToStr_v4);

static void test_ipToStr_v6()
{
    auto fmt = [](std::array<uint8_t, 16> bytes) -> std::string {
        IpStr s = ipToStr(bytes, 6);
        return std::string(s.data());
    };

    // ::
    ASSERT_STR_EQ(fmt({{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0}}), "::");
    // ::1
    ASSERT_STR_EQ(fmt({{0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1}}), "::1");
    // ::ffff:1.2.3.4 — IPv4-mapped IPv6; inet_ntop renders the v4 dotted suffix
    ASSERT_STR_EQ(fmt({{0,0,0,0,0,0,0,0,0,0,0xff,0xff,1,2,3,4}}), "::ffff:1.2.3.4");
    // 2001:db8:: (full first hextet, rest zero)
    ASSERT_STR_EQ(fmt({{0x20,0x01,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,0}}), "2001:db8::");
    // fe80::1
    ASSERT_STR_EQ(fmt({{0xfe,0x80,0,0,0,0,0,0,0,0,0,0,0,0,0,1}}), "fe80::1");
}
REGISTER_TEST(test_ipToStr_v6);

static void test_seq_compare_wrap()
{
    // Identity / adjacent
    ASSERT_EQ(seq_lt(1u, 2u), true);
    ASSERT_EQ(seq_lt(2u, 1u), false);
    ASSERT_EQ(seq_lt(5u, 5u), false);
    ASSERT_EQ(seq_geq(5u, 5u), true);
    ASSERT_EQ(seq_geq(6u, 5u), true);
    ASSERT_EQ(seq_geq(4u, 5u), false);

    // Wrap: a just below 2^32, b just above 0. a < b in stream order.
    const uint32_t near_max = 0xFFFFFFFEu;
    const uint32_t small    = 0x00000002u;
    ASSERT_EQ(seq_lt(near_max, small), true);
    ASSERT_EQ(seq_geq(small, near_max), true);

    // Half-window edge case: a and b are exactly 2^31 apart. RFC 1323 leaves
    // this undefined. int32_t(a - b) = INT32_MIN: seq_lt(a,b) treats it as
    // "less than" (INT32_MIN < 0 is true). Symmetrically, seq_geq(b, a)
    // computes int32_t(b - a) = INT32_MIN >= 0, which is false — so
    // seq_geq is NOT the boolean negation of seq_lt at this exact boundary.
    // Both assertions lock the current implementation behavior.
    const uint32_t a = 0x10000000u;
    const uint32_t b = a + 0x80000000u; // exactly 2^31 ahead
    ASSERT_EQ(seq_lt(a, b), true);
    ASSERT_EQ(seq_geq(b, a), false);
}
REGISTER_TEST(test_seq_compare_wrap);

/* -------------------------------------------------------------------------
 * addTS / cleanUp
 * ---------------------------------------------------------------------- */

static void test_addTS()
{
    // --- Scenario 1: first-write-wins ---
    tsTbl.clear();
    tsDropped = 0;

    TsKey k = makeTs4(10, 0, 0, 1, 10, 0, 0, 2, 1, 2, 1000);
    addTS(k, tsInfo{1.0, 0, 0});
    addTS(k, tsInfo{2.0, 0, 0});

    ASSERT_EQ(tsTbl.at(k).t, 1.0);     // first write preserved
    ASSERT_EQ(tsTbl.size(), (size_t)1); // no duplicate entry

    tsTbl.clear();
    tsDropped = 0;

    // --- Scenario 2: drop-at-cap ---
    size_t savedMax = maxTSvals;
    maxTSvals = 5;

    for (size_t i = 0; i < maxTSvals; ++i) {
        TsKey kfill = makeTs4((uint8_t)i, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        tsTbl.emplace(kfill, tsInfo{0.0, 0, 0});
    }
    ASSERT_EQ(tsTbl.size(), maxTSvals);

    TsKey ovr = makeTs4(99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    addTS(ovr, tsInfo{99.0, 0, 0});

    ASSERT_EQ(tsDropped, 1);
    ASSERT_EQ(tsTbl.count(ovr), (size_t)0);
    ASSERT_EQ(tsTbl.size(), maxTSvals);

    tsTbl.clear();
    maxTSvals = savedMax;
}
REGISTER_TEST(test_addTS);

static void test_addTS_no_leak_on_duplicate()
{
    // The pre-rewrite addTS() leaked tsInfo* on the duplicate-key path
    // (TODO #2). With by-value storage there's no pointer to leak — the
    // leak is structurally impossible. This test asserts the observable
    // consequences: duplicates don't grow size, and first-write wins.
    tsTbl.clear();
    tsDropped = 0;

    TsKey k = makeTs4(10, 0, 0, 1, 10, 0, 0, 2, 1, 2, 1000);
    addTS(k, tsInfo{1.0, 100, 50});
    addTS(k, tsInfo{2.0, 200, 60});   // duplicate
    addTS(k, tsInfo{3.0, 300, 70});   // duplicate

    ASSERT_EQ(tsTbl.size(), (size_t)1);
    ASSERT_EQ(tsTbl.at(k).t, 1.0);
    ASSERT_EQ(tsTbl.at(k).fBytes, 100.0);  // payload from first write
    ASSERT_EQ(tsTbl.at(k).dBytes, 50.0);
    ASSERT_EQ(tsDropped, 0);

    tsTbl.clear();
}
REGISTER_TEST(test_addTS_no_leak_on_duplicate);

static void test_cleanUp()
{
    // -----------------------------------------------------------------
    // Scenario 1: tsTbl stale eviction
    // cleanUp uses the global capTm for the age check:
    //   capTm - abs(ti->t) > tsvalMaxAge  →  evict
    // -----------------------------------------------------------------
    tsTbl.clear();
    flows.clear();
    flowCnt = 0;

    capTm = 100.0;
    TsKey stale = makeTs4(10, 0, 0, 1, 10, 0, 0, 2, 1, 2, 1);
    TsKey fresh = makeTs4(10, 0, 0, 1, 10, 0, 0, 2, 1, 2, 2);
    TsKey used  = makeTs4(10, 0, 0, 1, 10, 0, 0, 2, 1, 2, 3);
    // age = 100 - 85 = 15 > 10  →  evicted
    tsTbl[stale] = tsInfo{85.0, 0.0, 0.0};
    // age = 100 - 95 = 5 < 10   →  survives
    tsTbl[fresh] = tsInfo{95.0, 0.0, 0.0};
    // negative t means "already used"; abs(-88)=88, age = 100-88 = 12 > 10 → evicted
    tsTbl[used]  = tsInfo{-88.0, 0.0, 0.0};

    cleanUp(100.0);

    ASSERT_EQ(tsTbl.count(stale), 0u);
    ASSERT_EQ(tsTbl.count(used),  0u);
    ASSERT_EQ(tsTbl.count(fresh), 1u);

    tsTbl.clear();

    // -----------------------------------------------------------------
    // Scenario 2: flow idle eviction
    // cleanUp(n) evicts flows where  n - fr->last_tm > flowMaxIdle
    // flowMaxIdle = 300.0, so strictly-greater is the boundary:
    //   idle == 300  →  survives  (not >)
    //   idle == 301  →  evicted
    // -----------------------------------------------------------------
    flows.clear();
    flowCnt = 0;

    FlowKey f1 = makeFlow4(10, 0, 0, 1, 10, 0, 0, 2, 1, 2);
    flowRec* fr1 = allocFlowRec();
    fr1->last_tm = 500.0;
    flows[f1] = fr1;

    FlowKey f2 = makeFlow4(10, 0, 0, 1, 10, 0, 0, 3, 1, 3);
    flowRec* fr2 = allocFlowRec();
    fr2->last_tm = 499.0;
    flows[f2] = fr2;

    flowCnt = 2;

    cleanUp(800.0);

    ASSERT_EQ(flows.count(f1), 1u);   // idle == 300, survives
    ASSERT_EQ(flows.count(f2), 0u);   // idle == 301, evicted
    ASSERT_EQ(freeFlowRecs == fr2, true);
    ASSERT_EQ(flowCnt, 1);

    freeFlowRec(flows[f1]);
    flows.clear();
    flowCnt = 0;
}
REGISTER_TEST(test_cleanUp);

static void test_flowRec_pool_recycles_reset_records()
{
    // More than one block, so the pool has to grow while records are live.
    std::vector<flowRec*> recs;
    for (size_t i = 0; i < FLOW_BLOCK_RECS + 1; ++i) {
        recs.push_back(allocFlowRec());
    }
    std::vector<flowRec*> sorted(recs);
    std::sort(sorted.begin(), sorted.end());
    ASSERT_EQ(std::adjacent_find(sorted.begin(), sorted.end()) == sorted.end(), true);

    // Dirty every field of an expired record; reuse must hand back defaults.
    flowRec* used = recs.back();
    recs.pop_back();
    used->last_tm = used->bytesSnt = used->bytesDep = used->lstBytesSnt = 7.;
    used->min = used->outstanding_time = used->window_start = 7.;
    used->outstanding_end = used->high_seq = used->n_samples = 7;
    used->revFlow = used->tsCapable = used->classified = true;
    used->high_seq_init = used->retx_flag = used->closed = true;
    freeFlowRec(used);

    flowRec* fr = allocFlowRec();
    ASSERT_EQ(fr == used, true);
    ASSERT_EQ(fr->last_tm, 0.);
    ASSERT_EQ(fr->bytesSnt, 0.);
    ASSERT_EQ(fr->bytesDep, 0.);
    ASSERT_EQ(fr->lstBytesSnt, 0.);
    ASSERT_EQ(fr->min, 1e30);
    ASSERT_EQ(fr->outstanding_time, 0.);
    ASSERT_EQ(fr->window_start, 0.);
    ASSERT_EQ(fr->outstanding_end, 0u);
    ASSERT_EQ(fr->high_seq, 0u);
    ASSERT_EQ(fr->n_samples, 0u);
    ASSERT_EQ(fr->revFlowRec == nullptr, true);
    ASSERT_EQ(fr->revFlow || fr->tsCapable || fr->classified, false);
    ASSERT_EQ(fr->high_seq_init || fr->retx_flag || fr->closed, false);

    freeFlowRec(fr);
    for (flowRec* rec : recs) freeFlowRec(rec);
}
REGISTER_TEST(test_flowRec_pool_recycles_reset_records);

/* -------------------------------------------------------------------------
 * emit_aggregated — formats one row to stdout in the -a / --aggregate
 * 9-field schema. Captures stdout via dup2 so we can assert the bytes.
 * ---------------------------------------------------------------------- */
#include <fcntl.h>
#include <unistd.h>

static std::string capture_stdout(std::function<void()> fn)
{
    fflush(stdout);
    int saved_fd = dup(fileno(stdout));
    FILE* tmp = tmpfile();
    if (!tmp) { perror("tmpfile"); return ""; }
    dup2(fileno(tmp), fileno(stdout));

    fn();

    fflush(stdout);
    dup2(saved_fd, fileno(stdout));
    close(saved_fd);

    rewind(tmp);
    char buf[1024];
    size_t n = fread(buf, 1, sizeof(buf) - 1, tmp);
    buf[n] = 0;
    fclose(tmp);
    return std::string(buf);
}

static void test_emit_aggregated_format()
{
    flowRec fr;
    fr.last_tm    = 12.345;
    fr.min        = 0.005;
    fr.n_samples  = 7;
    fr.tsCapable  = true;

    FlowKey fk = makeFlow4(192, 168, 1, 1, 10, 0, 0, 1, 1234, 80);

    int64_t saved_off = offTm;
    std::string saved_node = node;
    offTm = 1700000000;
    node = "testhost";

    std::string out = capture_stdout([&]() { emit_aggregated(&fr, fk); });

    offTm = saved_off;
    node = saved_node;

    ASSERT_STR_EQ(out,
        "1700000012.345000 0.005000 7 192.168.1.1 1234 10.0.0.1 80 testhost t\n");
}
REGISTER_TEST(test_emit_aggregated_format);

static void test_emit_aggregated_seq_tag()
{
    flowRec fr;
    fr.last_tm    = 5.0;
    fr.min        = 0.012;
    fr.n_samples  = 3;
    fr.tsCapable  = false;     // SEQ-only flow

    FlowKey fk = makeFlow4(10, 0, 0, 1, 10, 0, 0, 2, 1, 2);

    int64_t saved_off = offTm;
    std::string saved_node = node;
    offTm = 0;
    node = "h";

    std::string out = capture_stdout([&]() { emit_aggregated(&fr, fk); });

    offTm = saved_off;
    node = saved_node;

    ASSERT_STR_EQ(out,
        "5.000000 0.012000 3 10.0.0.1 1 10.0.0.2 2 h s\n");
}
REGISTER_TEST(test_emit_aggregated_seq_tag);

static void test_emit_human_format()
{
    // Pin TZ so the %T value is deterministic across CI hosts.
    setenv("TZ", "UTC", 1);
    tzset();

    flowRec fr;
    fr.last_tm = 0;
    fr.min     = 0.012;     // 12.0ms

    FlowKey fk = makeFlow4(192, 168, 1, 1, 10, 0, 0, 1, 1234, 80);

    // Save / set globals
    int64_t saved_off       = offTm;
    bool    saved_machine   = machineReadable;
    bool    saved_extended  = extendedMachineOutput;
    double  saved_capTm     = capTm;
    machineReadable = false;
    extendedMachineOutput = false;
    // Unix time 1700000000 = 2023-11-14 22:13:20 UTC.
    // emit() reads capTm + offTm to form the wall-clock second.
    offTm = 1700000000;
    capTm = 0.0;

    // Three calls: first two share an integer second (cache populate + cache hit),
    // third advances capTm by 1.0 to force a cache invalidation.  A bug that
    // short-circuited the cache (always reusing tbuff) would still pass the
    // first two lines but fail the third with "22:13:20" instead of "22:13:21".
    std::string out = capture_stdout([&]() {
        capTm = 0.0;
        emit(0.025, &fr, fk, 0, 0, 0, 't');
        emit(0.030, &fr, fk, 0, 0, 0, 's');
        capTm = 1.0;
        emit(0.040, &fr, fk, 0, 0, 0, 't');
    });

    // Restore globals
    offTm = saved_off;
    machineReadable = saved_machine;
    extendedMachineOutput = saved_extended;
    capTm = saved_capTm;

    // Expected exact bytes — exercises both the printf format and the %T value.
    // Format from emit() human branch: "%s %s %s %s:%u+%s:%u [%c]\n"
    // fmtTimeDiff(0.025) = "25.0ms", fmtTimeDiff(0.030) = "30.0ms",
    // fmtTimeDiff(0.040) = "40.0ms", fmtTimeDiff(0.012) = "12.0ms".
    ASSERT_STR_EQ(out,
        "22:13:20 25.0ms 12.0ms 192.168.1.1:1234+10.0.0.1:80 [t]\n"
        "22:13:20 30.0ms 12.0ms 192.168.1.1:1234+10.0.0.1:80 [s]\n"
        "22:13:21 40.0ms 12.0ms 192.168.1.1:1234+10.0.0.1:80 [t]\n");
}
REGISTER_TEST(test_emit_human_format);

static void test_cleanUp_closed_emits_and_deletes()
{
    flows.clear();
    tsTbl.clear();
    flowCnt = 0;
    aggregatedRows = 0;

    // Save & set globals
    int64_t saved_off = offTm;
    std::string saved_node = node;
    bool saved_agg = aggregateOutput;
    offTm = 0;
    node = "h";
    aggregateOutput = true;
    capTm = 100.0;

    // Closed flow with samples — should emit + delete
    FlowKey f1 = makeFlow4(10, 0, 0, 1, 10, 0, 0, 2, 1, 2);
    flowRec* fr1 = allocFlowRec();
    fr1->last_tm = 50.0;
    fr1->min = 0.001;
    fr1->n_samples = 4;
    fr1->closed = true;
    fr1->tsCapable = true;
    fr1->window_start = 10.0;
    flows[f1] = fr1;
    flowCnt = 1;

    // Closed flow with no samples — should silently delete (no emit)
    FlowKey f2 = makeFlow4(10, 0, 0, 3, 10, 0, 0, 4, 1, 2);
    flowRec* fr2 = allocFlowRec();
    fr2->last_tm = 50.0;
    fr2->min = 1e30;
    fr2->n_samples = 0;
    fr2->closed = true;
    flows[f2] = fr2;
    flowCnt = 2;

    std::string out = capture_stdout([&]() { cleanUp(capTm); });

    // Both deleted
    ASSERT_EQ(flows.count(f1), 0u);
    ASSERT_EQ(flows.count(f2), 0u);
    ASSERT_EQ(flowCnt, 0);
    ASSERT_EQ(aggregatedRows, 1);

    // Output: exactly one line for f1
    int newlines = 0;
    for (char c : out) if (c == '\n') ++newlines;
    ASSERT_EQ(newlines, 1);

    // Restore
    offTm = saved_off;
    node = saved_node;
    aggregateOutput = saved_agg;
}
REGISTER_TEST(test_cleanUp_closed_emits_and_deletes);

static void test_cleanUp_idle_with_samples_emits()
{
    flows.clear();
    flowCnt = 0;
    aggregatedRows = 0;

    int64_t saved_off = offTm;
    std::string saved_node = node;
    bool saved_agg = aggregateOutput;
    offTm = 0;
    node = "h";
    aggregateOutput = true;
    capTm = 1000.0;

    // Idle flow with samples — emits + deletes.
    // flowMaxIdle = 300 by default; idle = 1000 - 600 = 400 > 300.
    FlowKey f = makeFlow4(10, 0, 0, 1, 10, 0, 0, 2, 1, 2);
    flowRec* fr = allocFlowRec();
    fr->last_tm = 600.0;
    fr->min = 0.002;
    fr->n_samples = 5;
    fr->tsCapable = true;
    flows[f] = fr;
    flowCnt = 1;

    std::string out = capture_stdout([&]() { cleanUp(capTm); });

    ASSERT_EQ(flows.count(f), 0u);
    ASSERT_EQ(flowCnt, 0);
    ASSERT_EQ(aggregatedRows, 1);
    int newlines = 0;
    for (char c : out) if (c == '\n') ++newlines;
    ASSERT_EQ(newlines, 1);

    offTm = saved_off;
    node = saved_node;
    aggregateOutput = saved_agg;
}
REGISTER_TEST(test_cleanUp_idle_with_samples_emits);

static void test_cleanUp_idle_zero_samples_silent_delete()
{
    flows.clear();
    flowCnt = 0;
    aggregatedRows = 0;

    bool saved_agg = aggregateOutput;
    aggregateOutput = true;
    capTm = 1000.0;

    // Idle flow with zero samples — silently deleted, no emit.
    FlowKey f = makeFlow4(10, 0, 0, 1, 10, 0, 0, 2, 1, 2);
    flowRec* fr = allocFlowRec();
    fr->last_tm = 600.0;
    fr->n_samples = 0;
    flows[f] = fr;
    flowCnt = 1;

    std::string out = capture_stdout([&]() { cleanUp(capTm); });

    ASSERT_EQ(flows.count(f), 0u);
    ASSERT_EQ(flowCnt, 0);
    ASSERT_EQ(aggregatedRows, 0);
    ASSERT_STR_EQ(out, "");

    aggregateOutput = saved_agg;
}
REGISTER_TEST(test_cleanUp_idle_zero_samples_silent_delete);

static void test_cleanUp_age_cap_resets_window_keeps_tcp_state()
{
    flows.clear();
    flowCnt = 0;
    aggregatedRows = 0;

    int64_t saved_off = offTm;
    std::string saved_node = node;
    bool saved_agg = aggregateOutput;
    double saved_age = flowMaxAge;
    offTm = 0;
    node = "h";
    aggregateOutput = true;
    flowMaxAge = 100.;     // small for the test
    capTm = 200.0;

    // Active flow — packets recent, but window started long ago.
    FlowKey f = makeFlow4(10, 0, 0, 1, 10, 0, 0, 2, 1, 2);
    flowRec* fr = allocFlowRec();
    fr->last_tm = 195.0;        // recent — not idle
    fr->window_start = 50.0;    // 200 - 50 = 150 > flowMaxAge (100): cap fires
    fr->min = 0.003;
    fr->n_samples = 9;
    fr->tsCapable = true;
    // Some TCP state we expect to be preserved:
    fr->high_seq = 12345;
    fr->high_seq_init = true;
    fr->outstanding_end = 67890;
    fr->outstanding_time = 195.0;
    fr->bytesSnt = 1000.0;
    fr->lstBytesSnt = 800.0;
    flows[f] = fr;
    flowCnt = 1;

    std::string out = capture_stdout([&]() { cleanUp(capTm); });

    // Flow still in table
    ASSERT_EQ(flows.count(f), 1u);
    ASSERT_EQ(flowCnt, 1);
    ASSERT_EQ(aggregatedRows, 1);
    int newlines = 0;
    for (char c : out) if (c == '\n') ++newlines;
    ASSERT_EQ(newlines, 1);

    flowRec* alive = flows[f];
    // Aggregator state reset:
    ASSERT_EQ((int)alive->n_samples, 0);
    ASSERT_EQ(alive->min, 1e30);
    ASSERT_EQ(alive->window_start, capTm);
    ASSERT_EQ(alive->lstBytesSnt, alive->bytesSnt);
    // TCP state preserved:
    ASSERT_EQ((int)alive->high_seq, 12345);
    ASSERT_EQ(alive->high_seq_init, true);
    ASSERT_EQ((int)alive->outstanding_end, 67890);
    ASSERT_EQ(alive->outstanding_time, 195.0);
    ASSERT_EQ(alive->bytesSnt, 1000.0);

    freeFlowRec(flows[f]);
    flows.clear();
    flowCnt = 0;
    offTm = saved_off;
    node = saved_node;
    aggregateOutput = saved_agg;
    flowMaxAge = saved_age;
}
REGISTER_TEST(test_cleanUp_age_cap_resets_window_keeps_tcp_state);

static void test_cleanUp_age_cap_skipped_in_non_agg_mode()
{
    // Bit-for-bit guarantee: in non-aggregator modes (-e, -m, human), an
    // age-cap-eligible flow must not be reset. fr->min and fr->lstBytesSnt
    // are visible in -e output; resetting them mid-flow would corrupt
    // the running minRTT and pBytes columns.
    flows.clear();
    flowCnt = 0;
    aggregatedRows = 0;

    bool saved_agg = aggregateOutput;
    double saved_age = flowMaxAge;
    aggregateOutput = false;     // non-agg mode
    flowMaxAge = 100.;           // small for the test
    capTm = 200.0;

    FlowKey f = makeFlow4(10, 0, 0, 1, 10, 0, 0, 2, 1, 2);
    flowRec* fr = allocFlowRec();
    fr->last_tm = 195.0;          // recent — not idle
    fr->window_start = 50.0;      // 200 - 50 = 150 > flowMaxAge (100)
    fr->min = 0.003;
    fr->n_samples = 9;
    fr->bytesSnt = 1000.0;
    fr->lstBytesSnt = 800.0;
    flows[f] = fr;
    flowCnt = 1;

    std::string out = capture_stdout([&]() { cleanUp(capTm); });

    // No emit, no reset — flow untouched in non-agg mode.
    ASSERT_EQ(aggregatedRows, 0);
    ASSERT_STR_EQ(out, "");
    flowRec* alive = flows[f];
    ASSERT_EQ(alive->min, 0.003);                // untouched
    ASSERT_EQ(alive->lstBytesSnt, 800.0);        // untouched
    ASSERT_EQ(alive->window_start, 50.0);        // untouched
    ASSERT_EQ((int)alive->n_samples, 9);         // untouched

    freeFlowRec(flows[f]);
    flows.clear();
    flowCnt = 0;
    aggregateOutput = saved_agg;
    flowMaxAge = saved_age;
}
REGISTER_TEST(test_cleanUp_age_cap_skipped_in_non_agg_mode);

static void test_cleanUp_age_cap_disabled_when_zero()
{
    flows.clear();
    flowCnt = 0;
    aggregatedRows = 0;

    bool saved_agg = aggregateOutput;
    double saved_age = flowMaxAge;
    aggregateOutput = true;
    flowMaxAge = 0.;       // disabled
    capTm = 1e9;           // very large

    FlowKey f = makeFlow4(10, 0, 0, 1, 10, 0, 0, 2, 1, 2);
    flowRec* fr = allocFlowRec();
    fr->last_tm = 1e9 - 1.;     // recent
    fr->window_start = 0.0;     // long-ago — would cap-fire if cap were enabled
    fr->n_samples = 5;
    flows[f] = fr;
    flowCnt = 1;

    std::string out = capture_stdout([&]() { cleanUp(capTm); });

    // No emit, no reset.
    ASSERT_EQ(aggregatedRows, 0);
    ASSERT_STR_EQ(out, "");
    ASSERT_EQ(flows[f]->window_start, 0.0);   // untouched
    ASSERT_EQ((int)flows[f]->n_samples, 5);

    freeFlowRec(flows[f]);
    flows.clear();
    flowCnt = 0;
    aggregateOutput = saved_agg;
    flowMaxAge = saved_age;
}
REGISTER_TEST(test_cleanUp_age_cap_disabled_when_zero);

static void test_cleanUp_flush_all_drains_active_flows()
{
    flows.clear();
    flowCnt = 0;
    aggregatedRows = 0;

    int64_t saved_off = offTm;
    std::string saved_node = node;
    bool saved_agg = aggregateOutput;
    offTm = 0;
    node = "h";
    aggregateOutput = true;
    capTm = 100.0;

    // Three active (non-idle, non-closed, no age-cap) flows.
    // f1, f2 have samples (should emit), f3 has zero (silent delete).
    FlowKey f1 = makeFlow4(10, 0, 0, 1, 10, 0, 0, 2, 1, 2);
    flowRec* fr1 = allocFlowRec();
    fr1->last_tm = 99.0; fr1->min = 0.001; fr1->n_samples = 3; fr1->tsCapable = true;
    flows[f1] = fr1;

    FlowKey f2 = makeFlow4(10, 0, 0, 3, 10, 0, 0, 4, 3, 4);
    flowRec* fr2 = allocFlowRec();
    fr2->last_tm = 99.5; fr2->min = 0.002; fr2->n_samples = 7; fr2->tsCapable = false;
    flows[f2] = fr2;

    FlowKey f3 = makeFlow4(10, 0, 0, 5, 10, 0, 0, 6, 5, 6);
    flowRec* fr3 = allocFlowRec();
    fr3->last_tm = 99.0; fr3->n_samples = 0;
    flows[f3] = fr3;

    flowCnt = 3;

    std::string out = capture_stdout([&]() { cleanUp(capTm, /*flush_all=*/true); });

    // All three deleted. Two emitted.
    ASSERT_EQ(flows.size(), 0u);
    ASSERT_EQ(flowCnt, 0);
    ASSERT_EQ(aggregatedRows, 2);
    int newlines = 0;
    for (char c : out) if (c == '\n') ++newlines;
    ASSERT_EQ(newlines, 2);

    offTm = saved_off;
    node = saved_node;
    aggregateOutput = saved_agg;
}
REGISTER_TEST(test_cleanUp_flush_all_drains_active_flows);

static void test_cleanUp_slices_large_tables()
{
    const auto key = [](size_t i) {
        return makeFlow4(10, 0, uint8_t(i >> 8), uint8_t(i), 10, 1, 0, 1,
                         uint16_t(i >> 16), 80);
    };
    const auto addFlow = [&](size_t i, double last_tm) {
        flowRec* fr = allocFlowRec();
        fr->last_tm = last_tm;
        flows[key(i)] = fr;
        ++flowCnt;
    };
    const size_t nFlows = 3 * SWEEP_SLICE;
    const size_t nTs = SWEEP_SLICE + 1;
    const double saved_capTm = capTm;
    tsTbl.clear();
    flows.clear();
    flowCnt = 0;
    capTm = 1000.;

    // Every other flow is idle, every timestamp entry is stale.
    for (size_t i = 0; i < nFlows; ++i) addFlow(i, i % 2 ? 1000. : 1.);
    for (size_t i = 0; i < nTs; ++i) tsTbl[TsKey{key(i), 1}] = tsInfo{1., 0., 0.};

    // Entries added between slices must neither hide old ones nor extend the pass.
    size_t added = 0;
    for (int slice = 1; slice <= 3; ++slice) {
        const size_t before = flows.size();
        ASSERT_EQ(cleanUp(capTm), tsvalMaxAge / 3);
        ASSERT_EQ(before - flows.size(), SWEEP_SLICE / 2);
        ASSERT_EQ(tsTbl.size(), slice == 1 ? size_t(1) : size_t(0));
        if (slice < 3) {
            for (size_t i = 0; i < SWEEP_SLICE; ++i) addFlow(nFlows + added++, 1000.);
        }
    }
    size_t idle = 0;
    for (const auto& f : flows) idle += f.second->last_tm == 1.;
    ASSERT_EQ(idle, size_t(0));
    ASSERT_EQ(flows.size(), nFlows / 2 + added);
    ASSERT_EQ(size_t(flowCnt), flows.size());

    // A shutdown flush in mid-pass still drains everything.
    cleanUp(capTm);
    ASSERT_TRUE(flowsUnswept > 0);
    cleanUp(capTm, /*flush_all=*/true);
    ASSERT_EQ(flows.size(), size_t(0));
    ASSERT_EQ(flowCnt, 0);

    // Tables that fit in one slice are swept at once, a full interval apart.
    for (size_t i = 0; i < SWEEP_SLICE; ++i) addFlow(i, 1.);
    ASSERT_EQ(cleanUp(capTm), tsvalMaxAge);
    ASSERT_EQ(flows.size(), size_t(0));

    capTm = saved_capTm;
}
REGISTER_TEST(test_cleanUp_slices_large_tables);

/* -------------------------------------------------------------------------
 * process_packet: sizes come from the IP length field
 * ---------------------------------------------------------------------- */

// A rewound savefile that holds count copies of one frame, truncated to caplen bytes.
static FILE* makeSavefile(int linkType, const PDU::serialization_type& raw, size_t caplen,
                          int count = 1)
{
    FILE* fp = std::tmpfile();
    pcap_t* dead = pcap_open_dead(linkType, 65535);
    pcap_pkthdr h{};
    h.ts.tv_sec = 1;
    h.caplen = caplen;
    h.len = raw.size();
    u_char* dumper = reinterpret_cast<u_char*>(pcap_dump_fopen(dead, fp));
    while (count-- > 0) pcap_dump(dumper, &h, raw.data());
    pcap_close(dead);
    std::rewind(fp);
    return fp;
}

// Read one frame back through the capture path, truncated to caplen bytes.
static Packet replay(int linkType, const PDU::serialization_type& raw, size_t caplen)
{
    FileSniffer sniffer(makeSavefile(linkType, raw, caplen),
                        SnifferConfiguration());  // closes the file
    sniffer.set_pcap_sniffing_method(readPackets<pcap_loop>);
    Packet pkt = sniffer.next_packet();
    parsePending = false;
    return pkt;
}

static void test_truncated_ipv6_length_beyond_frame()
{
    EthernetII out = EthernetII() / IPv6("2001:db8::2", "2001:db8::1") / TCP(80, 1234) /
                     RawPDU(std::string(1000, 'x'));
    auto raw = out.serialize();
    const uint32_t payload = raw.size() - 14 - 40;
    const auto parses = [&raw](uint32_t length) {
        raw[18] = length >> 8;
        raw[19] = length & 0xff;
        return static_cast<bool>(replay(DLT_EN10MB, raw, SNAP_LEN));
    };
    ASSERT_TRUE(parses(payload));
    ASSERT_TRUE(!parses(payload + 1));
    malformed = 0;
}
REGISTER_TEST(test_truncated_ipv6_length_beyond_frame);

// Covers encapsulations that the built-in "tcp" filter keeps out of the pcap tests.
static void test_process_packet_wire_sizes()
{
    const int64_t saved_off = offTm;
    offTm = 0;
    IPv6 ext6("2001:db8::2", "2001:db8::1");
    const uint8_t dstopts[6] = {1, 4, 0, 0, 0, 0};
    ext6.add_header(IPv6::ext_header(IPv6::DESTINATION_ROUTING_OPTIONS,
                                     sizeof dstopts, dstopts));
    const IP v4("10.0.0.2", "10.0.0.1");
    const IPv6 v6("2001:db8::2", "2001:db8::1");

    const auto own = [](const PDU& p) { return std::shared_ptr<PDU>(p.clone()); };

    const struct {
        const char* name;
        std::shared_ptr<PDU> link;
        uint32_t payload;
        size_t captured;    // bytes kept of the frame, 0 for all
        double frame;
        uint8_t ipLen = 0;  // written over the IPv4 length field, 0 to keep it
        int linkType = DLT_EN10MB;
    } cases[] = {
        {"v4 cut",         own(EthernetII() / v4),             1000, SNAP_LEN, 1054.},
        {"v4 padded",      own(EthernetII() / v4),             1,    0,        60.},
        {"vlan cut",       own(EthernetII() / Dot1Q(7) / v4),  1000, SNAP_LEN, 1058.},
        {"vlan padded",    own(EthernetII() / Dot1Q(7) / v4),  1,    0,        60.},
        {"v4 in v6",       own(EthernetII() / v6 / v4),        1000, 0,        1094.},
        {"v6",             own(EthernetII() / v6),             1000, 0,        1074.},
        {"v6 cut",         own(EthernetII() / v6),             1000, SNAP_LEN, 1074.},
        {"v6 ext header",  own(EthernetII() / ext6),           1000, 0,        1082.},
        {"v6 ext header cut", own(EthernetII() / ext6),        1000, SNAP_LEN, 1082.},
        {"v6 vlan cut",    own(EthernetII() / Dot1Q(7) / v6),  1000, SNAP_LEN, 1078.},
        {"v6 qinq cut",    own(EthernetII() / Dot1Q(8) / Dot1Q(7) / v6), 1000, SNAP_LEN, 1082.},
        {"v6 cooked cut",  own(SLL() / v6),                    1000, SNAP_LEN, 1076., 0, DLT_LINUX_SLL},
        {"v6 cooked vlan cut", own(SLL() / Dot1Q(7) / v6),     1000, SNAP_LEN, 1080., 0, DLT_LINUX_SLL},
        {"v6 loopback cut", own(Loopback() / v6),              1000, SNAP_LEN, 1064., 0, DLT_NULL},
        {"v6 raw cut",     own(v6),                            1000, SNAP_LEN, 1060., 0, DLT_RAW},
        {"v4 short length", own(EthernetII() / v4),            0,    0,        60., 10},
    };

    for (const auto& c : cases) {
        std::unique_ptr<PDU> frame(c.link->clone());
        PDU& out = *frame;
        out /= TCP(80, 1234);
        out /= RawPDU(std::string(c.payload, 'x'));
        TCP& tcp = out.rfind_pdu<TCP>();
        tcp.seq(5000);
        tcp.flags(TCP::ACK);
        auto raw = out.serialize();
        if (c.ipLen) raw[17] = c.ipLen;
        const Packet pkt = replay(c.linkType, raw, c.captured ? c.captured : raw.size());
        if (!pkt) {
            std::fprintf(stderr, "  %s: rejected\n", c.name);
            ASSERT_TRUE(false);
            continue;
        }
        const PDU& parsed = *pkt.pdu();

        // The peer flow must exist, or the packet counts as one-directional.
        FlowKey fk;
        if (const IP* ip = parsed.find_pdu<IP>()) {
            const uint32_t s = ip->src_addr(), d = ip->dst_addr();
            std::memcpy(fk.srcIP.data(), &s, 4);
            std::memcpy(fk.dstIP.data(), &d, 4);
            fk.af = 4;
        } else {
            const IPv6Address s = v6.src_addr(), d = v6.dst_addr();
            std::copy(s.begin(), s.end(), fk.srcIP.begin());
            std::copy(d.begin(), d.end(), fk.dstIP.begin());
            fk.af = 6;
        }
        fk.sport = 1234;
        fk.dport = 80;
        flows[fk.reversed()] = allocFlowRec();

        process_packet(pkt);

        const auto it = flows.find(fk);
        const bool ok = it != flows.end() && it->second->bytesSnt == c.frame
                     && it->second->high_seq == (c.payload ? 5000 + c.payload : 0);
        if (!ok) {
            std::fprintf(stderr, "  %s: frame %g high_seq %u\n", c.name,
                         it == flows.end() ? -1. : it->second->bytesSnt,
                         it == flows.end() ? 0u : it->second->high_seq);
        }
        ASSERT_TRUE(ok);
        for (auto& f : flows) freeFlowRec(f.second);
        flows.clear();
        flowCnt = 0;
    }
    offTm = saved_off;
}
REGISTER_TEST(test_process_packet_wire_sizes);

/* -------------------------------------------------------------------------
 * Tests: captureLine
 * ---------------------------------------------------------------------- */

static void test_capture_line()
{
    CaptureTotals totals;
    ASSERT_STR_EQ(captureLine(totals, false),
                  "capture: 0 recv, 0 drop, 0 ifdrop (0.0% loss)\n");
    const auto read = [&totals](u_int recv, u_int drop, u_int ifdrop) {
        struct pcap_stat ps{};
        ps.ps_recv = recv;
        ps.ps_drop = drop;
        ps.ps_ifdrop = ifdrop;
        totals.add(ps);
    };
    read(1000, 250, 3);
    ASSERT_STR_EQ(captureLine(totals, false),
                  "capture: 1000 recv, 250 drop, 3 ifdrop (25.0% loss)\n");
    ASSERT_STR_EQ(captureLine(totals, true),
                  "capture: 1000 recv, 250 drop, 3 ifdrop (25.0% loss of all interface packets)\n");

    // Every counter wraps, received twice.
    read(4000000000u, 2000000000u, 4294967295u);
    read(3705032704u, 4000000000u, 4u);  // 8e9 recv, 4e9 drop
    read(3410065408u, 705032704u, 4u);   // 12e9 recv, 5e9 drop
    ASSERT_STR_EQ(captureLine(totals, false),
                  "capture: 12000000000 recv, 5000000000 drop, 4294967300 ifdrop (41.7% loss)\n");
}
REGISTER_TEST(test_capture_line);

static void test_periodic_capture_stats()
{
    static const struct {
        u_int recv, drop, ifdrop;
        int result;
        uint64_t totalRecv, totalDrop, totalIfdrop;
    } cases[] = {
        {4000000000u, 3000000000u, 4294967295u, 0, 4000000000u, 3000000000u, 4294967295u},
        // Every counter wraps.
        {705032704u, 5032704u, 4u, 0, 5000000000u, 4300000000u, 4294967300u},
        // A failed read leaves the totals alone.
        {800000000u, 6000000u, 5u, PCAP_ERROR, 5000000000u, 4300000000u, 4294967300u},
    };
    const PDU::serialization_type raw(64);
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* handle = pcap_fopen_offline(
        makeSavefile(DLT_EN10MB, raw, raw.size(), std::size(cases)), errbuf);  // closes the file

    captureTotals = {};
    for (const auto& c : cases) {
        fakeStats = {};
        fakeStats.ps_recv = c.recv;
        fakeStats.ps_drop = c.drop;
        fakeStats.ps_ifdrop = c.ifdrop;
        fakeStatsResult = c.result;

        alarmSeconds = 0;
        handleAlarm(SIGALRM);
        const int received = dispatchLivePackets(
            handle, 1, [](u_char*, const pcap_pkthdr*, const u_char*) {}, nullptr);

        ASSERT_EQ(received, 1);
        ASSERT_EQ(alarmSeconds, STATS_PERIOD_S);
        ASSERT_EQ(statsDue, 0);
        ASSERT_EQ(captureTotals.recv, c.totalRecv);
        ASSERT_EQ(captureTotals.drop, c.totalDrop);
        ASSERT_EQ(captureTotals.ifdrop, c.totalIfdrop);
    }

    pcap_close(handle);
    captureTotals = {};
    statsDue = 0;
}
REGISTER_TEST(test_periodic_capture_stats);

/* -------------------------------------------------------------------------
 * Test runner
 * ---------------------------------------------------------------------- */

int main()
{
    int run = 0;
    int failed = 0;

    for (auto& tc : g_tests) {
        g_current_test = tc.name;
        g_failures = 0;

        tc.fn();

        if (g_failures == 0) {
            std::printf("PASS %s\n", tc.name);
        } else {
            std::printf("FAIL %s (%d assertion(s) failed)\n", tc.name, g_failures);
            ++failed;
        }
        ++run;
    }

    std::printf("\n%d/%d unit tests passed\n", run - failed, run);
    return (failed > 0) ? 1 : 0;
}
