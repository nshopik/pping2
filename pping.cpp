/**********************************************************************
 pping - Pollere Basic Passive Ping

 Copyright (C) 2017  Kathleen Nichols, Pollere, Inc.

    This program is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License along
    with this program; if not, write to the Free Software Foundation, Inc.,
    51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.


 Usage:
    pping -i interfacename
 or
    pping -r pcapfilename
 
 Typing pping without arguments gives a list of available optional arguments.

 Computes the round trip delay captured packets experience between
 the packet capture point to a host and prints this information to
 standard output, per flow.

 pping is provided as sample code for a basic passive
 ping. It is NOT intended as production code.

 pping operates on TCP headers, v4 or v6. It requires the
 following:
 - time of packet capture
 - packet IP source, destination, sport, and dport
 - TSval and ERC from packet TCP timestamp option
 - both directions of a connection

 The core mechanism saves the first time a TSval is seen and matches it
 with the first time that value is seen as a ERC in the reverse direction.
 Every match produces a round trip time line printed on
 standard output with the format:
    packet capture time (time this round trip delay was observed)
    round trip delay
    shortest round trip delay seen so far for this flow 
    flow in the form:  srcIP:port+dstIP:port

 For continued live use, output may be redirected to a file or
 piped to some sort of display or summarization widget.

 More information on pping is available at pollere.net/pping
 
  ***********************************************************************/

#define __STDC_FORMAT_MACROS
#include <inttypes.h>
#include <getopt.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <grp.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#include <pcap.h>
#include <csignal>
#include <cstdlib>
#include <ctime>
#include <iostream>
#include <string>
#include <stdexcept>
#include "unordered_dense.h"   // flows/tsTbl use ankerl::unordered_dense (see decls)
#include <utility>
#include <cmath>
#include <algorithm>
#include <array>
#include <vector>
#include <cstring>
#include "tins/tins.h"
#include "tins/constants.h"

// CRC32C hardware intrinsic wrapper — one per arch.
// Allows a single unrolled loop in CRC32Hash to serve both x86_64 and aarch64.
#if defined(__x86_64__)
  #include <nmmintrin.h>
  // Belt-and-braces: catch a stripped -march that lost SSE4.2.
  #if !defined(__SSE4_2__)
    #error "pping2 needs SSE4.2 — build with -march=x86-64-v2 or higher"
  #endif
  static inline uint64_t crc32c_u64(uint64_t acc, uint64_t v) noexcept {
      return _mm_crc32_u64(acc, v);
  }
#elif defined(__aarch64__)
  #include <arm_acle.h>
  static inline uint64_t crc32c_u64(uint64_t acc, uint64_t v) noexcept {
      return __crc32cd(static_cast<uint32_t>(acc), v);
  }
#else
  #error "pping2 requires x86_64 (SSE4.2+) or aarch64 (ARMv8) with CRC32"
#endif

using namespace Tins;

// Packed POD key for flow lookup. Default member initializers zero the padding
// too — required so memcmp/CRC32Hash agree across construction sites.
struct FlowKey {
    std::array<uint8_t, 16> srcIP{};   // v4 in first 4 bytes, rest zero
    std::array<uint8_t, 16> dstIP{};
    uint16_t sport = 0;
    uint16_t dport = 0;
    uint8_t  af = 0;                   // 4 or 6 — disambiguates v4 from v6
    uint8_t  _pad[3] = {0, 0, 0};      // explicit pad — must remain zero

    bool operator==(const FlowKey& o) const noexcept {
        return std::memcmp(this, &o, sizeof(FlowKey)) == 0;
    }
    FlowKey reversed() const noexcept {
        FlowKey r;
        r.srcIP = dstIP;
        r.dstIP = srcIP;
        r.sport = dport;
        r.dport = sport;
        r.af = af;
        return r;
    }
};
static_assert(sizeof(FlowKey) == 40, "FlowKey size changed; tests rely on this");

// FlowKey + tsval. Same zero-pad invariant.
struct TsKey {
    FlowKey flow{};
    uint32_t tsval = 0;
    uint8_t  _pad[4] = {0, 0, 0, 0};

    bool operator==(const TsKey& o) const noexcept {
        return std::memcmp(this, &o, sizeof(TsKey)) == 0;
    }
};
static_assert(sizeof(TsKey) == 48, "TsKey size changed; tests rely on this");

// Hardware CRC32C over the raw bytes of T in 8-byte strides. Padding
// participates, hence the zero-pad invariant above.
struct CRC32Hash {
    template<class T>
    size_t operator()(const T& k) const noexcept {
        static_assert(sizeof(T) % 8 == 0,
                      "CRC32Hash requires key size to be a multiple of 8");
        const uint8_t* p = reinterpret_cast<const uint8_t*>(&k);
        uint64_t h = 0;
        for (size_t i = 0; i < sizeof(T); i += 8) {
            uint64_t w;
            std::memcpy(&w, p + i, 8);
            h = crc32c_u64(h, w);
        }
        return h;
    }
};

// Wrap-safe TCP sequence-number comparison. Treats a, b as points on a
// 2^32 cycle; correct as long as |a - b| < 2^31 (RFC 1323 PAWS bound).
static inline bool seq_lt(uint32_t a, uint32_t b) noexcept {
    return int32_t(a - b) < 0;
}
static inline bool seq_geq(uint32_t a, uint32_t b) noexcept {
    return int32_t(a - b) >= 0;
}

// Per-packet fields come first; keep the 4-byte fields and flags together.
struct flowRec {
    double last_tm{};
    double bytesSnt{};  // number of bytes sent through CP toward dst
                        // inbound-to-CP, or return, direction
    // Peer flowRec, nulled on peer expiry so it can never dangle. revFlow stays
    // sticky-true; revFlowRec does not. Links the freelist while the record is free.
    flowRec* revFlowRec{nullptr};

    // SEQ-path state (used in --mode seq and --mode hybrid for non-TS flows)
    uint32_t outstanding_end{0};   // expected ack; 0 = no measurement in flight
    uint32_t high_seq{0};          // highest seq+eff_len seen forward

    uint32_t n_samples = 0;        // RTT matches in current window; reset on age-cap

    bool     revFlow{};            //inidcates if a reverse flow has been seen
    bool     tsCapable{false};     // set once on the first packet, then never modified
    bool     classified{false};    // set once on the first packet, then never modified
    bool     high_seq_init{false}; // sentinel-safe across full uint32 range
    bool     retx_flag{false};     // strict Karn: invalidate sample if set
    bool     closed = false;       // FIN on this direction, or RST on either

    double   outstanding_time{0.}; // capTm at store
    double bytesDep{};  // set on RTT sample computation for the stream for which
                        // this flow is the "forward" or outbound-from-mp direction.
                        // It is the value of this bytes_snt when a TSval entry was made
                        // and is set when an RTT is computed for this stream by getting a
                        // match on TSval entry by reverse flow, i.e. the number of bytes
                        // departed through CP the last time an RTT was computed for this stream
    double min{1e30};   // current min value for capturepoint-to-source RTT
    double lstBytesSnt{};   //value of bytesSnt for flow at previous pping printing
    double window_start = 0.;      // capTm at flow creation or last age-cap reset
};
static_assert(sizeof(flowRec) == 88, "flowRec size changed; check field packing");

static constexpr size_t FLOW_BLOCK_RECS = 4096;
static flowRec* freeFlowRecs = nullptr;

static void freeFlowRec(flowRec* fr) noexcept
{
    fr->revFlowRec = freeFlowRecs;
    freeFlowRecs = fr;
}

static flowRec* allocFlowRec()
{
    if (!freeFlowRecs) {
        flowRec* block = new flowRec[FLOW_BLOCK_RECS];  // never given back
        for (size_t i = FLOW_BLOCK_RECS; i-- > 0;) freeFlowRec(&block[i]);
    }
    flowRec* fr = freeFlowRecs;
    freeFlowRecs = fr->revFlowRec;
    *fr = flowRec{};
    return fr;
}

struct tsInfo {
    double t;       //wall clock time of new TSval pkt arrival (negated after match)
    double fBytes;  //total bytes of flow through CP including this pkt
    double dBytes;  //total bytes departed
};

// Open-addressing flat maps (ankerl::unordered_dense): entries stored inline in
// a contiguous array. `flows` keeps flowRec* values, so revFlowRec is never
// invalidated by a rehash — only the inline pointer slots relocate.
static ankerl::unordered_dense::map<FlowKey, flowRec*, CRC32Hash> flows;
static ankerl::unordered_dense::map<TsKey,   tsInfo,   CRC32Hash> tsTbl;

// Allocation-free IP-to-string formatter: inet_ntop() into a stack buffer,
// avoiding libtins IPv{4,6}Address::to_string and its std::ostringstream.
// `bytes` is network byte order, first 4 for AF_INET, all 16 for AF_INET6.
using IpStr = std::array<char, INET6_ADDRSTRLEN>;

static inline IpStr ipToStr(const std::array<uint8_t, 16>& bytes, uint8_t af) noexcept
{
    IpStr s{};
    inet_ntop(af == 4 ? AF_INET : AF_INET6, bytes.data(), s.data(), s.size());
    return s;
}

#define SNAP_LEN 144                // maximum bytes per packet to capture
static double tsvalMaxAge = 10.;    // limit age of TSvals to use
static double flowMaxIdle = 300.;   // flow idle time until flow forgotten
static double sumInt = 10.;         // how often (sec) to print summary line
static bool sumExplicit = false;    // user passed -q/-v/--sumInt; suppresses
                                    // the pcap-mode silent default below
static int maxFlows = 1 << 26;   // 2^26 = 67M — sized for 10G IMIX TCP per capacity-defaults-sizing
static int flowCnt;
// tsTbl size cap. ~6.95 GB IPv4 / ~9.23 GB IPv6 at the cap. Packet-bound:
// each entry is keyed by (flow, TSval) with try_emplace dedup, so total
// entries ≤ packets-in-window. Sized for 10G IMIX TCP per
// capacity-defaults-sizing: target_pps × ts_capable × tsvalMaxAge × 2× safety.
static size_t maxTSvals = size_t(1) << 25;  // 2^25 = 33.5M — sized for 10G IMIX TCP per capacity-defaults-sizing
static int tsDropped;
static int seqSamples;     // production: RTT samples emitted via SEQ path
static int seqKarnDrops;   // diagnostic: samples discarded by strict Karn
static int seqStale;       // diagnostic: outstanding measurements aged out
// Aggregator state. Off by default; -a / --aggregate enables.
static bool aggregateOutput = false;
static double flowMaxAge = 1800.;        // age-cap on per-flow accumulator (sec). 0=off.
static int flowsDropped = 0;             // new flows rejected at maxFlows cap (per summary period)
static int aggregatedRows = 0;           // -a rows emitted (per summary period)
enum class Mode { TS, SEQ, HYBRID };
static Mode mode = Mode::HYBRID;
// Set by SIGINT/SIGTERM handler to break the packet loop cleanly so the
// end-of-run wall-clock summary still prints on Ctrl+C from live capture.
static volatile sig_atomic_t stopRequested = 0;
// Set by SIGHUP handler (if --logfile is in use) so the packet loop can
// reopen the log file in place after an external rotation. Async-signal-safe:
// the handler only writes the flag; the actual reopen happens on the main
// thread between capture reads.
static volatile sig_atomic_t reopenRequested = 0;
static std::string logfilePath;   // empty when --logfile not used
static double time_to_run;      // how many seconds to capture (0=no limit)
static int maxPackets;          // max packets to capture (0=no limit)
static int64_t offTm = -1;      // first packet capture time (used to
                                // avoid precision loss when 52 bit timestamp
                                // normalized into FP double 47 bit mantissa)
static bool machineReadable = false;         // machine or human readable output
static bool extendedMachineOutput = false;   // extended machine output with all fields
static double capTm, startm;        // (in seconds)
static int pktCnt, not_tcp, no_TS, not_v4or6, uniDir;
static int malformed;               // packets libtins failed to parse
static bool parsePending = false;   // libtins got a packet, main loop has not
static uint32_t ipv6WirePayload = 0; // current packet's IPv6 payload length
                                     // before clampIPv6() lowered it, else 0
static std::string node;            // FQDN hostname of this capture node
static std::string localIP;         // ignore pp through this address (display form)
static std::array<uint8_t, 16> localIPBytes{}; // packed form for hot-path compare
static uint8_t localIPaf = 0;       // 4 or 6 once localIP is parsed
static bool filtLocal = true;
static std::string filter("tcp");    // default bpf filter
static int64_t flushInt = 1 << 20;  // stdout flush interval (~uS)
static int64_t nextFlush;       // next stdout flush time (~uS)


// save capture time of packet using its flow + TSval as key.  If key
// exists, don't change it.  The same TSval may appear on multiple
// packets so this retains the first (oldest) appearance which may
// overestimate RTT but won't underestimate. This slight bias may be
// reduced by adding additional fields to the key (such as packet's
// ending tcp_seq to match against returned tcp_ack) but this can
// substantially increase the state burden for a small improvement.

static inline void addTS(const TsKey& key, const tsInfo& ti)
{
    // try_emplace gives first-write-wins. At cap, tsDropped counts every
    // rejected packet, not just the ones whose key was new.
    if (tsTbl.size() < maxTSvals) {
        tsTbl.try_emplace(key, ti);
    } else {
        ++tsDropped;
    }
}

// A packet's ECR (timestamp echo reply) should match the TSval of some
// packet seen earlier in the flow's reverse direction so lookup the
// capture time recorded above using the reversed flow + ECR as key. If
// found, the difference between now and capture time of that packet is
// >= the current RTT. Multiple packets may have the same ECR but the
// first packet's capture time gives the best RTT estimate so the time
// in the entry is negated after retrieval to prevent reuse.  The entry
// can't be deleted yet because TSvals may change on time scales longer
// than the RTT so a deleted entry could be recreated by a later packet
// with the same TSval which could match an ECR from an earlier
// incarnation resulting in a large RTT underestimate.  Table entries
// are deleted after a time interval (tsvalMaxAge) that should be:
//  a) longer than the largest time between TSval ticks
//  b) longer than longest queue wait packets are expected to experience

static std::string fmtTimeDiff(double dt)
{
    const char* SIprefix = "";
    if (dt < 1e-3) {
        dt *= 1e6;
        SIprefix = "u";
    } else if (dt < 1) {
        dt *= 1e3;
        SIprefix = "m";
    } 
    const char* fmt;
    if (dt < 10.) {
        fmt = "%.2lf%ss";
    } else if (dt < 100.) {
        fmt = "%.1lf%ss";
    } else {
        fmt = " %.0lf%ss";
    }
    char buf[10];
    snprintf(buf, sizeof(buf), fmt, dt, SIprefix);
    return buf;
}

/*
 * return (approximate) time in a 64bit fixed point integer with the
 * binary point at bit 20. High accuracy isn't needed (this time is
 * only used to control output flushing) so time is stretched ~5%
 * ((1024^2)/1e6) to avoid a 64 bit multiply.
 */
static int64_t clock_now(void) {
    struct timeval tv;
    gettimeofday(&tv, nullptr);
    return (int64_t(tv.tv_sec) << 20) | tv.tv_usec;
}

static void maybeFlush()
{
    int64_t now = clock_now();
    if (now - nextFlush >= 0) {
        nextFlush = now + flushInt;
        fflush(stdout);
    }
}

// Shared output helper for both the TS and SEQ paths. `tag` is 't' (TS path)
// or 's' (SEQ path); always emitted for -e and human formats, omitted from -m.
static void emit(double rtt, flowRec* fr, const FlowKey& fk,
                 double fBytes, double dBytes, double pBytes, char tag)
{
    IpStr ipsstr = ipToStr(fk.srcIP, fk.af);
    IpStr ipdstr = ipToStr(fk.dstIP, fk.af);

    if (extendedMachineOutput) {
        printf("%" PRId64 ".%06d %.6f %.6f %.0f %.0f %.0f %s %u %s %u %s %c\n",
                int64_t(capTm + offTm), int((capTm - floor(capTm)) * 1e6),
                rtt, fr->min, fBytes, dBytes, pBytes,
                ipsstr.data(), fk.sport,
                ipdstr.data(), fk.dport,
                node.c_str(),
                tag);
    } else if (machineReadable) {
        printf("%" PRId64 ".%06d %.6f %s %s\n",
                int64_t(capTm + offTm), int((capTm - floor(capTm)) * 1e6),
                rtt, ipsstr.data(), ipdstr.data());
    } else {
        std::time_t result = static_cast<std::time_t>(int64_t(capTm + offTm));
        // Cache the formatted %T string per integer second: std::localtime()
        // stat()s /etc/localtime on every call. Single-threaded; make these
        // thread-local if pping ever threads.
        static std::time_t cachedSec = 0;
        static char tbuff[16];
        if (result != cachedSec) {
            cachedSec = result;
            struct tm tmBuf;
            localtime_r(&result, &tmBuf);
            strftime(tbuff, sizeof tbuff, "%T", &tmBuf);
        }
        printf("%s %s %s %s:%u+%s:%u [%c]\n",
               tbuff, fmtTimeDiff(rtt).c_str(),
               fmtTimeDiff(fr->min).c_str(),
               ipsstr.data(), fk.sport, ipdstr.data(), fk.dport,
               tag);
    }
    maybeFlush();
}

// Aggregator output helper — one row per flow per closure-or-window event.
// Called only from cleanUp, which has verified n_samples > 0 and
// aggregateOutput. Row timestamp is fr->last_tm, not capTm at the cleanUp tick.
// Format: "epoch.usec min_rtt n_samples srcIP sport dstIP dport node tag\n"
static void emit_aggregated(const flowRec* fr, const FlowKey& fk)
{
    IpStr ipsstr = ipToStr(fk.srcIP, fk.af);
    IpStr ipdstr = ipToStr(fk.dstIP, fk.af);
    printf("%" PRId64 ".%06d %.6f %u %s %u %s %u %s %c\n",
           int64_t(fr->last_tm + offTm),
           int((fr->last_tm - floor(fr->last_tm)) * 1e6),
           fr->min, fr->n_samples,
           ipsstr.data(), fk.sport,
           ipdstr.data(), fk.dport,
           node.c_str(),
           fr->tsCapable ? 't' : 's');
    maybeFlush();
}

// Frame size on the wire, less the FCS. ipLen is the IP packet's length from
// its header, 0 when the header does not give one.
static uint32_t wireSize(const PDU& frame, const PDU& ipPdu, uint32_t ipLen)
{
    if (ipLen == 0) return frame.size();
    if (frame.pdu_type() == PDU::ETHERNET_II && frame.inner_pdu() == &ipPdu) {
        return std::max(60u, 14u + ipLen);   // libtins pads short frames to 60
    }
    return frame.size() - ipPdu.size() + ipLen;
}

// TCP payload length on the wire; ipLen as for wireSize().
static uint32_t wirePayload(const TCP& tcp, const PDU& ipPdu, uint32_t ipLen)
{
    if (ipLen == 0) {
        const PDU* inner = tcp.inner_pdu();
        return inner ? inner->size() : 0u;
    }
    // Every header from IP up to TCP, IPv6 extension headers included.
    uint32_t hdrs = tcp.data_offset() * 4u;
    for (const PDU* p = &ipPdu; p != &tcp; p = p->inner_pdu()) {
        hdrs += p->header_size();
    }
    return ipLen > hdrs ? ipLen - hdrs : 0u;
}

static void process_packet(const Packet& pkt)
{
    pktCnt++;
    const TCP* t_tcp;
    if ((t_tcp = pkt.pdu()->find_pdu<TCP>()) == nullptr) {
        not_tcp++;
        return;
    }

    FlowKey fk;
    const IP* ip;
    const IPv6* ipv6;
    const PDU* ipPdu;
    uint32_t ipLen;
    if ((ip = pkt.pdu()->find_pdu<IP>()) != nullptr) {
        uint32_t s = ip->src_addr();
        uint32_t d = ip->dst_addr();
        std::memcpy(fk.srcIP.data(), &s, 4);
        std::memcpy(fk.dstIP.data(), &d, 4);
        fk.af = 4;
        ipPdu = ip;
        ipLen = ip->tot_len();
    } else if ((ipv6 = pkt.pdu()->find_pdu<IPv6>()) != nullptr) {
        IPv6Address sa = ipv6->src_addr();
        IPv6Address da = ipv6->dst_addr();
        std::copy(sa.begin(), sa.end(), fk.srcIP.begin());
        std::copy(da.begin(), da.end(), fk.dstIP.begin());
        fk.af = 6;
        ipPdu = ipv6;
        const uint32_t payload = ipv6WirePayload ? ipv6WirePayload : ipv6->payload_length();
        ipLen = payload ? 40u + payload : 0u;
    } else {
        not_v4or6++;
        return;
    }
    fk.sport = t_tcp->sport();
    fk.dport = t_tcp->dport();

    if (offTm < 0) {
        offTm = static_cast<int64_t>(pkt.timestamp().seconds());
        startm = double(pkt.timestamp().microseconds()) * 1e-6;
        capTm = startm;
        if (sumInt) {
            std::time_t first = pkt.timestamp().seconds();
            std::cerr << "First packet at "
                      << std::asctime(std::localtime(&first)) << "\n";
        }
    } else {
        int64_t tt = static_cast<int64_t>(pkt.timestamp().seconds()) - offTm;
        capTm = double(tt) + double(pkt.timestamp().microseconds()) * 1e-6;
    }

    auto fres = flows.try_emplace(fk, nullptr);
    auto fit = fres.first;
    bool inserted = fres.second;
    flowRec* fr;
    if (inserted) {
        if (flowCnt >= maxFlows) {
            // Counted, not logged: at high pps a per-packet line floods stderr.
            // printSummary reports it as "<n> flows dropped (cap),".
            ++flowsDropped;
            flows.erase(fit);
            return;
        }
        fr = allocFlowRec();
        fr->window_start = capTm;
        fit->second = fr;
        flowCnt++;
        // Reverse-flow lookup runs only on first-packet-of-flow, not per-packet.
        const FlowKey rk = fk.reversed();
        auto rit = flows.find(rk);
        if (rit != flows.end()) {
            rit->second->revFlow = true;
            rit->second->revFlowRec = fr;
            fr->revFlow = true;
            fr->revFlowRec = rit->second;
        }
    } else {
        fr = fit->second;
    }
    fr->last_tm = capTm;

    // Defer TSOPT parse until after flow classification: only first-packet
    // (to set tsCapable) or subsequent packets of TS-capable flows need it.
    // Non-TS flows in --mode seq/hybrid skip the option search entirely.
    bool tsopt_present = false;
    uint32_t rcv_tsval = 0, rcv_tsecr = 0;
    if (!fr->classified || fr->tsCapable) {
        const auto* tsopt = t_tcp->search_option(TCP::TSOPT);
        tsopt_present = (tsopt && tsopt->data_size() >= 8);
        if (tsopt_present) {
            uint32_t be;
            std::memcpy(&be, tsopt->data_ptr(),     4); rcv_tsval = ntohl(be);
            std::memcpy(&be, tsopt->data_ptr() + 4, 4); rcv_tsecr = ntohl(be);
        }
    }

    // Classify the flow on its first packet (set once, never changes).
    if (!fr->classified) {
        fr->tsCapable = tsopt_present;
        fr->classified = true;
    }

    if (!fr->revFlow) {
        uniDir++;
        return;
    }
    // Close-flag detection. FIN is unidirectional in TCP — A's FIN closes A→B
    // but B may still send. RST kills both directions; propagate to the peer
    // flowRec via the cached pointer (null-checked since the peer may have
    // been idle-evicted earlier).
    {
        const auto cflags = t_tcp->flags();
        if (cflags & TCP::FIN) {
            fr->closed = true;
        }
        if (cflags & TCP::RST) {
            fr->closed = true;
            if (fr->revFlowRec) fr->revFlowRec->closed = true;
        }
    }
    double arr_fwd = fr->bytesSnt + wireSize(*pkt.pdu(), *ipPdu, ipLen);
    fr->bytesSnt = arr_fwd;

    // --mode ts drops non-TS flows, counted as no_TS.
    if (mode == Mode::TS && !fr->tsCapable) {
        no_TS++;
        return;
    }
    // Past that return the two paths are complements: TS-capable flows take
    // the TS path unless --mode seq forces SEQ; everything else takes SEQ.
    const bool useTs = fr->tsCapable && mode != Mode::SEQ;

    bool toLocal = filtLocal && localIPaf == fk.af
                && std::memcmp(localIPBytes.data(), fk.dstIP.data(), 16) == 0;

    if (useTs) {
        // tsecr==0 is only valid on a SYN (no ECR to echo back yet).
        if (rcv_tsval == 0 || (rcv_tsecr == 0 && (t_tcp->flags() != TCP::SYN))) {
            return;
        }
        if (!toLocal) {
            TsKey tk;
            tk.flow = fk;
            tk.tsval = rcv_tsval;
            addTS(tk, tsInfo{capTm, arr_fwd, fr->bytesDep});
        }
        TsKey lookup;
        lookup.flow = fk.reversed();
        lookup.tsval = rcv_tsecr;
        auto eit = tsTbl.find(lookup);
        if (eit != tsTbl.end() && eit->second.t > 0.0) {
            double t = eit->second.t;
            double rtt = capTm - t;
            if (fr->min > rtt) fr->min = rtt;
            ++fr->n_samples;   // aggregator: count this match in the current window
            double fBytes = eit->second.fBytes;
            double dBytes = eit->second.dBytes;
            double pBytes = arr_fwd - fr->lstBytesSnt;
            fr->lstBytesSnt = arr_fwd;
            // Null when the peer expired. A peer re-created under the same
            // FlowKey stays unlinked until this flow is itself re-inserted, so
            // bytesDep is never written to an unrelated flowRec.
            if (fr->revFlowRec) fr->revFlowRec->bytesDep = fBytes;
            if (!aggregateOutput) {
                emit(rtt, fr, fk, fBytes, dBytes, pBytes, /*tag=*/'t');
            }
            eit->second.t = -t;
        }
    } else {
        const uint32_t seq    = t_tcp->seq();
        const auto     flags  = t_tcp->flags();
        // Payload length: zero on a pure ACK / SYN / FIN / RST.
        const uint32_t pay    = wirePayload(*t_tcp, *ipPdu, ipLen);
        const uint32_t eff_len = pay
                               + ((flags & TCP::SYN) ? 1u : 0u)
                               + ((flags & TCP::FIN) ? 1u : 0u);

        // Forward direction: open or refresh outstanding measurement
        if (eff_len > 0 && !toLocal) {
            const uint32_t end = seq + eff_len;
            if (!fr->high_seq_init) {
                // First forward data packet — seed retx baseline and open
                // the outstanding measurement on this flow.
                fr->high_seq          = end;
                fr->high_seq_init     = true;
                fr->outstanding_end   = end;
                fr->outstanding_time  = capTm;
                fr->retx_flag         = false;
            } else if (seq_lt(seq, fr->high_seq)) {
                // Retransmission of bytes already seen forward.
                if (fr->outstanding_end != 0) fr->retx_flag = true;
            } else {
                if (seq_geq(end, fr->high_seq)) fr->high_seq = end;
                if (fr->outstanding_end == 0) {
                    fr->outstanding_end  = end;
                    fr->outstanding_time = capTm;
                    fr->retx_flag        = false;
                }
                // else: in-flight data while a measurement is pending — do
                // nothing (one outstanding per direction).
            }
        }

        // Reverse direction: ACK that crosses the outstanding boundary closes
        // the in-flight measurement on the forward (reverse-of-this-packet) flow.
        if (flags & TCP::ACK) {
            const uint32_t ack = t_tcp->ack_seq();
            // Null when the peer has expired (cleanUp unlinks before freeing).
            flowRec* rr = fr->revFlowRec;
            if (rr && rr->outstanding_end != 0 && seq_geq(ack, rr->outstanding_end)) {
                const double rtt        = capTm - rr->outstanding_time;
                const bool   karn_clean = !rr->retx_flag;
                rr->outstanding_end = 0;
                rr->retx_flag       = false;
                if (karn_clean) {
                    if (rr->min > rtt) rr->min = rtt;
                    ++rr->n_samples;   // aggregator: count this match on the data-carrying flowRec
                    ++seqSamples;

                    // The RTT belongs to the forward (rr) flow; emit using
                    // its key. The fk in this scope is the reverse direction.
                    FlowKey ffk = fk.reversed();
                    const double fBytes = rr->bytesSnt;
                    const double dBytes = rr->bytesDep;
                    const double pBytes = rr->bytesSnt - rr->lstBytesSnt;
                    rr->lstBytesSnt = rr->bytesSnt;
                    if (!aggregateOutput) {
                        emit(rtt, rr, ffk, fBytes, dBytes, pBytes, /*tag=*/'s');
                    }
                } else {
                    ++seqKarnDrops;
                }
            }
        }
    }
}

static constexpr size_t SWEEP_SLICE = 2048;  // max entries swept per table per call
static size_t tsUnswept, flowsUnswept;       // entries left in the current pass
static double sliceInt;                      // sec between slices of the current pass

// Sweep the next slice of both tables, or all of both when flush_all is set.
// Returns the capture time (sec) to wait before the next slice.
//
// Each table is swept from the back: erase() moves the last entry into the
// hole, so the moved entry is always one this pass has seen or one added since.
static double cleanUp(double n, bool flush_all = false)
{
    if (flush_all || (tsUnswept == 0 && flowsUnswept == 0)) {
        tsUnswept = tsTbl.size();
        flowsUnswept = flows.size();
        const size_t most = std::max({tsUnswept, flowsUnswept, size_t(1)});
        sliceInt = tsvalMaxAge / double((most + SWEEP_SLICE - 1) / SWEEP_SLICE);
    }
    const size_t slice = flush_all ? SIZE_MAX : SWEEP_SLICE;

    // erase entry if its TSval was seen more than tsvalMaxAge
    // seconds in the past.
    for (size_t i = std::min(slice, tsUnswept); i > 0; --i) {
        auto it = tsTbl.begin() + --tsUnswept;
        if (capTm - std::abs(it->second.t) > tsvalMaxAge) {
            tsTbl.erase(it);
        }
    }
    for (size_t i = std::min(slice, flowsUnswept); i > 0; --i) {
        auto it = flows.begin() + --flowsUnswept;
        flowRec* fr = it->second;

        // Shutdown flush, close, and idle all retire the flow; the age-cap
        // only rolls its window over.
        const bool retire = flush_all || fr->closed || n - fr->last_tm > flowMaxIdle;
        bool emit_now     = false;
        bool reset_window = false;

        if (retire) {
            emit_now = aggregateOutput && fr->n_samples > 0;
        } else if (aggregateOutput && flowMaxAge > 0. && capTm - fr->window_start > flowMaxAge) {
            // Aggregator-only: resetting fr->min for -e/-m/human output would
            // clear the running minRTT those formats expose mid-stream.
            emit_now = fr->n_samples > 0;
            reset_window = true;
        }

        if (emit_now) {
            emit_aggregated(fr, it->first);
            ++aggregatedRows;
        }

        if (retire) {
            // Unlink peer's cached pointer before freeing to avoid dangling.
            if (fr->revFlowRec) fr->revFlowRec->revFlowRec = nullptr;
            freeFlowRec(fr);
            flows.erase(it);
            flowCnt--;
            continue;
        }

        if (reset_window) {
            fr->n_samples    = 0;
            fr->min          = 1e30;
            fr->window_start = capTm;
            fr->lstBytesSnt  = fr->bytesSnt;
        }

        // Age out unmatched SEQ-path outstanding measurements. Same threshold
        // as the TS-path tsTbl entries.
        if (fr->outstanding_end != 0 &&
            capTm - fr->outstanding_time > tsvalMaxAge) {
            fr->outstanding_end = 0;
            fr->retx_flag       = false;
            ++seqStale;
        }
    }
    return sliceInt;
}

static std::string getFQDN()
{
    char hostname[256];
    if (gethostname(hostname, sizeof(hostname)) != 0) {
        return "unknown";
    }
    struct addrinfo hints{}, *info;
    hints.ai_flags = AI_CANONNAME;
    if (getaddrinfo(hostname, nullptr, &hints, &info) != 0 || !info) {
        return hostname;
    }
    std::string fqdn = info->ai_canonname ? info->ai_canonname : hostname;
    freeaddrinfo(info);
    return fqdn;
}

// return the local ip address of 'ifname'
// XXX since an interface can have multiple addresses, both IP4 and IP6,
// this should really create a set of all of them and later test for
// membership. But for now we just take the first IP4 address.
static std::string localAddrOf(const std::string& ifname)
{
    std::string local{};
    struct ifaddrs* ifap;

    if (getifaddrs(&ifap) == 0) {
        for (auto ifp = ifap; ifp; ifp = ifp->ifa_next) {
            if (ifp->ifa_addr == nullptr) continue;
            if (ifname == ifp->ifa_name &&
                  ifp->ifa_addr->sa_family == AF_INET) {
                uint32_t ip = ((struct sockaddr_in*)
                               ifp->ifa_addr)->sin_addr.s_addr;
                local = IPv4Address(ip).to_string();
                break;
            }
        }
        freeifaddrs(ifap);
    }
    return local;
}

static pcap_t* captureHandle = nullptr;  // set once before the handlers are installed

// pcap_breakloop() only sets a flag (and on Linux writes an eventfd), so it is
// async-signal-safe; it stops a pcap_loop on a file with no matching packets.
static void handleSignal(int)
{
    stopRequested = 1;
    if (captureHandle) pcap_breakloop(captureHandle);
}

// Do NOT call reopenLogfile() from here: fflush/open/dup2/close are not
// async-signal-safe per signal-safety(7). The packet loop consumes the flag.
static void handleSighup(int) { reopenRequested = 1; }

// Called at startup and on SIGHUP. On failure the existing stdout is kept,
// so output is never silently lost.
static bool reopenLogfile(const char* path)
{
    // A failed flush does not skip the reopen; the swap must happen regardless.
    fflush(stdout);
    // O_NOFOLLOW: refuse to follow a symlink planted at the path, which would
    // otherwise turn an RCE as nobody into a root-owned write via the
    // nobody-owned /var/log/pping2/. 0640 keeps per-flow src/dst IPs, ports
    // and RTTs off world-readable.
    int fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW, 0640);
    if (fd < 0) return false;
    int rc = dup2(fd, STDOUT_FILENO);
    int saved_errno = errno;
    close(fd);
    if (rc < 0) {
        errno = saved_errno;
        return false;
    }
    return true;
}

static void reopenLogfileIfRequested()
{
    if (!reopenRequested) return;
    reopenRequested = 0;
    if (!reopenLogfile(logfilePath.c_str())) {
        std::cerr << "pping: failed to reopen --logfile=" << logfilePath
                  << ": " << strerror(errno) << "; continuing with existing fd\n";
    }
}

static constexpr int CAPTURE_TIMEOUT_MS = 250;

// Each 32-bit pcap_stat counter must advance by less than 2^32 in this time.
static constexpr unsigned STATS_PERIOD_S = 1;

// 64-bit totals of the wrapping pcap_stat counters.
struct CaptureTotals {
    uint64_t recv = 0;
    uint64_t drop = 0;
    uint64_t ifdrop = 0;
    struct pcap_stat last{};

    void add(const struct pcap_stat& ps)
    {
        recv += uint32_t(ps.ps_recv - last.ps_recv);
        drop += uint32_t(ps.ps_drop - last.ps_drop);
        ifdrop += uint32_t(ps.ps_ifdrop - last.ps_ifdrop);
        last = ps;
    }
};
static CaptureTotals captureTotals;

static volatile sig_atomic_t statsDue = 0;
static void handleAlarm(int) { statsDue = 1; }

static bool readCaptureStats(pcap_t* handle)
{
    // Value-initialized: libpcap fills only the fields it knows.
    struct pcap_stat ps{};
    if (pcap_stats(handle, &ps) != 0) return false;
    captureTotals.add(ps);
    return true;
}

static int dispatchLivePackets(pcap_t* handle, int count, pcap_handler callback, u_char* user)
{
    while (!stopRequested) {
        reopenLogfileIfRequested();
        if (statsDue) {
            statsDue = 0;
            readCaptureStats(handle);
            alarm(STATS_PERIOD_S);
        }
        int received = pcap_dispatch(handle, count, callback, user);
        if (received != 0) return received;

        // Some capture devices need a read after timeout even without readable events.
        int timeout = CAPTURE_TIMEOUT_MS;
        const timeval* required = pcap_get_required_select_timeout(handle);
        if (required && required->tv_sec == 0) {
            timeout = std::min<long>(timeout, required->tv_usec / 1000);
        }
        struct pollfd capture{pcap_get_selectable_fd(handle), POLLIN, 0};
        if (poll(&capture, 1, timeout) < 0 && errno != EINTR) {
            perror("poll capture");
            return PCAP_ERROR;
        }
    }
    return PCAP_ERROR_BREAK;
}

// libtins rejects an IPv6 packet whose payload length exceeds the captured
// bytes. Returns bytes, or for such a truncated packet a copy with the length
// lowered, valid until the next call. A length beyond the frame stays rejected.
static const u_char* clampIPv6(int linkType, const pcap_pkthdr& h, const u_char* bytes)
{
    ipv6WirePayload = 0;
    if (h.caplen >= h.len) return bytes;

    const auto be16 = [bytes](size_t at) { return uint32_t(bytes[at] << 8 | bytes[at + 1]); };
    size_t ip = 0;
    switch (linkType) {
    case DLT_RAW:
        break;
    case DLT_NULL:
        ip = 4;
        break;
    case DLT_EN10MB:
    case DLT_LINUX_SLL: {
        // The EtherType is the last field of the link header and of each VLAN tag.
        ip = linkType == DLT_EN10MB ? 14 : 16;
        uint32_t type = 0;
        while (ip <= h.caplen) {
            type = be16(ip - 2);
            if (type != Constants::Ethernet::VLAN && type != Constants::Ethernet::QINQ &&
                type != Constants::Ethernet::OLD_QINQ) break;
            ip += 4;
        }
        if (type != Constants::Ethernet::IPV6) return bytes;
        break;
    }
    default:
        return bytes;
    }

    if (h.caplen < ip + 40 || bytes[ip] >> 4 != 6) return bytes;
    const uint32_t payload = be16(ip + 4);
    const uint32_t captured = h.caplen - ip - 40;
    if (payload <= captured || payload > h.len - ip - 40) return bytes;

    static std::vector<u_char> copy;
    copy.assign(bytes, bytes + h.caplen);
    copy[ip + 4] = captured >> 8;
    copy[ip + 5] = captured & 0xff;
    ipv6WirePayload = payload;
    return copy.data();
}

// libtins sniffing method: reads with Read, clamps each packet before libtins
// parses it and counts the ones libtins rejects.
template<BaseSniffer::PcapSniffingMethod Read>
static int readPackets(pcap_t* handle, int count, pcap_handler callback, u_char* user)
{
    // After a rejected packet libtins reads again without returning to the main loop.
    if (parsePending) {
        ++malformed;
        parsePending = false;
    }
    struct Parser {
        int linkType;
        pcap_handler callback;
        u_char* user;
    } parser{pcap_datalink(handle), callback, user};
    return Read(handle, count, [](u_char* p, const pcap_pkthdr* h, const u_char* bytes) {
        const auto& to = *reinterpret_cast<const Parser*>(p);
        parsePending = true;
        to.callback(to.user, h, clampIPv6(to.linkType, *h, bytes));
    }, reinterpret_cast<u_char*>(&parser));
}

// Drop root after the packet socket / pcap file is open. The packet loop
// then parses untrusted bytes (network or pcap) through libtins as an
// unprivileged user, so a parse-time memory bug cannot pivot to root.
// No-op when not running as root (e.g. installed with `setcap cap_net_raw+ep`).
static void dropPrivileges(const char* user)
{
    if (geteuid() != 0) {
        return;
    }
    struct passwd* pw = getpwnam(user);
    if (pw == nullptr) {
        std::cerr << "fatal: user '" << user
                  << "' not found; refusing to run packet parser as root\n";
        exit(EXIT_FAILURE);
    }
    if (setgroups(0, nullptr) != 0) { perror("setgroups"); exit(EXIT_FAILURE); }
    if (setgid(pw->pw_gid) != 0)    { perror("setgid");    exit(EXIT_FAILURE); }
    if (setuid(pw->pw_uid) != 0)    { perror("setuid");    exit(EXIT_FAILURE); }
    // sanity: confirm we cannot regain uid 0
    if (setuid(0) == 0) {
        std::cerr << "fatal: privilege drop failed (regained root)\n";
        exit(EXIT_FAILURE);
    }
#ifdef __linux__
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        perror("prctl(PR_SET_NO_NEW_PRIVS)");
    }
#endif
}

static inline std::string printnz(int v, const char *s) {
    return (v > 0? std::to_string(v) + s : "");
}

// Print the counters and restart them for the next period.
static void printSummary()
{
    std::cerr << flowCnt << " flows, "
              << pktCnt << " packets, " +
                 printnz(no_TS, " no TS opt, ") +
                 printnz(uniDir, " uni-directional, ") +
                 printnz(not_tcp, " not TCP, ") +
                 printnz(not_v4or6, " not v4 or v6, ") +
                 printnz(malformed, " malformed, ") +
                 printnz(tsDropped, " tsTbl drops, ") +
                 printnz(seqSamples, " seq samples, ") +
                 printnz(seqKarnDrops, " seq karn drops, ") +
                 printnz(seqStale, " seq stale, ") +
                 printnz(aggregatedRows, " aggregated rows, ") +
                 printnz(flowsDropped, " flows dropped (cap), ") +
                 "\n";
    pktCnt = 0;
    no_TS = 0;
    uniDir = 0;
    not_tcp = 0;
    not_v4or6 = 0;
    malformed = 0;
    tsDropped = 0;
    seqSamples = 0;
    seqKarnDrops = 0;
    seqStale = 0;
    aggregatedRows = 0;
    flowsDropped = 0;
}

// BPF devices (BSD, macOS) count packets in ps_recv before the capture filter runs.
#ifdef __linux__
static constexpr bool RECV_BEFORE_FILTER = false;
#else
static constexpr bool RECV_BEFORE_FILTER = true;
#endif

static std::string captureLine(const CaptureTotals& totals, bool recvBeforeFilter)
{
    // recv already includes drop.
    double lossPct = totals.recv ? 100.0 * totals.drop / totals.recv : 0.0;
    char buf[160];
    snprintf(buf, sizeof(buf),
             "capture: %" PRIu64 " recv, %" PRIu64 " drop, %" PRIu64 " ifdrop (%.1f%% loss%s)\n",
             totals.recv, totals.drop, totals.ifdrop, lossPct,
             recvBeforeFilter ? " of all interface packets" : "");
    return buf;
}

static struct option opts[] = {
    { "interface", required_argument, nullptr, 'i' },
    { "read",      required_argument, nullptr, 'r' },
    { "filter",    required_argument, nullptr, 'f' },
    { "count",     required_argument, nullptr, 'c' },
    { "seconds",   required_argument, nullptr, 's' },
    { "quiet",     no_argument,       nullptr, 'q' },
    { "verbose",   no_argument,       nullptr, 'v' },
    { "showLocal", no_argument,       nullptr, 'l' },
    { "machine",   no_argument,       nullptr, 'm' },
    { "extended",  no_argument,       nullptr, 'e' },
    { "aggregate", no_argument,       nullptr, 'a' },
    { "sumInt",    required_argument, nullptr, 'S' },
    { "tsvalMaxAge", required_argument, nullptr, 'M' },
    { "flowMaxIdle", required_argument, nullptr, 'F' },
    { "help",      no_argument,       nullptr, 'h' },
    { "version",   no_argument,       nullptr, 'V' },
    { "mode",      required_argument, nullptr,  0  },   // long-only
    { "flowMaxAge", required_argument, nullptr, 0 },    // long-only
    { "logfile",   required_argument, nullptr, 0 },     // long-only
    { 0, 0, 0, 0 }
};

static void usage(const char* pname) {
    std::cerr << "usage: " << pname << " [flags] -i interface | -r pcapFile\n";
}

static void help(const char* pname) {
    fprintf(stderr, "pping2 %s\n", PPING_VERSION);
    usage(pname);
    std::cerr << " flags:\n"
"  -i|--interface ifname   do live capture from interface <ifname>\n"
"\n"
"  -r|--read pcap     process capture file <pcap>\n"
"\n"
"  -f|--filter expr   pcap filter applied to packets.\n"
"                     Eg., \"-f 'net 74.125.0.0/16 or 45.57.0.0/17'\"\n"
"                     only shows traffic to/from youtube or netflix.\n"
"                     Falls back to the PPING_FILTER env var when no\n"
"                     -f is given (-f wins if both are set).\n"
"\n"
"  -m|--machine       'machine readable' output format suitable\n"
"                     for graphing or post-processing. Timestamps\n"
"                     are printed as Unix epoch seconds.\n"
"                     RTT is printed as seconds with a resolution of\n"
"                     1us (6 digits after decimal point).\n"
"                     Fields: timestamp rtt srcIP dstIP\n"
"\n"
"  -e|--extended      'machine readable' output format suitable\n"
"                     for graphing or post-processing. Timestamps\n"
"                     are printed as Unix epoch seconds.\n"
"                     RTT and minRTT are printed as seconds. All\n"
"                     times have a resolution of 1us (6 digits after\n"
"                     decimal point).\n"
"                     Fields: timestamp rtt minRTT fBytes dBytes pBytes\n"
"                     srcIP sport dstIP dport node tag\n"
"\n"
"  -a|--aggregate     emit one row per flow per closure-or-window event\n"
"                     instead of one row per RTT match. Mutually exclusive\n"
"                     with -e and -m. Row format (9 fields, space-separated):\n"
"                       epoch.usec min_rtt n_samples srcIP sport dstIP dport node tag\n"
"                     epoch.usec is the flow's last_tm; min_rtt is in seconds.\n"
"                     Triggers: FIN/RST close (this dir for FIN, both for RST),\n"
"                     idle expiry via --flowMaxIdle, age-cap via --flowMaxAge,\n"
"                     and shutdown flush. Designed for direct ingestion into\n"
"                     ClickHouse.\n"
"\n"
"  -c|--count num     stop after capturing <num> packets\n"
"\n"
"  -s|--seconds num   stop after capturing for <num> seconds \n"
"\n"
"  -q|--quiet         don't print summary reports to stderr\n"
"\n"
"  -v|--verbose       print summary reports to stderr every sumInt (10) seconds.\n"
"                     Summaries are on by default for live capture (-i) and off\n"
"                     by default for pcap replay (-r); -v forces them on for -r.\n"
"                     A last summary is printed at exit, for -r without -v too,\n"
"                     if packets were malformed since the previous summary.\n"
"\n"
"  -l|--showLocal     show RTTs through local host applications\n"
"\n"
"  --sumInt num       summary report print interval (default 10s)\n"
"\n"
"  --tsvalMaxAge num  max age of an unmatched tsval (default 10s)\n"
"\n"
"  --flowMaxIdle num  flows idle longer than <num> are deleted (default 300s)\n"
"\n"
"  --logfile path     reopen stdout to <path> at startup (append+create).\n"
"                     Send SIGHUP to reopen the same path again, which lets\n"
"                     external tools rotate the log atomically: mv old new;\n"
"                     kill -HUP <pid>; process new. Without this flag pping\n"
"                     writes to whichever stdout it inherits (terminal,\n"
"                     redirect, or systemd's StandardOutput=).\n"
"\n"
"  --flowMaxAge num   in -a mode, emit a row and reset the per-flow accumulator\n"
"                     after the flow has been alive for <num> seconds (default\n"
"                     1800). 0 disables — long flows then flush only on FIN,\n"
"                     RST, idle, or shutdown. Negative values rejected.\n"
"\n"
"  --mode {ts,seq,hybrid}\n"
"                     RTT measurement path. (default: hybrid)\n"
"                       ts      — TCP timestamp option only (legacy behavior;\n"
"                                 flows without TSopt are dropped as no_TS).\n"
"                       seq     — TCP SEQ/ACK only; works on every TCP flow.\n"
"                       hybrid  — TS path on TS-capable flows, SEQ path on\n"
"                                 the rest. Recommended; produces samples on\n"
"                                 mixed-OS workloads (Windows, stripped TS).\n"
"                     The no_TS counter only increments in --mode ts (where\n"
"                     non-TS packets are dropped); in seq/hybrid those packets\n"
"                     are handled by the SEQ path and not counted.\n"
"\n"
"  -e output adds a 12th field (t = TS path, s = SEQ path) per RTT line.\n"
"  Human-readable output adds a trailing [t] or [s] tag.\n"
"\n"
"  -h|--help          print help then exit\n"
;
}

int main(int argc, char* const* argv)
{
    bool liveInp = false;
    std::string fname;
    if (argc <= 1) {
        help(argv[0]);
        exit(1);
    }
    int longindex = -1;
    bool filterFromCli = false;
    for (int c; (c = getopt_long(argc, argv, "i:r:f:c:s:hlmqveaV",
                                 opts, &longindex)) != -1; ) {
        switch (c) {
        case 'i': liveInp = true; fname = optarg; break;
        case 'r': fname = optarg; break;
        case 'f': filter += " and (" + std::string(optarg) + ")"; filterFromCli = true; break;
        case 'c': maxPackets = atof(optarg); break;
        case 's': time_to_run = atof(optarg); break;
        case 'q': sumInt = 0.; sumExplicit = true; break;
        case 'v': sumExplicit = true; break;
        case 'l': filtLocal = false; break;
        case 'm': machineReadable = true; break;
        case 'e': machineReadable = true; extendedMachineOutput = true; break;
        case 'a': aggregateOutput = true; break;
        case 'S': sumInt = atof(optarg); sumExplicit = true; break;
        case 'M': tsvalMaxAge = atof(optarg); break;
        case 'F': flowMaxIdle = atof(optarg); break;
        case 'h': help(argv[0]); exit(0);
        case 'V':
            printf("pping2 %s\n", PPING_VERSION);
            exit(0);
        case 0: {
            // long-only options dispatched by name
            const char* name = opts[longindex].name;
            if (std::strcmp(name, "mode") == 0) {
                if      (std::strcmp(optarg, "ts")     == 0) mode = Mode::TS;
                else if (std::strcmp(optarg, "seq")    == 0) mode = Mode::SEQ;
                else if (std::strcmp(optarg, "hybrid") == 0) mode = Mode::HYBRID;
                else {
                    std::cerr << "unknown --mode value: " << optarg
                              << " (expected ts, seq, or hybrid)\n";
                    exit(EXIT_FAILURE);
                }
            } else if (std::strcmp(name, "flowMaxAge") == 0) {
                double v = atof(optarg);
                if (v < 0.) {
                    std::cerr << "fatal: --flowMaxAge=" << optarg
                              << " must be >= 0 (0=disabled, default=1800)\n";
                    exit(EXIT_FAILURE);
                }
                flowMaxAge = v;
            } else if (std::strcmp(name, "logfile") == 0) {
                logfilePath = optarg;
            }
            break;
        }
        }
    }
    if (aggregateOutput && (extendedMachineOutput || machineReadable)) {
        std::cerr << "fatal: -a/--aggregate is mutually exclusive with "
                     "-e/--extended and -m/--machine\n";
        exit(EXIT_FAILURE);
    }
    // PPING_FILTER env fallback: apply only when no -f was given on the
    // cmdline. Lets pping2.service pass a space-bearing BPF filter without an
    // sh -c wrapper; a manual -f stays authoritative.
    if (!filterFromCli) {
        if (const char* envFilter = std::getenv("PPING_FILTER");
            envFilter && *envFilter) {
            filter += " and (" + std::string(envFilter) + ")";
        }
    }
    if (optind < argc || fname.empty()) {
        usage(argv[0]);
        exit(1);
    }
    // pcap mode: 10s of capture-time can fly by in milliseconds of wall time,
    // so the periodic summary spams the console. Default to silent unless the
    // user explicitly asked for summaries via -q/-v/--sumInt.
    if (!liveInp && !sumExplicit) {
        sumInt = 0.;
    }

    BaseSniffer* snif;
    {
        SnifferConfiguration config;
        config.set_filter(filter);
        config.set_promisc_mode(false);
        config.set_snap_len(SNAP_LEN);
        config.set_timeout(CAPTURE_TIMEOUT_MS);
        // libpcap's ~2MB default capture ring overflows on any packet-loop
        // stall at 10G. 16MB holds ~30k min-size frames. No effect on
        // FileSniffer, so set unconditionally.
        config.set_buffer_size(16 * 1024 * 1024);

        try {
            if (liveInp) {
                snif = new Sniffer(fname, config);
                char errbuf[PCAP_ERRBUF_SIZE];
                if (pcap_setnonblock(snif->get_pcap_handle(), 1, errbuf) < 0) {
                    throw std::runtime_error(errbuf);
                }
                snif->set_pcap_sniffing_method(readPackets<dispatchLivePackets>);
                fprintf(stderr, "pping2 %s capturing on %s\n",
                        PPING_VERSION, fname.c_str());
                if (filtLocal) {
                    localIP = localAddrOf(fname);
                    if (localIP.empty()) {
                        filtLocal = false;
                    } else {
                        // Pre-parse localIP into packed bytes so the per-packet
                        // filter compares 16 bytes instead of std::string.
                        // localAddrOf only returns IPv4 today (see its XXX note).
                        try {
                            uint32_t ip_n = IPv4Address(localIP);
                            std::memcpy(localIPBytes.data(), &ip_n, 4);
                            localIPaf = 4;
                        } catch (std::exception&) {
                            filtLocal = false;
                        }
                    }
                }
            } else {
                snif = new FileSniffer(fname, config);
                snif->set_pcap_sniffing_method(readPackets<pcap_loop>);
                // No local-host concept in pcap mode. Disable explicitly
                // rather than rely on the localIPaf == 0 branch in
                // process_packet.
                filtLocal = false;
            }
        } catch (std::exception& ex) {
            std::cerr << "Couldn't open " << fname << ": " << ex.what() << "\n";
            exit(EXIT_FAILURE);
        }
    }
    // Drop before opening --logfile so the open() runs as nobody: root then
    // never touches a path under nobody-owned /var/log/pping2/ even if a
    // future change loses the O_NOFOLLOW in reopenLogfile().
    dropPrivileges("nobody");
    if (!logfilePath.empty()) {
        if (!reopenLogfile(logfilePath.c_str())) {
            std::cerr << "fatal: cannot open --logfile=" << logfilePath
                      << ": " << strerror(errno) << "\n";
            exit(EXIT_FAILURE);
        }
    }
    node = getFQDN();
    if (liveInp && machineReadable) {
        // output every 100ms when piping to analysis/display program
        flushInt /= 10;
    }
    nextFlush = clock_now() + flushInt;

    double nxtSum = 0., nxtClean = 0.;
    int64_t totalPkts = 0;
    struct timespec wallStart, wallEnd;
    clock_gettime(CLOCK_MONOTONIC, &wallStart);

    // Catch Ctrl+C and SIGTERM so the loop exits cleanly. In file mode this
    // lets the wall-clock summary still print after an interrupted long
    // replay. There the flag alone is only checked per matching packet;
    // pcap_breakloop() makes libpcap return from a file with none.
    captureHandle = snif->get_pcap_handle();
    struct sigaction sa{};
    sa.sa_handler = handleSignal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);
    // Only intercept SIGHUP when --logfile is in use; otherwise leave the
    // default (terminate) so pping behaves like a normal CLI tool.
    if (!logfilePath.empty()) {
        struct sigaction sahup{};
        sahup.sa_handler = handleSighup;
        sigemptyset(&sahup.sa_mask);
        sigaction(SIGHUP, &sahup, nullptr);
    }
    if (liveInp) {
        struct sigaction saalrm{};
        saalrm.sa_handler = handleAlarm;
        saalrm.sa_flags = SA_RESTART;  // stdio drops output on EINTR
        sigemptyset(&saalrm.sa_mask);
        sigaction(SIGALRM, &saalrm, nullptr);
        alarm(STATS_PERIOD_S);
    }
    // Ignore SIGPIPE so a closed downstream pipe (e.g. `pping ... | head`)
    // doesn't kill us before the wall-clock summary prints. Writes to the
    // closed fd will return EPIPE, which iostream/printf swallow silently.
    signal(SIGPIPE, SIG_IGN);

    for (const auto& packet : *snif) {
        parsePending = false;
        if (stopRequested) break;
        reopenLogfileIfRequested();
        process_packet(packet);
        ++totalPkts;

        if ((time_to_run > 0. && capTm - startm >= time_to_run) ||
            (maxPackets > 0 && totalPkts >= maxPackets)) {
            printSummary();
            std::cerr << "capture-time: " << (capTm - startm)
                      << "s, " << totalPkts << " packets\n";
            break;
        }
        if (capTm >= nxtSum && sumInt) {
            if (nxtSum > 0.) {
                printSummary();
            }
            nxtSum = capTm + sumInt;

        }
        if (capTm >= nxtClean) {
            nxtClean = capTm + cleanUp(capTm);  // get rid of stale entries
        }
    }

    // Rejects since the last summary would otherwise go unreported.
    const bool quiet = sumExplicit && sumInt == 0.;
    if (malformed > 0 && !quiet) printSummary();

    // Drain every live flow with samples so no accumulator state is dropped
    // on graceful exit (signal, end of pcap, -c, -s).
    if (aggregateOutput) {
        cleanUp(capTm, /*flush_all=*/true);
    }

    // Kernel capture-ring drops, which happen before pping sees the packet and
    // bias RTT high. pcap_stats returns -1 on a FileSniffer savefile, so this
    // is live-capture only. ps_drop updates at block granularity under
    // TPACKET_V3, so a sub-second microburst can be lost without showing here.
    // ps_ifdrop is reported raw, not folded into the percentage: most Linux NIC
    // drivers never increment it, so "0 ifdrop" means unreported.
    if (liveInp && readCaptureStats(snif->get_pcap_handle())) {
        std::cerr << captureLine(captureTotals, RECV_BEFORE_FILTER);
    }

    // Wall-clock is the replay-throughput benchmark. Live capture is bounded
    // by the wire, not by pping, so the number would be meaningless there.
    if (!liveInp) {
        clock_gettime(CLOCK_MONOTONIC, &wallEnd);
        double wallSec = (wallEnd.tv_sec - wallStart.tv_sec) +
                         (wallEnd.tv_nsec - wallStart.tv_nsec) * 1e-9;
        if (totalPkts > 0 && wallSec > 0) {
            fprintf(stderr,
                    "wall-clock: %.3fs, %" PRId64 " packets, %.1f ns/pkt, %.3f Mpps\n",
                    wallSec, totalPkts,
                    wallSec * 1e9 / totalPkts,
                    totalPkts / wallSec / 1e6);
        }
    }

    exit(0);
}

