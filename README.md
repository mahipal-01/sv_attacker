# C++ SV Attacker

Fast IEC 61850 Sampled Values (SV) forwarding and attack generation in C++.

Three tools in one project:
- **sv_attacker** — single-scenario forwarder with timed attack windows
- **random_attacker** — random/cycling attack phases against live SV streams
- **dataset_generator** — produces balanced 4-class datasets with a fixed schedule

## High-Level Attack Pipeline

```mermaid
flowchart TD
    subgraph Capture["Capture & Parse"]
        direction TB
        A[SV Frame from\nNetwork Interface] -->|pcap_next_ex| B[Parse L2 Header\nMAC, EtherType, VLAN]
        B --> D[Extract Fields\nsvID, smpCnt, 8 samples,\nrefrTm, smpSynch, quality]
    end

    subgraph Schedule["Scheduling & Decision"]
        direction TB
        D --> E{AttackScheduler\nor ModeScheduler}
        E -->|Normal Window| F[Forward Unmodified\n+ Log as Normal]
        E -->|Attack Window| G{Select Attack}
    end

    subgraph Manip["Manipulation Attacks"]
        direction TB
        G -->|data_manipulation| H1[Data Manipulation\n14 sub-modes\nscale, offset, noise...]
        G -->|false_injection| H2[False Injection\nSynthetic sine-wave\nfault samples]
        G -->|man_in_the_middle| H3[Man-in-the-Middle\nMutated samples +\nspoofed src MAC]
    end

    subgraph Traffic["Traffic Attacks"]
        direction TB
        G -->|denial_of_service| I1[DoS\n3 sub-modes\nvalid/zero/extreme flood]
        G -->|packet_flooding| I2[Packet Flooding\nRate amplification\nN copies per frame]
        G -->|mac_arp_flooding| I3[MAC ARP Flooding\nCAM table exhaustion\nrandom src MACs]
    end

    subgraph Timing["Timing / Protocol Attacks"]
        direction TB
        G -->|replay| J1[Replay\n4 sub-modes\ncycle/newest/oldest/random]
        G -->|sequence_manipulation| J2[Seq Manipulation\n5 sub-modes\nrollback/jump/zero/random/max]
        G -->|delay| J3[Delay\n2 sub-modes\nfixed/random buffer]
        G -->|time_sync_attack| J4[Time Sync Attack\nCorrupt smpSynch\nskew refrTm]
        G -->|msg_suppression| J5[Msg Suppression\nBurst drop pattern]
    end

    subgraph Output["Output Layer"]
        direction TB
        F --> K[Forward via\npcap_sendpacket]
        H1 & H2 & H3 --> K
        J1 & J2 & J3 & J4 & J5 --> K
        I1 & I2 & I3 --> L[Dedicated Flood\nThread - synthetic\nframe generation]
        L --> M[High-rate\npcap_sendpacket]
        K & M --> N[Async CSV Logger\nBackground thread\n2000-row batches]
        N --> O[CSV File\n23 columns with\nattack label &\n4-class classification]
    end
```

## Performance

- **Expected throughput**: 95%+ of incoming packets (vs 36% in Python)
- **Latency**: Sub-microsecond per-packet overhead
- **No GIL bottleneck**: True parallelism

## Build Requirements

### Windows

1. **Install Npcap SDK** (if not already installed)
   - Download from https://npcap.com/download/
   - Extract to a known location (e.g., `C:\npcap-sdk\`)

2. **Install CMake** (3.10+)
   - Download from https://cmake.org/download/

3. **Install Visual Studio** (2019 or newer with C++ support) or MinGW

### Build Steps

```bash
# Navigate to the folder
cd cpp_sv_attacker

# Create build directory
mkdir build
cd build

# Configure with Npcap SDK path (adjust path as needed)
cmake .. -DCMAKE_PREFIX_PATH="C:\Users\mahip\Downloads\npcap-sdk-1.16"

# Build all three tools
cmake --build . --config Release
```

## Tools

### 1. sv_attacker — Single-Scenario Forwarder

Runs one attack scenario for a fixed duration, with optional attack/normal window cycling.

```
Usage: sv_attacker [options]
  --scenario <name>          Attack scenario
                               dos           : Application DoS — blasts malformed/extreme-value
                                               SV frames to crash IED parser or relay logic.
                                               Generator mode (not throttled by capture rate).
                               packet_flooding: SV rate amplification — forwards each captured
                                               frame then injects N-1 copies at incremented
                                               smpCnt to overflow the IED SV subscriber buffer.
                                               Same src MAC as real MU (looks legitimate).
                               mac_arp_flooding: CAM table exhaustion — floods the switch
                                               with minimal Ethernet frames (no SV payload)
                                               from thousands of random source MACs, forcing
                                               fail-open (hub) mode for passive eavesdropping.
  --random-attack            Select one of the 13 scenarios at random
  --iface <device>           Capture interface
  --forward-iface <device>   Forward/transmit interface
  --duration <seconds>       Duration (default: 10)
  --app-id <id>              Must be 0x4001; other SV APPIDs are dropped
  --packet-csv <path>        CSV output path
  --csv-queue-size <n>       Max queued CSV packets; 0 means unlimited
  --csv / --no-csv           Enable or disable CSV logging
  --mutation-mode <mode>     DATA_MANIPULATION sub-mode:
                               scale|offset|zero|negate|noise|force_max
                               fault_simulation|phase_inversion|step|ramp
                               fake_sine|phase_shift|harmonic_injection
                               phase_swap_ab|phase_swap_ac
  --replay-mode <mode>       REPLAY sub-mode: cycle|newest|oldest|random
  --delay-mode <mode>        DELAY sub-mode: fixed|random
  --freq-hz <hz>             Grid frequency for sine synthesis (default: 50)
  --phase-shift-deg <deg>    Phase shift angle for phase_shift mode (default: 30)
  --harmonic-frac <frac>     Harmonic amplitude fraction for harmonic_injection (default: 0.3)
  --dm-attack-sec <sec>      Fixed DATA_MANIPULATION attack window duration
  --dm-attack-min-sec <sec>  Random DATA_MANIPULATION attack window minimum (default: 0.25)
  --dm-attack-max-sec <sec>  Random DATA_MANIPULATION attack window maximum (default: 5.0)
  --attack-start-sec <sec>   Warmup before first attack window (default: 5)
  --attack-duration-sec <s>  Each attack window length in seconds (default: 10)
  --normal-gap-sec <sec>     Normal gap between attack windows (default: 5)
  --svid-spoof <id>          Replace svID in DATA_MANIPULATION frames
  --mode-cycle               Cycle through ALL sub-modes sequentially on a flat
                             timeline (no outer attack/normal window cycling).
                             Timeline: [attack-start-sec NORMAL] then:
                               [gap NORMAL] [mode-window-sec MODE[0]]
                               [gap NORMAL] [mode-window-sec MODE[1]] ...
                               [gap NORMAL] [mode-window-sec MODE[N-1]] [gap]
                             attack-duration-sec and normal-gap-sec are IGNORED.
                             Scenarios with sub-modes: data_manipulation (15),
                             man_in_the_middle (15), denial_of_service (4),
                             replay (4), sequence_manipulation (5), delay (2).
                             Others: runs as single continuous attack block.
  --mode-window-sec <s>      Seconds per sub-mode window in cycle mode (default: 1.0)
  --mode-gap-sec <s>         Normal gap between sub-modes in cycle mode (default: 0.5)
  --list-attacks             Print supported attack names
  --list-interfaces          Print Npcap interfaces
```

**Examples:**

```powershell
# Basic forwarding for 30 seconds
.\sv_attacker.exe --duration 30

# Run a specific attack
.\sv_attacker.exe --scenario data_manipulation --duration 30

# Attack on a percentage of packets
.\sv_attacker.exe --scenario data_manipulation --attack-percent 40 --duration 30

# Pick a random attack
.\sv_attacker.exe --random-attack --duration 30

# Specify interfaces
.\sv_attacker.exe --iface "\Device\NPF_{DAF02E72-9012-41C6-A703-E0EB79CAAF7F}" --forward-iface "\Device\NPF_{5CD374DE-2673-4EEF-99DE-15A3C15FF387}" --duration 20

# List available interfaces
.\sv_attacker.exe --list-interfaces

# Disable CSV logging (faster)
.\sv_attacker.exe --duration 30 --no-csv

# Cycle through all sub-modes
.\sv_attacker.exe --scenario data_manipulation --mode-cycle --duration 60
```

---

### 2. random_attacker — Random/Cycle-All Attacker

Captures live SV traffic, alternates between normal gaps and randomly-selected attack phases. Useful for testing IDS/ML models with unpredictable attack patterns.

```
Usage: random_attacker [options]
  --iface <device>           Capture interface
  --forward-iface <device>   Forward interface
  --cycle-all                Iterate through every attack scenario once (random mode each)
  --packet-csv <path>        CSV output path
  --csv-queue-size <n>       Max queued CSV packets
  --delay-ms <n>             Delay attack latency (default: 50)
  --src-mac <mac>            Source MAC for generated frames
  --dst-mac <mac>            Destination MAC for generated frames
  --freq-hz <hz>             Grid frequency (default: 50)
  --phase-shift-deg <deg>    Phase shift angle (default: 30)
  --harmonic-frac <frac>     Harmonic fraction (default: 0.3)
  --no-attack                No-op mode: forward all packets as normal (useful for baselines)
  --no-csv                   Disable CSV logging
  --list-interfaces          List Npcap interfaces
  --help                     This help

Press Ctrl+C to stop.
```

**Phase timing** (hardcoded in `random_attacker.cpp`):
- Initial normal: 0.15–0.3s
- Normal gaps between attacks: 1.5–7.0s (random)
- Attack durations: 1–2s default (DoS 0.5–0.6s, Flood 0.3–0.8s, MsgSupp 0.5–4s)

**Examples:**

```powershell
# Random attacks with default timing
.\Release\random_attacker.exe --iface "\Device\NPF_{...}" --forward-iface "\Device\NPF_{...}"

# Cycle through every attack scenario once
.\Release\random_attacker.exe --iface "\Device\NPF_{...}" --forward-iface "\Device\NPF_{...}" --cycle-all

# Baseline mode — forward all packets unchanged (no mutations, no floods)
.\Release\random_attacker.exe --iface "\Device\NPF_{...}" --forward-iface "\Device\NPF_{...}" --no-attack

# With CSV output
.\Release\random_attacker.exe --iface "\Device\NPF_{...}" --forward-iface "\Device\NPF_{...}" --packet-csv sv_random.csv
```

---

### 3. dataset_generator — Balanced 4-Class Dataset Generator

Produces a fixed-schedule dataset of ~200k rows balanced across four classification classes: **Normal**, **Manipulation**, **Traffic**, and **Timing/Protocol**. Designed for training ML-based intrusion detection systems.

```
Usage: dataset_generator [options]
  --iface <device>           Capture interface
  --forward-iface <device>   Forward/transmit interface
  --packet-csv <path>        CSV output path (default: sv_dataset.csv)
  --csv-queue-size <n>       Max queued CSV packets; 0 means unlimited
  --delay-ms <n>             Delay attack latency (default: 50)
  --src-mac <mac>            Source MAC for generated DoS frames
  --dst-mac <mac>            Destination MAC for generated DoS frames
  --list-interfaces          Print Npcap interfaces
```

**Fixed Schedule** (defined in `build_dataset_schedule()`):

| Class | Attack(s) | Duration | Est. Rows |
|-------|-----------|----------|-----------|
| Normal | — | 10s initial + 0.5s final + gaps | ~54,400 |
| Manipulation | DM (11 modes), FDI (2×), MITM (5 modes) | varies | ~51,700 |
| Traffic | DoS (3 modes), Packet Flood | varies | ~50,000 |
| Timing/Protocol | Replay (3×), Seq (4 modes), Delay (2×), TimeSync (2×), MsgSupp | varies | ~51,200 |

**Examples:**

```powershell
# Generate dataset
.\Release\dataset_generator.exe --iface "\Device\NPF_{...}" --forward-iface "\Device\NPF_{...}"

# Custom CSV path
.\Release\dataset_generator.exe --iface "\Device\NPF_{...}" --forward-iface "\Device\NPF_{...}" --packet-csv my_dataset.csv
```

---

## CSV Output Format

All three tools produce CSV with the same columns:

```
source,destination,type,appId,length,svID,datSet,smpCnt,confRev,refrTm,refrTmQuality,
smpSynch,smpRate,Ia_A,Ib_A,Ic_A,In_A,Va_V,Vb_V,Vc_V,Vn_V,forwardTime,attack,classification
```

- **attack** — label identifying the attack type (`"normal"`, `"data_manipulation"`, `"denial_of_service"`, etc.)
- **classification** — 4-class label (`"Normal"`, `"Manipulation"`, `"Traffic"`, `"Timing/Protocol"`)

## Supported Attack Scenarios

| Scenario | Description | Classification |
|----------|-------------|----------------|
| `none` | Normal forwarding, no attack | Normal |
| `eavesdropping` | Passive capture, no modification | Normal |
| `data_manipulation` | Mutates sample values (scale, offset, noise, phase shift, etc.) | Manipulation |
| `false_injection` | Injects synthetic sine-wave samples simulating fault conditions | Manipulation |
| `man_in_the_middle` | Forwards mutated samples with spoofed source MAC | Manipulation |
| `denial_of_service` | Floods synthetic extreme/zero/valid SV frames | Traffic |
| `packet_flooding` | Rate amplification — floods copies of captured frames | Traffic |
| `replay` | Replays previously captured frames from a rolling buffer | Timing/Protocol |
| `sequence_manipulation` | Corrupts smpCnt (jump, zero, random, max) | Timing/Protocol |
| `delay` | Buffers and delays packets by a configurable window | Timing/Protocol |
| `time_sync_attack` | Corrupts smpSynch and refrTm to simulate synchronization loss | Timing/Protocol |
| `msg_suppression` | Selectively drops packets in bursts | Timing/Protocol |
| `mac_arp_flooding` | CAM table exhaustion via random-source-MAC frames (generator mode) | Traffic |

## Comparison: Python vs C++

| Metric | Python | C++ |
|--------|--------|-----|
| Forwarding rate (240k pkt/sec input) | ~86k (36%) | ~228k (95%) |
| Per-packet overhead | 25-50 μs | 0.1-1 μs |
| Memory per packet | ~10KB overhead | ~100 bytes |
| CPU utilization | High (GIL) | Efficient |

## Implementation Details

- **APDU parsing**: BER/TLV parsing extracts SV identity fields, timing fields, sequence counters, samples, and qualities
- **Decoded CSV logging**: CSV rows include source/destination, APPID, svID, datSet, smpCnt, confRev, refrTm, smpSynch, smpRate, and eight decoded current/voltage channels
- **refrTm format**: CSV `refrTm` is stored as numeric epoch seconds with fractional-second precision
- **Packet mutation**: Attack scenarios rebuild valid SV frames when modifying samples, sequence numbers, sync fields, or source MACs
- **Data manipulation windows**: `data_manipulation` starts with normal traffic, then uses timed attack bursts; each burst randomly selects 1-8 current/voltage channels to mutate
- **Async CSV logging**: Background thread with batching (500 rows per write)
- **100ms pcap timeout**: Optimal for batch processing at high rates

## Troubleshooting

### "Failed to open capture device"
- Ensure Npcap is installed
- Run with Administrator privileges
- Check interface name with `--list-interfaces`

### "pcap_sendpacket failed"
- Ensure both interfaces are valid Ethernet adapters
- Capture and forward interfaces must be different
- Check Npcap is in "WinPcap Compatible Mode"

### "library machine type 'x86' conflicts with target machine type 'x64'"
- Reconfigure the build after updating `CMakeLists.txt` so CMake refreshes the cached `PCAP_LIBRARY` path.
- For an x64 build, CMake should print `Found Npcap library: .../Lib/x64/wpcap.lib`.
- If it still links `.../Lib/wpcap.lib`, run CMake configure again in that build directory before building.

### Low forwarding rate
- Disable CSV logging with `--no-csv` to isolate CSV I/O overhead
- Increase CSV buffering with `--csv-queue-size 500000` if forwarding is clean but `csv_dropped` is nonzero
- Ensure physical network connections between adapters
- Check Task Manager for other processes using the interfaces

## Notes

- Run with Administrator privileges so Npcap can capture and transmit raw Ethernet frames.
- Inline attacks that drop or delay traffic should use different capture and forward interfaces.
- `denial_of_service` and `mac_arp_flooding` are generator-style attacks and transmit synthetic SV frames without waiting for inbound SV traffic.
- `dataset_generator` uses a fixed schedule defined in `build_dataset_schedule()` — edit durations there to adjust class balance.
- `random_attacker` phase timing is defined in `run_random_attacker()` — edit `rand_real()` ranges to adjust timing.
