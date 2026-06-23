# Quick Start Guide - C++ SV Attacker

## 1. Install Dependencies

### Step 1: Install Npcap SDK
1. Download Npcap from https://npcap.com/download/
2. Run the installer and select "WinPcap API-compatible Mode"
3. Extract the SDK (if separate download) to `C:\npcap-sdk\`

### Step 2: Install CMake
1. Download from https://cmake.org/download/
2. Install and make sure to add to PATH

### Step 3: Install Visual Studio (if not already installed)
1. Download Visual Studio Community from https://visualstudio.microsoft.com/
2. Install with C++ Desktop Development workload

## 2. Build the C++ Application

### Option A: Using build.bat (Easiest)
```powershell
cd cpp_sv_attacker
.\build.bat
```

### Option B: Manual CMake build
```powershell
cd cpp_sv_attacker
mkdir build
cd build
cmake .. -G "Visual Studio 17 2022" -A x64
cmake --build . --config Release
```

## 3. Run the Application

**IMPORTANT: Run Command Prompt or PowerShell as Administrator**

```powershell
# List available interfaces
.\Release\sv_attacker.exe --list-interfaces

# Run for 30 seconds
.\Release\sv_attacker.exe --duration 30

# Run with specific interfaces
.\Release\sv_attacker.exe --iface "\Device\NPF_{1AB5213F-A97B-48BB-9EF7-B762F45E9ED2}" `
                          --forward-iface "\Device\NPF_{506CC1EC-8565-4AB3-B454-B4FF711AAACB}" `
                          --duration 60

# Run without CSV logging (faster)
.\Release\sv_attacker.exe --duration 30 --no-csv
```

## Expected Output

```
Starting SV attack forwarding (C++ version)
Capture interface: \Device\NPF_{...}
Forward interface: \Device\NPF_{...}
Duration: 30 seconds
CSV logging: sv_capture.csv
[attack] capture opened on interface: \Device\NPF_{...}
[attack] forward opened on interface: \Device\NPF_{...}
[attack] none - forwarding unchanged SV (fast path, no parsing)
none status: sv=8000 forwarded=8000 dropped=0 parse_errors=0
...
none complete: sv=228000 forwarded=228000 dropped=0 parse_errors=0
[csv] logged 228000 forwarded frames to sv_capture.csv
```

## Comparison with Python Version

With 240,000 packets/second incoming:
- **Python**: Forwards ~86,000 packets (36%)
- **C++**: Forwards ~228,000 packets (95%)

## Troubleshooting

### "CMake not found"
- Install CMake from https://cmake.org/download/
- Add CMake to system PATH
- Restart terminal

### "Npcap not found"
- Install Npcap SDK from https://npcap.com/
- Extract to `C:\npcap-sdk\` OR `C:\Program Files\Npcap\`
- Ensure SDK folder has `Include/` and `Lib/` subdirectories

### "Failed to open capture device"
- Run Command Prompt as Administrator
- Verify interface name with `--list-interfaces`
- Ensure Npcap is installed and working

### "pcap_sendpacket failed"
- Use separate physical Ethernet adapters for capture and forward
- Both adapters must be connected (or bridged for testing)
- Check that forward-iface is different from capture iface

## Next Steps

- Modify `sv_attacker.cpp` to add APDU parsing for attack scenarios
- Extend with data manipulation, injection, etc.
- Integrate with your test harness
