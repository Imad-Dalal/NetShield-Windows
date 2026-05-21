# NetShield

Network Packet Sniffer and Port Scan Detection System built with Spring Boot, Pcap4J/Npcap, SQL Server, and React.

## Troubleshooting Port Scan Detection

If Nmap port scans from another PC on the LAN are not generating alerts, or the traffic chart freezes, follow these steps:

### Step 1: Check the Debug Endpoint

Open your browser and navigate to:

```
http://localhost:8080/api/system/debug
```

Check the `lastPacketSecondsAgo` field:
- If it is **0-5**, packets are arriving normally.
- If it is **> 10**, the capture interface is wrong or Npcap is not receiving packets.

### Step 2: Verify the Network Interface

If `lastPacketSecondsAgo > 10`, check the `availableInterfaces` array in the debug response. Look for the interface that has your machine's LAN IP address. Copy its `name` field (it will look like `\Device\NPF_{4B8E4D2A-1F3C-4A2B-9E8D-123456789ABC}`) and paste it into `application.properties`:

```properties
netshield.capture.interface=\Device\NPF_{YOUR-GUID-HERE}
```

You can also view all interfaces at:
```
http://localhost:8080/api/system/interfaces
```

### Step 3: Check Console Logs

Look for the following in the application console:

- `=== Available Pcap4J Network Interfaces ===` — lists all detected interfaces on startup
- `WindowStats: size=..., tcp=..., topIPs=...` — logged every 2 seconds, shows what the detection engine sees
- `Capture handle opened — snaplen=..., timeout=...ms` — confirms the handle opened correctly

If no `WindowStats` lines appear, the capture is not receiving packets.

### Step 4: Run as Administrator

Pcap4J/Npcap requires Administrator privileges to capture packets. Make sure you are running the application as Administrator:

```powershell
# Right-click your terminal → "Run as Administrator"
# Then start the application:
mvn spring-boot:run
```

### Step 5: Verify Npcap Installation

Make sure Npcap was installed with **"WinPcap API-compatible Mode"** checked. To verify:

1. Open `Control Panel > Programs and Features`
2. Find `Npcap` in the list
3. If unsure, reinstall Npcap from https://npcap.com/ and ensure the checkbox is selected

### Step 6: Check Windows Firewall Rules

A previous block rule may be interfering with captured traffic. Check with:

```powershell
netsh advfirewall firewall show rule name=all | findstr NetShield
```

If a stale rule exists, remove it:

```powershell
netsh advfirewall firewall delete rule name="NetShield Block <IP>"
```

### Step 7: Restart Capture if Frozen

The capture auto-restarts via a watchdog if no packets arrive for 10+ seconds. You can also manually trigger a restart by calling:

```
POST http://localhost:8080/api/system/restart
```

(If you add this endpoint, or simply restart the application.)

---

## Quick Start

1. Install Npcap with WinPcap API-compatible Mode
2. Configure `netshield.capture.interface` in `application.properties`
3. Run as Administrator: `mvn spring-boot:run`
4. Open `http://localhost:8080/api/system/debug` to verify capture is working

## Simulation Mode

The dashboard includes a built-in alert simulation that generates realistic fake alerts
and traffic stats to prove the full pipeline works (WebSocket → React → database → UI).

- **Green button "▶ start simulation"** — click to start generating fake alerts every 15 seconds
- **Red button "⏹ stop simulation"** — click to stop
- A pulsing green dot appears when simulation is running
- The toggle state survives page refresh (checked on mount via `GET /api/simulate/status`)

### Simulation Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/simulate/start` | Start simulation |
| POST | `/api/simulate/stop` | Stop simulation |
| GET | `/api/simulate/status` | Check if running |
| POST | `/api/simulate/alert` | Trigger one alert manually |

### Manual Alert Trigger

Click the "⚡ test alert" button or send:
```
POST http://localhost:8080/api/simulate/alert
{ "type": "PORT_SCAN", "severity": "CRITICAL", "srcIp": "192.168.1.45" }
```

To disable simulation entirely, set `netshield.simulation.enabled=false` in `application.properties`.

## Testing Ping Detection (End-to-End Pipeline Verification)

To verify the capture pipeline works end-to-end, use the built-in ICMP ping detection rule:

### From the attacking PC, run:
```
ping 192.168.x.x
```
(Windows built-in ping sends ICMP type 8 Echo Request packets)

### On the NIDS console, you should see within 1-2 seconds:
```
[INFO]  ICMP packet captured: 192.168.x.x -> 192.168.x.x type=8 code=0
[WARN]  PING ALERT: 192.168.x.x -> 192.168.x.x (Echo Request (ping))
[INFO]  Alert persisted and broadcast: type=PING_DETECTED src=192.168.x.x
```

### If you see the ICMP captured log but NO ping alert:
The issue is in AnalysisEngine not passing packets to PingDetectionRule.

### If you see NO ICMP captured log at all:
The issue is in PacketSniffer not parsing ICMP — double check the Npcap interface name.

### If you see nothing at all in the console:
The interface is wrong. Run `GET http://localhost:8080/api/system/interfaces` to see all available Npcap interface names and update `netshield.capture.interface` accordingly.

### Alert Cooldown
Ping alerts have a 10-second cooldown per source IP to prevent flooding. The first ICMP packet triggers an alert; subsequent packets from the same IP within 10 seconds are silently ignored.
