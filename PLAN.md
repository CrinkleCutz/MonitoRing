# MonitoRing — multi-vendor support (Ring + Nest + Arlo)

## Context

`bennjordan/MonitoRing` is a privacy-demonstration tool that takes a PCAP and infers when a Ring camera saw motion (or was being live-viewed) by watching bytes/second from the camera's IP and flagging seconds above a fixed threshold (default 500 KB/s). The detection is camera-agnostic at its core — it doesn't parse Ring's protocol — so it already "works" on any IP camera if you point it at the right IP.

The user (CrinkleCutz) wants first-class support for **Google Nest** and **Arlo** cameras in their fork, with the same defensive/educational framing. Two issues block naive reuse:

1. **Nest wired cameras stream continuously to Google** (constant ~100–200 KB/s baseline). A flat 500 KB/s threshold misfires — either constantly tripping (high baseline) or never tripping (motion buried in stream variance). A rolling-baseline + delta detector handles both event-driven (Ring/Arlo) and continuous (Nest) cameras with one mechanism.
2. **Single-camera, single-viewer assumption** — current script hardcodes one of each. Real households mix vendors and have multiple cameras.

Outcome: a v0.3 script that audits multi-camera mixed-vendor households from one PCAP, auto-identifies each camera's vendor from DNS/SNI in the capture, and uses a baseline-aware detector that doesn't assume idle cameras go silent.

The original `MonitoRing-0.2.py` stays untouched so existing users aren't broken.

## Repo state (already done)

- Forked `bennjordan/MonitoRing` → `CrinkleCutz/MonitoRing`
- Cloned to `/Users/goralski/Desktop/Claude_Projects/MonitoRing`
- Remotes: `origin` = fork, `upstream` = bennjordan
- Working branch for this work: `feature/multi-vendor` (to be created)

## Files

### New
- `MonitoRing-0.3.py` — main script (~400 lines)
- `vendors.py` — vendor presets as plain dicts (Ring, Nest, Arlo)
- `config.example.json` — template multi-camera config
- README updated with v0.3 section + vendor notes

### Untouched
- `MonitoRing-0.2.py` — kept as-is for back-compat

## Design

### `vendors.py` — vendor presets

Plain Python module, no class hierarchy. Each vendor is a dict:

```python
RING = {
    "name": "Ring",
    "hostname_patterns": [
        r"\.ring\.com$",
        r"^prod\.ring\.devices\.a2z\.com$",
    ],
    "expected_profile": "event",      # idle ~0, bursts on motion
    "delta_multiplier": 6.0,          # motion = baseline * 6
    "min_motion_kbps": 100,           # absolute floor to avoid noise
    "min_baseline_window_s": 30,
}

NEST = {
    "name": "Nest",
    "hostname_patterns": [
        r"\.dropcam\.com$",
        r"\.nest\.com$",
        r"^home\.nest\.com$",
    ],
    "expected_profile": "continuous",  # constant stream, motion = bitrate bump
    "delta_multiplier": 2.5,           # less aggressive — high baseline
    "min_motion_kbps": 50,
    "min_baseline_window_s": 60,
}

ARLO = {
    "name": "Arlo",
    "hostname_patterns": [
        r"\.arlo\.com$",
        r"\.arlo\.video$",
        r"\.arloxcld\.com$",
    ],
    "expected_profile": "event",
    "delta_multiplier": 5.0,
    "min_motion_kbps": 80,
    "min_baseline_window_s": 30,
}

ALL = [RING, NEST, ARLO]
```

Hostname patterns are intentionally specific (avoid generic AWS/Google CDN ranges that would false-positive). Patterns are compiled once at import.

### `MonitoRing-0.3.py` — flow

```
1. parse_args / load_config / interactive_prompt
2. first_pass(pcap)        # walk once, build ip→{hostnames, vendor_guess} map from DNS + SNI
3. resolve_cameras(config, first_pass)  # merge user config with auto-detect; manual overrides win
4. second_pass(pcap)       # walk again, aggregate bytes/sec per camera and per viewer (IPv4+IPv6)
5. classify(traffic, vendor)  # rolling-baseline detector per camera
6. report(csv, console)
```

Two passes is deliberate: pyshark FileCapture is a generator that doesn't rewind cleanly across mixed packet types, and the auto-detect output influences the second pass's bookkeeping. Cleaner than one-pass + post-hoc fixup.

#### First pass (auto-detect)

Walk every packet. For each packet:
- If `pkt.dns` exists and is a response with answers → for each A/AAAA answer, record `ip → hostname`.
- If `pkt.tls.handshake_extensions_server_name` exists → record `pkt.ip.dst → hostname`.

After the pass, for each IP in user's camera list (or every IP if no list):
- Match collected hostnames against each vendor's `hostname_patterns`.
- If exactly one vendor matches → `vendor_guess = that vendor`.
- If multiple or zero → `vendor_guess = None`, log what was seen.

Print a summary like:
```
[auto-detect] 192.168.1.42 → Ring (matched api.ring.com, fw.ring.com)
[auto-detect] 192.168.1.55 → Nest (matched nexus-eu1.dropcam.com)
[auto-detect] 192.168.1.99 → unknown (no matching hostnames in capture)
```

#### Second pass (bandwidth aggregation)

Per-second bucket per camera, per viewer. Critical fix from v0.2: handle **IPv6** by checking `pkt.ipv6` when `pkt.ip` is absent. Many smart cameras prefer IPv6 on modern networks — the v0.2 script silently misses that traffic.

#### Detection — rolling baseline + delta

For each camera's per-second series:
- Compute rolling median over the trailing `min_baseline_window_s` seconds.
- For each second, motion = bucket > max(baseline × `delta_multiplier`, `min_motion_kbps`).
- For viewers, keep the v0.2 simple flat threshold (live-viewing produces a clear sustained spike from the phone, not a bandwidth profile that benefits from baseline tracking).

Median (not mean) is intentional — robust to the motion bursts themselves polluting the baseline.

For the first `min_baseline_window_s` seconds of capture there's no baseline yet; mark those rows `Warming` and don't classify. Honest about the warmup; users can extend their PCAP.

### Config file

`config.example.json`:
```json
{
  "cameras": [
    { "ip": "192.168.1.42", "vendor": "auto", "label": "Front Door" },
    { "ip": "192.168.1.55", "vendor": "nest", "label": "Backyard" }
  ],
  "viewers": [
    { "ip": "192.168.1.100", "label": "iPhone" }
  ],
  "viewer_threshold_kbps": 500
}
```

`vendor` accepts `"ring"`, `"nest"`, `"arlo"`, or `"auto"`. `auto` defers to the first-pass detector and falls back to interactive prompt if detection is ambiguous.

If no config file given, fall back to v0.2-style interactive prompts but with a vendor picker.

### Output

CSV per camera (rather than v0.2's wide single CSV) — keeps columns sane when there are 5 cameras:
- `Audit_<label>_<HHMMSS>.csv` per camera with columns: `Timestamp, KBps, Baseline_KBps, Event`
- `Audit_viewers_<HHMMSS>.csv` for viewer activity
- Console prints non-idle events inline as v0.2 does.

## Edge cases (DEC-001 stress-test)

| Case | Handling |
|---|---|
| IPv6 traffic | Check `pkt.ipv6` in addition to `pkt.ip` (v0.2 silently drops these) |
| PCAP fragment with no DNS/TLS handshake (long-running connection started before capture) | Auto-detect returns unknown; interactive prompt asks user to set vendor manually |
| Encrypted DNS (DoH/DoT) | DNS won't resolve, but TLS SNI still leaks → SNI is the primary signal, DNS is supplementary |
| Camera behind CGNAT / single visible IP | Still works — we identify by IP regardless of NAT |
| Camera using shared CDN IP that also serves other traffic | Hostname patterns are vendor-specific (`*.ring.com`, not `*.amazonaws.com`), so unrelated CDN traffic won't trigger a false vendor match. Bandwidth attribution stays correct because we filter by camera IP, not by hostname. |
| Multiple cameras of same vendor | Each gets its own row in config + own CSV |
| Mixed vendors in one household | Explicitly supported |
| Sub-second bursts | Per-second buckets stay (matches v0.2). Acceptable for inference-grade detection. |
| Clock skew on PCAP timestamps | Passed through unchanged; users see PCAP-relative times |
| Large PCAP (multi-GB) | Two passes doubles wall time but pyshark is the bottleneck either way; progress meter every 1000 packets |
| User runs against PCAP with no matching IPs | Same friendly "no traffic found" error v0.2 has |
| `pyshark` field-missing exceptions on malformed packets | Wrap per-packet logic in try/except, count + report skipped packets at end (not per-packet — would spam) |

## Verification — automated test suite

This is a detection tool. Every change risks silently breaking inference correctness. Manual PCAP eyeballing is exactly what should be automated. Adding tests is part of this PR, not a deferred nice-to-have.

### Strategy: split the testable surface

Most of the logic doesn't need a PCAP at all. Only the pyshark integration does. So:

| Layer | Test type | PCAP needed? |
|---|---|---|
| Vendor hostname regex matching | pure unit | no |
| Rolling-baseline + delta detector | pure unit (synthetic per-second series) | no |
| Config JSON loader / normalizer | pure unit | no |
| Auto-detect resolver (`ip→hostnames` → vendor) | pure unit (fake input map) | no |
| First-pass DNS/SNI extraction | integration | yes (small synthetic) |
| End-to-end pipeline (PCAP in, CSV out) | integration | yes (small synthetic) |

### New files

```
tests/
  __init__.py
  conftest.py           # pytest fixtures + scapy-backed PCAP factory
  test_vendors.py       # hostname patterns: feed strings, assert match
  test_detector.py      # synthetic series → assert event labels (Warming, Idle, Motion)
  test_config.py        # JSON in → normalized config out; bad inputs → clear errors
  test_autodetect.py    # fake {ip: [hostnames]} → assert vendor resolution
  test_e2e.py           # build PCAP via scapy → run main() → assert CSV contents
  fixtures/
    (no checked-in binaries — PCAPs built at test time)
requirements.txt        # pyshark
requirements-dev.txt    # pytest, scapy
pytest.ini              # testpaths=tests, quiet output
.github/workflows/test.yml
```

No binary fixtures in git. PCAPs are built per-test via scapy in `conftest.py` — tests are self-documenting (you can read the packet construction) and the fixtures regenerate with the code.

### Synthetic PCAP factory (sketch)

```python
# conftest.py
from scapy.all import wrpcap, Ether, IP, IPv6, TCP, UDP, DNS, DNSQR, DNSRR, Raw

def build_pcap(path, packets):
    """packets: list of scapy packets with .time set"""
    wrpcap(str(path), packets)

@pytest.fixture
def pcap_with_dns_and_traffic(tmp_path):
    """Build a PCAP with: DNS response for nexus.dropcam.com → 10.0.0.55,
    then 120s of ~150 KB/s baseline traffic from 10.0.0.55,
    then a 10s burst to 800 KB/s, then back to baseline."""
    ...
    return path
```

TLS SNI is fiddly in vanilla scapy — easiest path is to hand-craft a TLS Client Hello as `Raw` bytes with the SNI extension; tshark dissects it correctly. One helper in `conftest.py`, used by tests that need it.

### Concrete test cases (representative — not exhaustive)

`test_vendors.py`
- `nexus-eu1.dropcam.com` → Nest
- `api.ring.com` → Ring
- `mqtt-cluster.arloxcld.com` → Arlo
- `s3.amazonaws.com` → no match (regression guard against over-broad patterns)
- `evil-ring.com.attacker.example` → no match (anchor regex correctness)

`test_detector.py`
- Series `[0]*120` → all `Idle` after warmup, `Warming` for first 60s
- Continuous-stream Nest profile `[150]*120 + [800]*10 + [150]*60` → bursts flagged as `Motion`, baseline rows `Idle`
- Event Ring profile `[0]*60 + [0]*60 + [600]*10 + [0]*60` → motion flagged
- Single-second spike below `min_motion_kbps` → not flagged (noise floor works)
- Sustained baseline drift → baseline tracks, no false positives

`test_autodetect.py`
- `{ "10.0.0.5": ["api.ring.com"] }` → Ring
- `{ "10.0.0.5": ["api.ring.com", "nest.com"] }` → ambiguous → unknown (don't guess on conflict)
- `{ "10.0.0.5": [] }` → unknown
- Manual override beats auto-detect

`test_config.py`
- Valid config → parsed
- Missing required field → clear `ConfigError` with which field
- Unknown vendor name → list of valid vendors in error
- `vendor: "auto"` → marked for first-pass resolution

`test_e2e.py` (one test, the integration smoke)
- Build PCAP with DNS + 3 minutes of camera traffic
- Run `main(["--config", str(config_path), "--pcap", str(pcap_path)])`
- Assert: CSV exists, has expected number of rows, motion seconds match expected timestamps, console output includes auto-detect line

### CI

`.github/workflows/test.yml` — runs on push and PR:

```yaml
name: tests
on: [push, pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        python: ["3.10", "3.11", "3.12"]
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "${{ matrix.python }}" }
      - run: sudo apt-get update && sudo apt-get install -y tshark
      - run: pip install -r requirements.txt -r requirements-dev.txt
      - run: pytest -v
```

`tshark` is the only system dep; `apt-get install tshark` on Ubuntu runners adds ~5s. pyshark + scapy install in ~15s. Full CI run: well under a minute.

### What stays manual

One thing genuinely needs a human: **calibrating thresholds against your actual home network**. Synthetic tests prove the detector classifies a known series correctly; they can't tell you whether `delta_multiplier=6.0` is the right value for *your* Ring camera on *your* WiFi. That's a real-PCAP exercise, but it's tuning, not verification of correctness.

### Back-compat check

Add one test that runs `MonitoRing-0.2.py` against a synthetic PCAP and asserts its CSV format is unchanged — guards against accidentally breaking the legacy script while editing shared bits (there are none planned, but the test costs nothing).

## Phase 2 (deferred — not in this PR)

- **Calibration mode** — capture 60s of idle traffic from a new camera, suggest threshold values for that vendor on this user's network. Useful but adds CLI surface.
- **Live capture mode** — pyshark supports `LiveCapture`. Out of scope; tool is intentionally PCAP-based.
- **Wyze, Eufy, Blink** — same architecture, just more entries in `vendors.py`. Add when user wants them.
- **Doorbell-press detection** — Ring/Nest doorbells produce a distinct upstream burst pattern on press; could be classified separately from generic motion.

## Workflow

1. Create `feature/multi-vendor` branch from `main` in the local clone.
2. Implement `vendors.py`, `MonitoRing-0.3.py`, `config.example.json`.
3. Update README with v0.3 section.
4. Commit, push to `origin/feature/multi-vendor`.
5. Optionally open a draft PR back to `bennjordan/MonitoRing` if user wants to upstream.
