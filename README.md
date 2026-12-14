# boot-forensics 1.1.0

Read-only Linux boot, systemd, journal and kernel diagnostics. Python 3.9+ on Linux; no third-party Python packages. GPLv3 (see LICENSE).

## Usage

```sh
python3 main.py --dashboard
python3 main.py --only timing units journal
python3 main.py --boot -1 --format json
python3 main.py --save-baseline baseline.json
python3 main.py --baseline baseline.json
python3 main.py --self-test
python3 main.py --help
```

The full diagnostic rule catalog is retained. Compound timing parsing handles hours, minutes, seconds and subsecond units in blame and startup reports. Historical boot selection deliberately limits collection to journal, kernel and boot history; live systemd and hardware state cannot describe a historical boot. The timing dashboard is a plain-text bar display. Command output retention is bounded, and subprocess timeouts terminate the process group. Truncated commands are marked unsuccessful. Baseline exports carry a SHA-256 digest; legacy schema-1 baselines without a digest remain accepted. Digests detect accidental changes, not malicious tampering. Missing comparison fields are skipped, and strict exit status is computed before severity filtering.

## Limitations

The fixture option substitutes command outputs only; it is not an isolated filesystem fixture. Kernel-only rule evaluation, critical-chain compound durations, full timeline reconstruction and distribution-aware boot artifact discovery are not expanded in this release. Journal access and systemd availability depend on the host and privileges. Reports may contain sensitive system configuration and log messages; review before sharing. The tool does not change boot settings. Output limits are per command, not a global memory budget.

## Tests

`python3 main.py --self-test` runs the bundled regression suite. Live systemd validation requires a systemd-based Linux host.
