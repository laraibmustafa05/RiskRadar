# RiskRadar usage

## Build (Windows)
```
g++ -std=c++17 -O2 -Iinclude main.cpp -o riskradar.exe
```
With MSVC: `cl /std:c++17 /O2 /EHsc /utf-8 /Iinclude main.cpp /Fe:riskradar.exe`

It needs `curl.exe` on the PATH, which ships with Windows 10 and 11, and an internet connection to reach api.osv.dev.

## Modes
| Command | What it does |
|---|---|
| `riskradar` | Interactive, as before: asks for the file and the cost multiplier |
| `riskradar --file requirements.txt` | Scans with no prompts |
| `riskradar requirements.txt` | Same as above (the file can be given without `--file`) |
| `riskradar --compare old.json new.json` | Compares two saved scans and writes `compare_report.html` |
| `riskradar --benchmark` | Times the algorithms and writes `benchmark_report.html` |

## Flags
| Flag | Meaning |
|---|---|
| `-f, --file <path>` | Dependency file to scan |
| `-c, --cost <x>` | Cost multiplier (default 1.0) |
| `-o, --out <file.html>` | Report file name (default `risk_report.html`) |
| `--json <file.json>` | Also save the findings as JSON, which `--compare` and `--baseline` can read |
| `--csv <file.csv>` | Also save the findings as CSV |
| `--baseline <old.json>` | Compare this scan with an earlier JSON export, shown as a card in the report |
| `--compare <old.json> <new.json>` | Compare two JSON exports without scanning |
| `--benchmark [maxN]` | Benchmark up to n = maxN (default 100000). With `--file` the charts go into the main report |
| `--bench-runs <k>` | Runs per benchmark point; the median is kept (default 3) |
| `--no-open` | Don't open the report in the browser afterwards |
| `-h, --help` | Show help |

## Supported files
`requirements.txt`, `package.json`, `package-lock.json`, `Pipfile.lock`, `pom.xml`, `Cargo.toml`, `Cargo.lock`, `go.mod`

## Example walkthrough (for the demo)
```
riskradar -f samples\requirements.txt --json before.json --csv before.csv
riskradar -f samples\requirements-v2.txt --baseline before.json --json after.json
riskradar --compare before.json after.json
riskradar --benchmark 100000
```
1. The first scan saves `before.json` and a CSV.
2. The second scan shows what the upgrades fixed and what newly appeared, in a card inside `risk_report.html`.
3. The third command writes the same comparison as a standalone page.
4. The fourth command writes `benchmark_report.html`, with time-vs-n charts for BFS, scoring and merge sort, each next to its Big-O curve. It takes about 15 to 30 seconds.
