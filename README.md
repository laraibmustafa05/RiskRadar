# RiskRadar

A dependency vulnerability analysis and risk prioritization tool (CS-214 Data Structures project,
BSCYS-F25-3A). It reads a project's dependency file, builds a dependency graph, finds every direct
and indirect package with BFS, checks each one against the OSV.dev vulnerability database, scores
the risk, ranks the findings with merge sort and writes an interactive HTML report.

## Build

```
g++ -std=c++17 -O2 -Iinclude main.cpp -o riskradar.exe
```

## Usage

Requires Windows 10 or 11 (uses the built-in `curl.exe`) and an internet connection.

```
# Scan a dependency file and open the HTML report
riskradar.exe --file samples\requirements.txt

# Save the results as JSON and CSV too
riskradar.exe --file samples\requirements.txt --json before.json --csv before.csv

# Scan again and show what changed
riskradar.exe --file samples\requirements-v2.txt --baseline before.json

# Benchmark the algorithms
riskradar.exe --benchmark
```

**Supported files:** `requirements.txt`, `package.json`, `package-lock.json`, `Pipfile.lock`, `pom.xml`, `Cargo.toml`, `Cargo.lock`, `go.mod`

See [docs/USAGE.md](docs/USAGE.md) for all options.

## Project layout

The code is split into four modules. Every source file starts with a
header comment naming its module, what it does, and the data structures and
algorithms in it.

```
RiskRadar/
├── main.cpp                         Module 4  command line + pipeline that calls every module
├── include/
│   ├── m1_parsing_graph/            Module 1  Dependency Parsing & Graph
│   │   ├── string_queue.hpp           linked-list queue used by BFS
│   │   ├── graph_engine.hpp           adjacency-list graph, BFS, original file parsers
│   │   └── manifest_parsers.hpp       pom.xml, Cargo.toml, Cargo.lock, go.mod
│   ├── m2_vulnerability_lookup/     Module 2  Vulnerability Lookup & Fix Versions
│   │   ├── osv_engine.hpp             OSV.dev batch query, advisory details, fix verification
│   │   └── fix_engine.hpp             version comparison, lowest safe version
│   ├── m3_risk_analysis/            Module 3  Risk Scoring, Ranking & Analysis
│   │   ├── risk_engine.hpp            risk score model, merge sort ranking
│   │   ├── export_engine.hpp          JSON / CSV save and load of a scan
│   │   ├── diff_engine.hpp            compare two scans (hash map, O(n + m))
│   │   └── benchmark_engine.hpp       time the algorithms against Big-O
│   ├── m4_reporting_ui/             Module 4  Reporting, CLI & User Interface
│   │   ├── report_engine.hpp          HTML report + terminal summary
│   │   └── console_ui.hpp             terminal colours and layout
│   └── nlohmann/json.hpp            third-party JSON library
├── samples/                         example dependency files to scan
└── docs/
    ├── USAGE.md                     commands and flags
    └── CHANGES.md                   notes on the newer features
```

