# RiskRadar: new features

Built on the graph-and-terminal version. The original algorithms are unchanged: BFS (`analyzeBFS`), the OSV batch query, the CY-103 risk score and merge sort all work exactly as before. The new features sit around them.

## 1. Fix suggestions (lowest safe version)
- New `include/m2_vulnerability_lookup/fix_engine.hpp`:
  - `compareVersions()` orders versions in any ecosystem (1.2.10 > 1.2.9, 2.0.0-rc1 < 2.0.0, v1.4.0 = 1.4.0).
  - `evaluate()` reads an OSV advisory's `introduced` / `fixed` / `last_affected` events and works out whether a version is affected, and which `fixed` version closes that range.
  - `lowestSafeVersion()` uses fixed-point iteration. It starts at the current version, and while any advisory still affects the candidate, it raises the candidate to that advisory's fix. The result is safe against every advisory at once, not just the first one.
- `osv_engine.hpp`: it now downloads every advisory for a vulnerable package (cached, up to 12 at first). It then asks OSV in one batch whether each suggested version is clean. Anything OSV still reports is added, and the version is computed again, for up to 4 rounds. The remediation text says whether OSV confirmed the version.
- Advisories with no fixed release are listed as "no fix yet".
- In the report: a new **Upgrade to** column with patch/minor/major tags, a **Fixable by upgrade** KPI tile, and an "Advisories considered" list in each row's detail panel. The terminal table has a **Fix ≥** column and an "Upgrade to" line.
- Scoring still uses the top advisory, as before.

## 2. More file formats
New `include/m1_parsing_graph/manifest_parsers.hpp`, which falls back to the original parser for the old formats:
| File | Ecosystem | Notes |
|---|---|---|
| `pom.xml` | Maven | `${property}` substitution, `<dependencyManagement>` versions, plugins skipped |
| `Cargo.toml` | crates.io | `[dependencies]`, dev/build/target tables, inline tables, `package =` renames |
| `Cargo.lock` | crates.io | the full transitive graph, so BFS depth is real |
| `go.mod` | Go | `require` blocks, `// indirect`, `v` prefix and `+incompatible` stripped for OSV |

## 3. JSON / CSV export and `--file`
- New `include/m3_risk_analysis/export_engine.hpp`. The JSON export (`riskradar-scan/1`) has the scan metadata, graph stats, a severity summary and every finding, including its fix version. It is also the input for scan comparison.
- The CSV export opens in Excel. It is UTF-8 with a BOM, quoted per RFC 4180, and protected against formula injection.
- `main.cpp` now takes command-line flags (see USAGE.md). With no `--file`, the interactive prompts run as before.

## 4. Scan comparison
- New `include/m3_risk_analysis/diff_engine.hpp`. Packages are matched with a hash map keyed on ecosystem + name, which is O(n + m). Each package is sorted into **fixed / new / risk up / risk down / same risk**, with the advisories added or resolved for each.
- `--baseline old.json` adds a "Changes since baseline scan" card to the main report.
- `--compare old.json new.json` writes a standalone `compare_report.html`, with no new scan.
- The terminal prints a coloured change list.

## 5. Benchmark mode
- New `include/m3_risk_analysis/benchmark_engine.hpp`. It times the project's own code on generated inputs from n = 1,000 to 100,000:
  graph build (`addEdge`), BFS (`analyzeBFS`), risk scoring, merge sort (`mergeSort`), the scan diff, and an O(n²) insertion-sort baseline for contrast (up to n = 20,000).
- Each point is the median of several runs. A fixed random seed means every run uses the same inputs.
- The report shows one chart per algorithm: measured time against n, next to a best-fit `c·f(n)` curve for its expected Big-O. A badge shows the measured growth rate, which is the slope of log(time) against log(n).
- BFS grows a little faster than linear (about n^1.3). `analyzeBFS` copies each node's full path from the root, which adds O(V × depth). The report explains this, and it is worth mentioning in the presentation.

## Report code (`report_engine.hpp`)
- The CSS was moved into `reportCss()` / `headAssets()` so the compare and benchmark pages share the same styling. New styles are in `extraCss()`.
- `generateHtmlReport()` takes an optional `ReportExtras` (source file, diff, benchmark). Calls without it work as before.
- New: `generateCompareReport()`, `generateBenchmarkReport()`, `printDiffSummary()` and `printBenchmarkSummary()`.

## Samples
`samples/` contains manifests to try: `requirements.txt` with `requirements-v2.txt` (an "after upgrades" version for comparisons), `pom.xml`, `Cargo.toml`, `Cargo.lock` and `go.mod`.
