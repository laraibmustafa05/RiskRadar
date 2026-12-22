// ==========================================================================
//  RiskRadar | Module 4: Reporting, CLI & User Interface
//  File  : main.cpp
//
//  Purpose : command-line entry point. Reads the flags (or asks
//            interactively), then runs the scan pipeline by calling each
//            module in order:
//
//    Stage 1  parse file, build graph, BFS ......... Module 1
//    Stage 2  query OSV.dev, find fix versions ..... Module 2
//    Stage 3  score findings, merge sort ........... Module 3
//    Stage 4  snapshot, export, diff, benchmark .... Module 3
//    Stage 5  HTML report + terminal summary ....... Module 4
//
//  Other modes: --compare (diff two saved scans) and --benchmark.
//  Build: g++ -std=c++17 -O2 -Iinclude main.cpp -o riskradar.exe
// ==========================================================================
#include <iostream>
#include <string>
#include <vector>
#include <unordered_map>
#include <algorithm>
#include <cstdlib>
#include "m1_parsing_graph/graph_engine.hpp"
#include "m1_parsing_graph/manifest_parsers.hpp"
#include "m2_vulnerability_lookup/osv_engine.hpp"
#include "m3_risk_analysis/risk_engine.hpp"
#include "m3_risk_analysis/export_engine.hpp"
#include "m3_risk_analysis/diff_engine.hpp"
#include "m3_risk_analysis/benchmark_engine.hpp"
#include "m4_reporting_ui/report_engine.hpp"

using namespace std;
using console_ui::fmt1;

// ------------------------------------------------------------ command line

struct Options {
    string file;                 // --file: dependency file (no prompts when set)
    double cost = 1.0;           // --cost
    bool costGiven = false;
    string out = "risk_report.html";
    bool outGiven = false;
    string jsonOut, csvOut;      // --json / --csv
    string baseline;             // --baseline old.json (compare this scan against it)
    string compareOld, compareNew;  // --compare old.json new.json (no scan)
    bool benchmark = false;      // --benchmark [maxN]
    int benchMax = 100000;
    int benchRuns = 3;
    bool open = true;            // --no-open
};

static void printUsage() {
    using namespace console_ui;
    auto flag = [](const string& f, const string& d) {
        cout << "    " << cyan() << cell(f, 26) << reset() << slate() << d << reset() << "\n";
    };
    cout << "  " << bold() << white() << "Usage" << reset() << "\n"
         << "    riskradar                                  " << slate() << "interactive: asks for the file and cost multiplier" << reset() << "\n"
         << "    riskradar --file <path> [options]          " << slate() << "scan without prompts" << reset() << "\n"
         << "    riskradar --compare <old.json> <new.json>  " << slate() << "diff two saved scans" << reset() << "\n"
         << "    riskradar --benchmark [maxN]               " << slate() << "time the algorithms, chart time vs n" << reset() << "\n\n"
         << "  " << bold() << white() << "Options" << reset() << "\n";
    flag("-f, --file <path>", "dependency file (see formats below)");
    flag("-c, --cost <x>", "cost multiplier (default 1.0)");
    flag("-o, --out <file.html>", "HTML report path (default risk_report.html)");
    flag("--json <file.json>", "also export findings as JSON (re-usable with --compare)");
    flag("--csv <file.csv>", "also export findings as CSV");
    flag("--baseline <old.json>", "compare this scan with an earlier JSON export");
    flag("--compare <old> <new>", "compare two JSON exports (writes compare_report.html)");
    flag("--benchmark [maxN]", "benchmark up to n = maxN (default 100000)");
    flag("--bench-runs <k>", "runs per benchmark point, median is kept (default 3)");
    flag("--no-open", "don't open the report in the browser");
    flag("-h, --help", "show this help");
    cout << "\n  " << bold() << white() << "Formats" << reset() << "\n    " << slate()
         << manifest_parsers::supportedFormats() << reset() << "\n\n";
}

static bool isNumber(const string& s) {
    if (s.empty()) return false;
    for (char c : s) if (!isdigit(static_cast<unsigned char>(c))) return false;
    return true;
}

// Returns 0 = run, 1 = error, 2 = help requested
static int parseArgs(int argc, char** argv, Options& o) {
    vector<string> a(argv + 1, argv + argc);
    auto need = [&](size_t& i, const string& name) -> string {
        if (i + 1 >= a.size()) throw runtime_error(name + " needs a value");
        return a[++i];
    };
    try {
        for (size_t i = 0; i < a.size(); i++) {
            const string& x = a[i];
            if (x == "-h" || x == "--help") return 2;
            else if (x == "-f" || x == "--file") o.file = need(i, x);
            else if (x == "-c" || x == "--cost") {
                string v = need(i, x);
                try { o.cost = max(0.0, stod(v)); } catch (...) { throw runtime_error("--cost expects a number, got '" + v + "'"); }
                o.costGiven = true;
            }
            else if (x == "-o" || x == "--out") { o.out = need(i, x); o.outGiven = true; }
            else if (x == "--json") o.jsonOut = need(i, x);
            else if (x == "--csv") o.csvOut = need(i, x);
            else if (x == "--baseline") o.baseline = need(i, x);
            else if (x == "--compare") {
                o.compareOld = need(i, x);
                o.compareNew = need(i, x);
            }
            else if (x == "--benchmark") {
                o.benchmark = true;
                if (i + 1 < a.size() && isNumber(a[i + 1])) o.benchMax = max(100, min(2000000, stoi(a[++i])));
            }
            else if (x == "--bench-runs") {
                string v = need(i, x);
                if (!isNumber(v)) throw runtime_error("--bench-runs expects a whole number");
                o.benchRuns = max(1, min(25, stoi(v)));
            }
            else if (x == "--no-open") o.open = false;
            else if (!x.empty() && x[0] != '-' && o.file.empty()) o.file = x;   // riskradar requirements.txt
            else throw runtime_error("unknown option '" + x + "' (see --help)");
        }
    } catch (const exception& e) {
        console_ui::error(e.what());
        return 1;
    }
    return 0;
}

static void openInBrowser(const string& path, bool enabled) {
#ifdef _WIN32
    if (enabled) system(("start \"\" \"" + path + "\"").c_str());
#else
    (void)path; (void)enabled;
#endif
}

static void finalHint(const string& path, const string& what) {
    using namespace console_ui;
    cout << "  " << cyan() << "➜ " << reset() << white() << "Open " << reset() << cyan() << bold() << path
         << reset() << white() << " " << what << reset() << "\n\n";
}

// ---------------------------------------------------------------- modes

static int runCompare(const Options& o) {
    using namespace console_ui;
    export_engine::ScanSnapshot a, b;
    try {
        a = export_engine::loadJson(o.compareOld);
        b = export_engine::loadJson(o.compareNew);
    } catch (const exception& e) {
        error(e.what());
        return 1;
    }
    diff_engine::ScanDiff d = diff_engine::compare(a, b);
    string out = o.outGiven ? o.out : "compare_report.html";
    report_engine::generateCompareReport(out, d);
    report_engine::printDiffSummary(d);
    finalHint(out, "for the side-by-side comparison.");
    openInBrowser(out, o.open);
    return 0;
}

static benchmark_engine::Result runBenchmark(const Options& o) {
    using namespace console_ui;
    cout << "  " << muted() << "[bench]" << reset() << " " << white() << "Timing graph build, BFS, scoring, merge sort and diff up to n = "
         << o.benchMax << reset() << muted() << " …" << reset() << "\n" << flush;
    benchmark_engine::Result r = benchmark_engine::run(o.benchMax, o.benchRuns, 20000, [](const string& msg) {
        cout << "        " << muted() << "· " << msg << reset() << "\n" << flush;
    });
    ok("finished in " + fmt1(r.totalSeconds) + " s");
    return r;
}

int main(int argc, char** argv) {
    console_ui::init();

    Options opt;
    int parsed = parseArgs(argc, argv, opt);
    if (parsed == 1) return 1;
    console_ui::banner();
    if (parsed == 2) { printUsage(); return 0; }

    if (!opt.compareOld.empty()) return runCompare(opt);

    // --benchmark on its own: no scan, separate benchmark page
    if (opt.benchmark && opt.file.empty()) {
        benchmark_engine::Result r = runBenchmark(opt);
        string out = opt.outGiven ? opt.out : "benchmark_report.html";
        report_engine::generateBenchmarkReport(out, r);
        console_ui::ok("saved " + out);
        report_engine::printBenchmarkSummary(r);
        finalHint(out, "for the time-vs-n charts.");
        openInBrowser(out, opt.open);
        return 0;
    }

    // Load the baseline first so a bad path fails before the slow OSV queries.
    export_engine::ScanSnapshot baseline;
    if (!opt.baseline.empty()) {
        try { baseline = export_engine::loadJson(opt.baseline); }
        catch (const exception& e) { console_ui::error(e.what()); return 1; }
    }

    string filePath = opt.file;
    double costMultiplier = opt.cost;
    if (filePath.empty()) {
        // Interactive mode (default when --file is not given)
        console_ui::prompt("Dependency file", manifest_parsers::supportedFormats());
        getline(cin, filePath);
        filePath = graph_utils::trim(filePath);
        if (filePath.size() >= 2 && filePath.front() == '"' && filePath.back() == '"')   // pasted "C:\path with spaces"
            filePath = filePath.substr(1, filePath.size() - 2);

        if (filePath.empty()) {
            console_ui::error("No file path provided.");
            return 1;
        }

        if (!opt.costGiven) {
            string costStr;
            console_ui::prompt("Cost multiplier", "press Enter for 1.0");
            getline(cin, costStr);
            costStr = graph_utils::trim(costStr);
            if (!costStr.empty()) {
                try {
                    costMultiplier = max(0.0, stod(costStr));
                } catch (...) {
                    costMultiplier = 1.0;
                }
            }
        }
    } else {
        console_ui::keyValue("File", filePath);
        console_ui::keyValue("Cost multiplier", fmt1(costMultiplier));
    }

    // ---- Stage 1 [Module 1]: parse, build graph, BFS ------------
    // 1. Parse file, construct dependency graph, and run BFS
    string rootNode, defaultEcosystem;
    DependencyGraph graph;
    unordered_map<string, PackageSpec> specs;

    cout << "\n";
    console_ui::step(1, 4, "Parsing dependencies and building the graph (BFS)");
    try {
        if (!manifest_parsers::parseAnyDependencyFile(filePath, rootNode, defaultEcosystem, graph, specs)) {
            console_ui::error("Unable to open '" + filePath + "'.");
            return 1;
        }
    } catch (const exception& e) {
        console_ui::error(string("Parse error: ") + e.what());
        return 1;
    }

    GraphMetrics metrics = graph.analyzeBFS(rootNode);
    console_ui::ok(to_string(graph.getNodes().size()) + " nodes, " + to_string(metrics.reachableCount)
                   + " reachable, max depth " + to_string(metrics.maxDepth) + "  ·  ecosystem " + defaultEcosystem);

    // ---- Stage 2 [Module 2]: OSV.dev lookup + fix versions ---------
    // 2. Collect reachable packages in BFS order and query OSV.dev live
    vector<pair<string, int>> reachableOrdered;
    for (const auto& kv : metrics.depth) {
        if (kv.second > 0) reachableOrdered.push_back(kv);
    }
    sort(reachableOrdered.begin(), reachableOrdered.end(),
         [](const auto& a, const auto& b) {
             if (a.second != b.second) return a.second < b.second;
             return a.first < b.first;
         });

    vector<PackageSpec> querySpecs;
    for (const auto& item : reachableOrdered) {
        PackageSpec s = (specs.find(item.first) != specs.end())
            ? specs[item.first]
            : PackageSpec{item.first, "", defaultEcosystem};
        if (s.ecosystem.empty()) s.ecosystem = defaultEcosystem;
        querySpecs.push_back(s);
    }

    console_ui::step(2, 4, "Querying OSV.dev for " + to_string(querySpecs.size()) + " packages (and their fixed versions)");
    unordered_map<string, AdvisoryInfo> advisories = osv_engine::queryPackagesLive(querySpecs);

    int advisoryHits = 0;
    for (const auto& kv : advisories) if (kv.second.found) advisoryHits++;
    console_ui::ok(to_string(advisoryHits) + " vulnerable packages found");

    // ---- Stage 3 [Module 3]: risk scoring + merge sort -------------
    // 3. Score findings with CY-103 risk model
    vector<RiskFinding> findings;
    for (const auto& s : querySpecs) {
        auto advIt = advisories.find(s.name);
        if (advIt == advisories.end() || !advIt->second.found) continue;

        const AdvisoryInfo& adv = advIt->second;
        int d = metrics.depth[s.name];
        int fo = metrics.fanOut[s.name];

        RiskFinding f;
        f.library = s.name;
        f.version = s.version;
        f.ecosystem = s.ecosystem;
        f.advisoryId = adv.primaryId;
        f.aliases = adv.aliases;
        f.depth = d;
        f.fanOut = fo;
        f.remediation = adv.remediation;
        f.path = metrics.shortestPath[s.name];
        f.fixedVersion = adv.fix.safeVersion;
        f.upgradeKind = adv.fix.upgradeKind;
        f.unfixedIds = adv.fix.unfixedIds;
        f.allAdvisories = adv.allIds;

        risk_engine::computeComponents(adv, d, fo, costMultiplier, f.impact, f.likelihood, f.costFactor);
        f.riskScore = risk_engine::computeRiskScore(f.impact, f.likelihood, f.costFactor, d);
        f.severity = risk_engine::normalizeSeverity(f.riskScore, adv.severityLabel);

        findings.push_back(f);
    }

    console_ui::step(3, 4, "Scoring and ranking findings (merge sort)");
    // 4. Prioritize findings via Merge Sort
    if (!findings.empty()) {
        risk_engine::mergeSort(findings, 0, static_cast<int>(findings.size()) - 1);
    }

    int fixable = 0;
    for (const auto& f : findings) if (!f.fixedVersion.empty()) fixable++;
    console_ui::ok(to_string(findings.size()) + " findings ranked, " + to_string(fixable) + " fixable by upgrading");

    // ---- Stage 4 [Module 3]: scan snapshot for export / diff -------
    // Snapshot of this run (used by JSON/CSV export and the baseline diff)
    export_engine::ScanSnapshot snap;
    snap.root = rootNode;
    snap.sourceFile = manifest_parsers::baseName(filePath);
    snap.scannedAt = export_engine::isoNow();
    snap.costMultiplier = costMultiplier;
    snap.totalNodes = static_cast<int>(graph.getNodes().size());
    snap.reachable = metrics.reachableCount;
    snap.maxDepth = metrics.maxDepth;
    snap.cycles = static_cast<int>(metrics.backEdges.size());
    snap.findings = findings;

    // ---- Stage 4 [Module 3]: baseline diff + benchmark -------------
    diff_engine::ScanDiff diff;
    report_engine::ReportExtras extras;
    extras.sourceFile = snap.sourceFile;
    if (!opt.baseline.empty()) {
        diff = diff_engine::compare(baseline, snap);
        extras.diff = &diff;
    }
    benchmark_engine::Result bench;
    if (opt.benchmark) {
        bench = runBenchmark(opt);
        extras.bench = &bench;
    }

    // ---- Stage 5 [Module 4]: HTML report + terminal summary ----
    // (JSON/CSV writers called below belong to Module 3, export_engine)
    // 5. Generate interactive HTML report, exports, then the CLI summary
    string reportPath = opt.out;
    console_ui::step(4, 4, "Writing interactive HTML report");
    report_engine::generateHtmlReport(reportPath, rootNode, graph, metrics, findings, extras);
    console_ui::ok("saved " + reportPath);
    if (!opt.jsonOut.empty()) {
        if (export_engine::writeJson(opt.jsonOut, snap)) console_ui::ok("saved " + opt.jsonOut);
        else console_ui::error("could not write " + opt.jsonOut);
    }
    if (!opt.csvOut.empty()) {
        if (export_engine::writeCsv(opt.csvOut, snap)) console_ui::ok("saved " + opt.csvOut);
        else console_ui::error("could not write " + opt.csvOut);
    }

    report_engine::printCliSummary(rootNode, metrics, findings);
    if (extras.diff) report_engine::printDiffSummary(diff);
    if (extras.bench) report_engine::printBenchmarkSummary(bench);

    finalHint(reportPath, "for the interactive dashboard and dependency graph.");
    openInBrowser(reportPath, opt.open);

    return 0;
}
