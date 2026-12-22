#pragma once

// ==========================================================================
//  RiskRadar | Module 4: Reporting, CLI & User Interface
//  File  : report_engine.hpp
//
//  Purpose : everything the user sees about a scan: the terminal summary
//            table and the interactive HTML report (KPI tiles, Chart.js
//            charts, vis-network dependency graph, sortable findings table,
//            compare and benchmark pages).
//  Note : most of this file is HTML/CSS/JS text. No scoring or sorting
//         happens here; it only displays the results of Modules 1 to 3.
//  Key functions : generateHtmlReport, generateCompareReport,
//                  generateBenchmarkReport, printCliSummary, printDiffSummary,
//                  printBenchmarkSummary, reportCss, escapeHtml.
// ==========================================================================

#include <string>
#include <vector>
#include <unordered_set>
#include <iostream>
#include <fstream>
#include <iomanip>
#include <algorithm>
#include <sstream>
#include <ctime>
#include <unordered_map>
#include <nlohmann/json.hpp>
#include "m1_parsing_graph/graph_engine.hpp"
#include "m3_risk_analysis/risk_engine.hpp"
#include "m4_reporting_ui/console_ui.hpp"
#include "m3_risk_analysis/export_engine.hpp"
#include "m3_risk_analysis/diff_engine.hpp"
#include "m3_risk_analysis/benchmark_engine.hpp"
#include <cmath>

using namespace std;
using json = nlohmann::json;

namespace report_engine {

inline string formatPath(const vector<string>& path) {
    string out;
    for (size_t i = 0; i < path.size(); i++) {
        out += path[i];
        if (i + 1 < path.size()) out += " -> ";
    }
    return out;
}

inline string joinAliases(const vector<string>& aliases) {
    if (aliases.empty()) return "-";
    string out;
    size_t limit = min<size_t>(aliases.size(), 3);
    for (size_t i = 0; i < limit; i++) {
        if (i > 0) out += ", ";
        out += aliases[i];
    }
    if (aliases.size() > limit) out += " (+" + to_string(aliases.size() - limit) + ")";
    return out;
}

inline string escapeHtml(const string& s) {
    string out;
    for (char c : s) {
        if (c == '&') out += "&amp;";
        else if (c == '<') out += "&lt;";
        else if (c == '>') out += "&gt;";
        else if (c == '"') out += "&quot;";
        else out += c;
    }
    return out;
}

// ---- Findings table presentation helpers (display only; no algorithm changes) ----
inline string pathChipsHtml(const vector<string>& path) {
    if (path.empty()) return "<span class=\"muted\">-</span>";
    string out = "<div class=\"chips\">";
    for (size_t i = 0; i < path.size(); i++) {
        string cls = "chip";
        if (i == 0 && path.size() > 1) cls += " chip-root";
        if (i + 1 == path.size()) cls += " chip-vuln";
        out += "<span class=\"" + cls + "\" title=\"" + escapeHtml(path[i]) + "\">" + escapeHtml(path[i]) + "</span>";
        if (i + 1 < path.size()) out += "<span class=\"chip-arrow\" aria-hidden=\"true\">&#8250;</span>";
    }
    out += "</div>";
    return out;
}

inline string riskBand(double score) {
    // Same cut-offs risk_engine::normalizeSeverity uses when OSV gives no label.
    if (score >= 80.0) return "crit";
    if (score >= 55.0) return "high";
    if (score >= 30.0) return "med";
    return "low";
}

inline int severityRank(const string& sev) {
    if (sev == "Critical") return 4;
    if (sev == "High") return 3;
    if (sev == "Medium") return 2;
    return 1;
}

inline string fmt1(double v) {
    ostringstream ss;
    ss << fixed << setprecision(1) << v;
    return ss.str();
}

inline string formatPathArrows(const vector<string>& path) {
    string out;
    for (size_t i = 0; i < path.size(); i++) {
        out += path[i];
        if (i + 1 < path.size()) out += " → ";
    }
    return out;
}

inline void printCliSummary(
    const string& root,
    const GraphMetrics& metrics,
    const vector<RiskFinding>& findings
) {
    using namespace console_ui;

    int crit = 0, high = 0, med = 0, low = 0;
    for (const auto& f : findings) {
        if (f.severity == "Critical") crit++;
        else if (f.severity == "High") high++;
        else if (f.severity == "Medium") med++;
        else low++;
    }

    // ---------------------------------------------------------- overview
    section("SCAN OVERVIEW");
    keyValue("Project root", root);
    keyValue("Reachable", to_string(metrics.reachableCount) + " packages");
    keyValue("Max depth", to_string(metrics.maxDepth));
    keyValue("Cycles detected", to_string(metrics.backEdges.size()));
    if (!metrics.backEdges.empty()) {
        for (const auto& e : metrics.backEdges) {
            cout << "    " << cell("", 18) << amber() << "↺ " << e.first << " → " << e.second << reset() << "\n";
        }
    }
    keyValue("Findings", to_string(findings.size()));

    if (!findings.empty()) {
        // Stacked distribution bar, 40 columns wide
        const int barW = 40;
        int counts[4] = {crit, high, med, low};
        const char* names[4] = {"Critical", "High", "Medium", "Low"};
        int total = static_cast<int>(findings.size());
        cout << "    " << cell("Severity mix", 18) << reset();
        int drawn = 0;
        for (int i = 0; i < 4; i++) {
            int w = (i == 3) ? barW - drawn : static_cast<int>(counts[i] * 1.0 / total * barW + 0.5);
            if (drawn + w > barW) w = barW - drawn;
            cout << severityColor(names[i]) << repeat("█", static_cast<size_t>(max(0, w)));
            drawn += max(0, w);
        }
        cout << reset() << "\n    " << cell("", 18);
        for (int i = 0; i < 4; i++) {
            cout << severityColor(names[i]) << "● " << reset() << white() << counts[i] << " " << reset()
                 << slate() << names[i] << reset() << "   ";
        }
        cout << "\n";
    }

    // ---------------------------------------------------------- results table
    section("PRIORITIZED FINDINGS  ·  ranked by risk score (merge sort)");
    if (findings.empty()) {
        cout << "    " << green() << "✔ " << reset() << white()
             << "No known advisories returned by OSV.dev for reachable dependencies." << reset() << "\n\n";
        return;
    }

    // column widths
    const size_t wN = 3, wSev = 10, wPkg = 18, wVer = 8, wAdv = 19, wRisk = 14, wFix = 9, wDep = 5, wFan = 7;
    const size_t widths[] = {wN, wSev, wPkg, wVer, wAdv, wRisk, wFix, wDep, wFan};
    const size_t nCols = sizeof(widths) / sizeof(widths[0]);

    auto rule = [&](const string& l, const string& m, const string& r) {
        cout << "  " << muted() << l;
        for (size_t i = 0; i < nCols; i++) {
            cout << repeat("─", widths[i] + 2) << (i + 1 < nCols ? m : r);
        }
        cout << reset() << "\n";
    };
    const string bar = muted() + "│" + reset();

    rule("┌", "┬", "┐");
    cout << "  " << bar
         << " " << bold() << slate() << cell("#", wN, true) << reset() << " " << bar
         << " " << bold() << slate() << cell("Severity", wSev) << reset() << " " << bar
         << " " << bold() << slate() << cell("Package", wPkg) << reset() << " " << bar
         << " " << bold() << slate() << cell("Version", wVer) << reset() << " " << bar
         << " " << bold() << slate() << cell("Advisory", wAdv) << reset() << " " << bar
         << " " << bold() << slate() << cell("Risk score", wRisk) << reset() << " " << bar
         << " " << bold() << slate() << cell("Fix ≥", wFix) << reset() << " " << bar
         << " " << bold() << slate() << cell("Depth", wDep, true) << reset() << " " << bar
         << " " << bold() << slate() << cell("Fan-out", wFan, true) << reset() << " " << bar << "\n";
    rule("├", "┼", "┤");

    for (size_t i = 0; i < findings.size(); i++) {
        const RiskFinding& f = findings[i];
        string up;
        for (char c : f.severity) up += static_cast<char>(toupper(static_cast<unsigned char>(c)));
        size_t badgeW = up.size() + 2;
        string sevCell = severityBadge(f.severity) + string(wSev > badgeW ? wSev - badgeW : 0, ' ');

        string riskCell = scoreBar(f.riskScore, 8) + " " + scoreColor(f.riskScore) + bold()
                        + cell(fmt1(f.riskScore), 5, true) + reset();

        cout << "  " << bar
             << " " << muted() << cell(to_string(i + 1), wN, true) << reset() << " " << bar
             << " " << sevCell << " " << bar
             << " " << white() << bold() << cell(f.library, wPkg) << reset() << " " << bar
             << " " << slate() << cell(f.version.empty() ? "-" : f.version, wVer) << reset() << " " << bar
             << " " << cyan() << cell(f.advisoryId, wAdv) << reset() << " " << bar
             << " " << riskCell << " " << bar
             << " " << (f.fixedVersion.empty() ? (f.unfixedIds.empty() ? muted() + cell("-", wFix) : red() + cell("no fix", wFix))
                                              : green() + cell(f.fixedVersion, wFix)) << reset() << " " << bar
             << " " << white() << cell(to_string(f.depth), wDep, true) << reset() << " " << bar
             << " " << white() << cell(to_string(f.fanOut), wFan, true) << reset() << " " << bar << "\n";
    }
    rule("└", "┴", "┘");

    // ---------------------------------------------------------- per-finding detail
    section("DETAILS & REMEDIATION");
    for (size_t i = 0; i < findings.size(); i++) {
        const RiskFinding& f = findings[i];
        cout << "  " << severityColor(f.severity) << bold() << cell(to_string(i + 1), 3, true) << "  "
             << f.library << reset();
        if (!f.version.empty()) cout << slate() << " @" << f.version << reset();
        cout << muted() << "  ·  " << reset() << cyan() << f.advisoryId << reset();
        if (!f.aliases.empty()) cout << muted() << "  (" << joinAliases(f.aliases) << ")" << reset();
        cout << "\n";

        cout << "       " << muted() << cell("Path", 12) << reset() << slate() << formatPathArrows(f.path) << reset() << "\n";
        cout << "       " << muted() << cell("Metrics", 12) << reset()
             << slate() << "impact " << reset() << white() << fmt1(f.impact) << reset()
             << slate() << "   likelihood " << reset() << white() << fmt1(f.likelihood) << reset()
             << slate() << "   cost " << reset() << white() << fmt1(f.costFactor) << reset()
             << slate() << "   risk " << reset() << scoreColor(f.riskScore) << bold() << fmt1(f.riskScore) << "/100" << reset() << "\n";
        if (!f.fixedVersion.empty()) {
            cout << "       " << muted() << cell("Upgrade to", 12) << reset() << green() << bold() << f.fixedVersion << reset();
            if (!f.upgradeKind.empty()) cout << slate() << "  (" << f.upgradeKind << " upgrade" << (f.version.empty() ? "" : " from " + f.version) << ")" << reset();
            cout << "\n";
        }
        cout << "       " << muted() << cell("Fix", 12) << reset() << green() << f.remediation << reset() << "\n\n";
    }
}

inline void printDiffSummary(const diff_engine::ScanDiff& d) {
    using namespace console_ui;
    section("SCAN COMPARISON  ·  baseline → current");
    keyValue("Baseline", (d.before.root.empty() ? string("scan") : d.before.root) + "  ·  " + d.before.scannedAt + "  ·  "
             + to_string(d.before.findings.size()) + " findings");
    keyValue("Current", (d.after.root.empty() ? string("scan") : d.after.root) + "  ·  " + d.after.scannedAt + "  ·  "
             + to_string(d.after.findings.size()) + " findings");
    cout << "    " << slate() << cell("Changes", 18) << reset()
         << green() << bold() << "✔ " << d.fixed << " fixed" << reset() << "   "
         << red() << bold() << "✚ " << d.added << " new" << reset() << "   "
         << severityColor("High") << "▲ " << d.worse << " risk up" << reset() << "   "
         << severityColor("Low") << "▼ " << d.better << " risk down" << reset() << "   "
         << muted() << "= " << d.unchanged << " same risk" << reset() << "\n";
    double delta = d.riskAfter - d.riskBefore;
    cout << "    " << slate() << cell("Total risk", 18) << reset() << white() << bold() << fmt1(d.riskBefore) << " → " << fmt1(d.riskAfter)
         << reset() << "  " << (delta > 0.05 ? red() + "(+" + fmt1(delta) + ")" : delta < -0.05 ? green() + "(−" + fmt1(-delta) + ")" : muted() + "(no change)")
         << reset() << "\n\n";

    for (const auto& e : d.entries) {
        if (e.status == "unchanged") continue;
        const RiskFinding& f = e.status == "fixed" ? e.before : e.after;
        string tag, col;
        if (e.status == "fixed")       { tag = "FIXED";     col = green(); }
        else if (e.status == "new")    { tag = "NEW";       col = red(); }
        else if (e.status == "worse")  { tag = "RISK UP";   col = severityColor("High"); }
        else                           { tag = "RISK DOWN"; col = severityColor("Low"); }
        string ver = e.status == "new" ? f.version
                   : e.status == "fixed" ? f.version + " → resolved"
                   : (e.before.version == e.after.version ? f.version : e.before.version + " → " + e.after.version);
        string risk = e.status == "new" ? fmt1(e.after.riskScore)
                    : e.status == "fixed" ? fmt1(e.before.riskScore) + " → 0"
                    : fmt1(e.before.riskScore) + " → " + fmt1(e.after.riskScore);
        cout << "    " << col << bold() << cell(tag, 10) << reset() << " " << white() << bold() << cell(f.library, 24) << reset()
             << " " << slate() << cell(ver, 22) << reset() << " " << cyan() << cell(f.advisoryId, 20) << reset()
             << " " << scoreColor(max(e.before.riskScore, e.after.riskScore)) << risk << reset() << "\n";
    }
    if (d.fixed + d.added + d.worse + d.better == 0)
        cout << "    " << muted() << "No changes between the two scans." << reset() << "\n";
    cout << "\n";
}

inline void printBenchmarkSummary(const benchmark_engine::Result& b) {
    using namespace console_ui;
    section("BENCHMARK  ·  median of " + to_string(b.repeats) + " runs (milliseconds)");
    cout << "  " << slate() << bold() << cell("n", 9, true) << reset();
    for (const auto& s : b.series) {
        string nm = s.key == "build" ? "build" : s.key == "bfs" ? "BFS" : s.key == "score" ? "scoring"
                  : s.key == "msort" ? "merge sort" : s.key == "diff" ? "diff" : "insertion";
        cout << "  " << slate() << bold() << cell(nm, 11, true) << reset();
    }
    cout << "\n  " << muted() << repeat("─", 9 + b.series.size() * 13) << reset() << "\n";
    for (size_t i = 0; i < b.sizes.size(); i++) {
        cout << "  " << white() << cell(to_string(b.sizes[i]), 9, true) << reset();
        for (const auto& s : b.series) {
            ostringstream v;
            if (s.ms[i] < 0) v << "-";
            else v << fixed << setprecision(s.ms[i] < 10 ? 3 : 1) << s.ms[i];
            cout << "  " << (s.ms[i] < 0 ? muted() : white()) << cell(v.str(), 11, true) << reset();
        }
        cout << "\n";
    }
    cout << "  " << muted() << repeat("─", 9 + b.series.size() * 13) << reset() << "\n";
    cout << "  " << slate() << cell("growth", 9, true) << reset();
    for (const auto& s : b.series) {
        ostringstream v;
        if (s.slope > 0) v << "n^" << fixed << setprecision(2) << s.slope; else v << "-";
        cout << "  " << cyan() << cell(v.str(), 11, true) << reset();
    }
    cout << "\n  " << slate() << cell("expected", 9, true) << reset();
    for (const auto& s : b.series) cout << "  " << muted() << cell(s.bigO, 11, true) << reset();
    cout << "\n\n";
}

// ---------------------------------------------------------------------------
// Presentation helpers for the HTML report (no effect on analysis/algorithms)
// ---------------------------------------------------------------------------

inline string currentScanDate() {
    time_t now = time(nullptr);
    tm local{};
#ifdef _WIN32
    localtime_s(&local, &now);
#else
    localtime_r(&now, &local);
#endif
    char buf[64];
    strftime(buf, sizeof(buf), "%d %b %Y, %H:%M", &local);
    return string(buf);
}

// JSON embedded inside a <script> tag must not contain "</" (e.g. "</script>").
inline string scriptSafeJson(const json& j) {
    string s = j.dump();
    string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == '<' && i + 1 < s.size() && s[i + 1] == '/') out += "<\\/", i++;
        else out += s[i];
    }
    return out;
}

inline string severityClass(const string& sev) {
    int r = severityRank(sev);
    return r == 4 ? "Critical" : r == 3 ? "High" : r == 2 ? "Medium" : "Low";
}

inline string formatPathHtml(const vector<string>& path) {
    string out;
    for (size_t i = 0; i < path.size(); i++) {
        out += "<span class=\"hop\">" + escapeHtml(path[i]) + "</span>";
        if (i + 1 < path.size()) out += "<span class=\"sep\">&rsaquo;</span>";
    }
    return out.empty() ? "-" : out;
}

inline string extraCss() {
    return R"CSS(
    /* ---------- Fix suggestions ---------- */
    .fixcell { display: flex; align-items: center; gap: 6px; white-space: nowrap; }
    .fixv { font-family: var(--mono); font-size: 12px; color: #bbf7d0; background: rgba(34,197,94,.12);
            border: 1px solid rgba(34,197,94,.4); padding: 2px 8px; border-radius: 6px; }
    .fixv::before { content: "\2191 "; color: var(--good); }
    .kind { font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: .06em; padding: 2px 6px; border-radius: 5px;
            border: 1px solid var(--border-strong); color: var(--muted); }
    .kind.patch { color: #86efac; border-color: rgba(34,197,94,.35); }
    .kind.minor { color: #93c5fd; border-color: rgba(96,165,250,.4); }
    .kind.major { color: #fdba74; border-color: rgba(245,134,46,.45); }
    .nofix { font-size: 12px; color: #fca5a5; }
    .advlist { display: flex; flex-wrap: wrap; gap: 4px; }
    .advlist span { font-family: var(--mono); font-size: 11px; padding: 2px 7px; border-radius: 5px; background: var(--bg); border: 1px solid var(--border-strong); color: #c3cbdb; }
    .advlist span.open { border-color: rgba(220,60,61,.6); color: #fecaca; }
    .fix b { color: #bbf7d0; font-family: var(--mono); font-weight: 500; }

    /* ---------- Scan comparison ---------- */
    .diff-meta { display: grid; grid-template-columns: 1fr auto 1fr; gap: 12px; align-items: center; margin-bottom: 16px; }
    .diff-meta .side { background: var(--bg); border: 1px solid var(--border); border-radius: 10px; padding: 10px 14px; min-width: 0; }
    .diff-meta .side .lbl { font-size: 10.5px; text-transform: uppercase; letter-spacing: .1em; color: var(--faint); }
    .diff-meta .side .v { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .diff-meta .side .s { color: var(--muted); font-size: 12px; }
    .diff-meta .to { color: var(--faint); font-size: 20px; }
    .dtiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 10px; margin-bottom: 16px; }
    .dtile { border: 1px solid var(--border); border-radius: 12px; padding: 12px 14px; background: var(--surface-2); position: relative; overflow: hidden; }
    .dtile::before { content: ""; position: absolute; inset: 0 auto 0 0; width: 3px; background: var(--tone, var(--accent)); }
    .dtile .k { color: var(--muted); font-size: 12px; display: flex; align-items: center; gap: 6px; }
    .dtile .n { font-size: 24px; font-weight: 700; font-variant-numeric: tabular-nums; line-height: 1.2; }
    .dtile .h { color: var(--faint); font-size: 11.5px; }
    .tone-fixed { --tone: var(--good); } .tone-new { --tone: var(--crit); } .tone-worse { --tone: var(--high); }
    .tone-better { --tone: var(--low); } .tone-same { --tone: #8b95ab; }
    .st { display: inline-flex; align-items: center; gap: 5px; padding: 3px 9px; border-radius: 999px; font-size: 11px; font-weight: 700;
          letter-spacing: .03em; white-space: nowrap; border: 1px solid transparent; }
    .st.fixed { color: #bbf7d0; background: rgba(34,197,94,.14); border-color: rgba(34,197,94,.4); }
    .st.new { color: #fecaca; background: rgba(220,38,38,.2); border-color: rgba(248,113,113,.45); }
    .st.worse { color: #fed7aa; background: rgba(234,88,12,.2); border-color: rgba(251,146,60,.45); }
    .st.better { color: #b4dcfa; background: rgba(59,158,234,.16); border-color: rgba(59,158,234,.45); }
    .st.unchanged { color: var(--muted); background: rgba(148,163,184,.08); border-color: var(--border-strong); }
    table.diff tr { border-top: 1px solid var(--border); }
    table.diff td { vertical-align: top; }
    .vchg { font-family: var(--mono); font-size: 12px; color: var(--muted); white-space: nowrap; }
    .vchg b { color: var(--text); font-weight: 500; }
    .vchg .arr { color: var(--faint); margin: 0 4px; }
    .delta { font-weight: 700; font-variant-numeric: tabular-nums; white-space: nowrap; }
    .delta.up { color: #fca5a5; } .delta.down { color: #86efac; } .delta.flat { color: var(--faint); }
    .idlist { font-family: var(--mono); font-size: 11px; color: var(--muted); line-height: 1.6; }
    .idlist .plus { color: #fca5a5; } .idlist .minus { color: #86efac; text-decoration: line-through; text-decoration-color: rgba(134,239,172,.5); }
    .seg { display: inline-flex; border: 1px solid var(--border-strong); border-radius: 10px; overflow: hidden; }
    .seg button { font: inherit; font-size: 12.5px; padding: 7px 12px; border: 0; background: var(--surface-2); color: var(--muted); cursor: pointer; border-right: 1px solid var(--border-strong); }
    .seg button:last-child { border-right: 0; }
    .seg button.on { background: var(--border-strong); color: var(--text); }

    /* ---------- Benchmark ---------- */
    .bench-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(340px, 1fr)); gap: 14px; margin-bottom: 16px; }
    .mini { background: var(--bg); border: 1px solid var(--border); border-radius: 12px; padding: 14px 14px 10px; min-width: 0; }
    .mini-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 8px; margin-bottom: 8px; }
    .mini-head h3 { font-size: 14px; font-weight: 600; }
    .mini-head .o { font-family: var(--mono); font-size: 12px; color: var(--accent); }
    .growth { font-size: 11px; padding: 3px 8px; border-radius: 999px; border: 1px solid var(--border-strong); color: var(--muted); white-space: nowrap; }
    .growth.ok { color: #bbf7d0; border-color: rgba(34,197,94,.4); background: rgba(34,197,94,.1); }
    .growth.off { color: #fed7aa; border-color: rgba(245,134,46,.45); background: rgba(245,134,46,.1); }
    .mini .chart-box { height: 210px; }
    table.bench td, table.bench th { text-align: right; font-variant-numeric: tabular-nums; }
    table.bench td:first-child, table.bench th:first-child { text-align: left; }
    table.bench tr { border-top: 1px solid var(--border); }
    .bench-note { color: var(--muted); font-size: 12.5px; margin: 0 0 14px; max-width: 900px; }
    .bench-note code { font-family: var(--mono); font-size: 12px; color: var(--text); }
)CSS";
}

inline string reportCss() {
    return string(R"CSS(    :root {
      --bg: #0a0f1c;
      --surface: #111827;
      --surface-2: #162033;
      --border: #222d44;
      --border-strong: #2f3c58;
      --text: #e8ecf4;
      --muted: #97a3ba;
      --faint: #65718a;
      --accent: #60a5fa;
      --crit: #dc3c3d;
      --high: #f5862e;
      --med: #f5c518;
      --low: #3b9eea;
      --good: #22c55e;
      --radius: 14px;
      --sans: "Inter", system-ui, -apple-system, "Segoe UI", Roboto, Arial, sans-serif;
      --mono: "JetBrains Mono", ui-monospace, SFMono-Regular, Consolas, monospace;
    }
    * { box-sizing: border-box; }
    html { -webkit-font-smoothing: antialiased; }
    body {
      margin: 0; font-family: var(--sans); font-size: 14px; line-height: 1.5;
      color: var(--text); background: var(--bg);
      background-image: radial-gradient(1200px 500px at 10% -10%, rgba(96,165,250,0.10), transparent 60%),
                        radial-gradient(900px 420px at 100% 0%, rgba(220,60,61,0.08), transparent 60%);
      background-repeat: no-repeat;
    }
    .wrap { max-width: 1320px; margin: 0 auto; padding: 28px 28px 48px; }
    h1, h2, h3 { margin: 0; letter-spacing: -0.01em; }
    h2 { font-size: 15px; font-weight: 600; }
    .sub { color: var(--muted); font-size: 12.5px; margin-top: 2px; }
    .mono { font-family: var(--mono); font-size: 12px; }

    /* ---------- Header ---------- */
    .hero {
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 20px;
      padding: 22px 24px; margin-bottom: 22px;
      background: linear-gradient(135deg, rgba(30,58,138,0.35), rgba(17,24,39,0.9) 55%);
      border: 1px solid var(--border); border-radius: 18px;
    }
    .brand { display: flex; align-items: center; gap: 16px; }
    .logo {
      width: 52px; height: 52px; border-radius: 14px; display: grid; place-items: center; flex: none;
      background: linear-gradient(145deg, #1d4ed8, #0e7490); box-shadow: 0 8px 24px rgba(37,99,235,0.35);
    }
    .eyebrow { font-size: 11.5px; font-weight: 600; letter-spacing: 0.12em; text-transform: uppercase; color: var(--accent); }
    .hero h1 { font-size: 24px; font-weight: 800; margin-top: 2px; }
    .meta { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; }
    .meta-chip {
      display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px; border-radius: 999px;
      background: rgba(255,255,255,0.04); border: 1px solid var(--border); color: var(--muted); font-size: 12px;
    }
    .meta-chip b { color: var(--text); font-weight: 600; }
    .meta-chip svg { opacity: 0.8; }
    .posture {
      display: flex; align-items: center; gap: 12px; padding: 12px 16px; border-radius: 14px;
      background: var(--surface); border: 1px solid var(--border);
    }
    .posture .dot { width: 12px; height: 12px; border-radius: 50%; box-shadow: 0 0 0 4px rgba(255,255,255,0.05); }
    .posture .lbl { font-size: 11px; text-transform: uppercase; letter-spacing: 0.1em; color: var(--faint); }
    .posture .val { font-weight: 700; font-size: 15px; }
    .posture.Critical .dot { background: var(--crit); box-shadow: 0 0 0 4px rgba(220,60,61,0.2); }
    .posture.High .dot { background: var(--high); box-shadow: 0 0 0 4px rgba(245,134,46,0.2); }
    .posture.Medium .dot { background: var(--med); box-shadow: 0 0 0 4px rgba(245,197,24,0.2); }
    .posture.Low .dot { background: var(--low); box-shadow: 0 0 0 4px rgba(59,158,234,0.2); }
    .posture.Clean .dot { background: var(--good); box-shadow: 0 0 0 4px rgba(34,197,94,0.2); }

    /* ---------- KPI tiles ---------- */
    .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 14px; margin-bottom: 22px; }
    .kpi {
      position: relative; overflow: hidden; display: flex; gap: 14px; align-items: flex-start;
      padding: 16px 18px; border-radius: var(--radius); background: var(--surface); border: 1px solid var(--border);
    }
    .kpi::before { content: ""; position: absolute; inset: 0 auto 0 0; width: 3px; background: var(--tone, var(--accent)); }
    .kpi .ico {
      width: 38px; height: 38px; border-radius: 10px; display: grid; place-items: center; flex: none;
      color: var(--tone, var(--accent)); background: color-mix(in srgb, var(--tone, var(--accent)) 14%, transparent);
    }
    .kpi .k { color: var(--muted); font-size: 12.5px; font-weight: 500; }
    .kpi .num { font-size: 28px; font-weight: 700; line-height: 1.15; margin-top: 2px; font-variant-numeric: tabular-nums; }
    .kpi .hint { color: var(--faint); font-size: 11.5px; }
    .kpi.t-crit { --tone: var(--crit); } .kpi.t-high { --tone: var(--high); }
    .kpi.t-good { --tone: var(--good); } .kpi.t-muted { --tone: #8b95ab; }

    /* ---------- Cards & layout ---------- */
    .grid { display: grid; grid-template-columns: minmax(300px, 0.9fr) minmax(360px, 1.4fr); gap: 18px; margin-bottom: 18px; }
    @media (max-width: 900px) { .grid { grid-template-columns: 1fr; } }
    .card {
      background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
      padding: 18px 20px; margin-bottom: 18px; min-width: 0;
    }
    .grid .card { margin-bottom: 0; }
    .card-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; margin-bottom: 14px; flex-wrap: wrap; }
    .chart-empty { color: var(--faint); text-align: center; padding: 48px 12px; font-size: 13px; }

    .donut { display: flex; align-items: center; gap: 22px; flex-wrap: wrap; }
    .donut-box { position: relative; width: 200px; height: 200px; flex: none; margin: 0 auto; }
    .donut-center { position: absolute; inset: 0; display: grid; place-items: center; text-align: center; pointer-events: none; }
    .donut-center .n { font-size: 30px; font-weight: 800; line-height: 1; }
    .donut-center .l { font-size: 11.5px; color: var(--muted); margin-top: 4px; }
    .legend { list-style: none; margin: 0; padding: 0; flex: 1; min-width: 160px; }
    .legend li { display: flex; align-items: center; gap: 10px; padding: 7px 0; border-bottom: 1px dashed var(--border); }
    .legend li:last-child { border-bottom: 0; }
    .legend .sw { width: 10px; height: 10px; border-radius: 3px; flex: none; }
    .legend .nm { flex: 1; color: var(--muted); }
    .legend .ct { font-weight: 600; font-variant-numeric: tabular-nums; }
    .legend .pc { color: var(--faint); font-size: 12px; width: 42px; text-align: right; font-variant-numeric: tabular-nums; }
    .chart-box { position: relative; height: 300px; }
    .bar-scroll { max-height: 560px; overflow-y: auto; padding-right: 4px; }

    /* ---------- Graph ---------- */
    #graphBox {
      height: 540px; border-radius: 10px; border: 1px solid var(--border);
      background: radial-gradient(circle at 50% 0%, #121b2e, #0b101c 70%);
    }
    .keys { display: flex; flex-wrap: wrap; gap: 6px; }
    .key { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; color: var(--muted);
           padding: 3px 9px; border: 1px solid var(--border); border-radius: 999px; }
    .key i { width: 9px; height: 9px; border-radius: 3px; border: 2px solid; display: inline-block; }
    .key .dot { width: 11px; height: 11px; border-radius: 50%; border: 2px solid; display: inline-block; }
    .key .hex { width: 13px; height: 13px; background: #1e3a8a; display: inline-block;
                clip-path: polygon(25% 5%, 75% 5%, 100% 50%, 75% 95%, 25% 95%, 0 50%); box-shadow: inset 0 0 0 2px #60a5fa; }
    .key .sizes { display: inline-flex; align-items: center; gap: 3px; }
    .key .sizes b { display: inline-block; border-radius: 50%; background: var(--faint); }
    .key .ln { display: inline-block; width: 20px; border-top: 2px solid; }
    .graph-bar { display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 12px; }
    .graph-btn { font: inherit; font-size: 12px; padding: 5px 11px; border-radius: 999px; border: 1px solid var(--border-strong);
                 background: var(--surface-2); color: var(--text); cursor: pointer; }
    .graph-btn:hover { background: var(--border-strong); }
    div.vis-tooltip { background: #0b101c !important; border: 1px solid var(--border-strong) !important; border-radius: 12px !important;
      color: var(--text) !important; font-family: var(--sans) !important; font-size: 13px !important; padding: 0 !important;
      box-shadow: 0 12px 32px rgba(0,0,0,0.55) !important; max-width: 340px; white-space: normal !important; }
    .tip { padding: 12px 14px; min-width: 230px; }
    .tip .t { font-size: 15px; font-weight: 700; word-break: break-all; }
    .tip .t span { color: var(--muted); font-weight: 400; font-family: var(--mono); font-size: 12px; }
    .tip .s { color: var(--muted); font-size: 12px; margin: 2px 0 8px; }
    .tip .badge { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 11px; font-weight: 700; color: #0b101c; margin: 4px 0 8px; letter-spacing: .03em; }
    .tip .r { display: flex; justify-content: space-between; gap: 14px; padding: 2px 0; }
    .tip .r span:first-child { color: var(--muted); }
    .tip .r span:last-child { font-variant-numeric: tabular-nums; }
    .tip .meter { height: 6px; background: var(--surface-2); border-radius: 3px; overflow: hidden; margin: 6px 0 8px; }
    .tip .meter div { height: 100%; border-radius: 3px; }
    .tip .blk { margin-top: 8px; padding-top: 8px; border-top: 1px solid var(--border); font-size: 12px; word-break: break-word; }
    .tip .blk b { display: block; color: var(--faint); font-weight: 500; margin-bottom: 3px; text-transform: uppercase; font-size: 10px; letter-spacing: .06em; }
    .tip .hop { font-family: var(--mono); font-size: 11px; }
    .tip .arrow { color: var(--faint); margin: 0 4px; }

    input, select { font: inherit; font-size: 13px; padding: 8px 10px; border-radius: 10px; border: 1px solid var(--border-strong); background: var(--bg); color: var(--text); outline: none; }
    input:focus, select:focus { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(96,165,250,0.18); }
    /* ---------- Findings table ---------- */
    .table-head { display: flex; align-items: baseline; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
    .table-head h2 { margin-bottom: 4px; }
    .hint { color: var(--muted); font-size: 12px; }
    #searchBox { min-width: 280px; flex: 1 1 280px; max-width: 420px; }
    .controls { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; margin-bottom: 14px; }
    .controls button { font: inherit; font-size: 13px; padding: 8px 12px; border-radius: 10px; border: 1px solid var(--border-strong); background: var(--surface-2); color: var(--text); cursor: pointer; }
    .controls button:hover { background: var(--border-strong); }
    .count { color: var(--muted); font-size: 12px; align-self: center; margin-left: auto; }
    .table-wrap { overflow-x: auto; border: 1px solid var(--border-strong); border-radius: 10px; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { padding: 10px 12px; text-align: left; vertical-align: middle; }
    thead th { background: var(--bg); color: var(--muted); font-size: 11px; font-weight: 600; text-transform: uppercase;
               letter-spacing: .06em; border-bottom: 1px solid var(--border-strong); position: sticky; top: 0; white-space: nowrap; }
    th.sortable { cursor: pointer; user-select: none; }
    th.sortable:hover, th.sortable:focus-visible { color: var(--text); outline: none; }
    th .arrow { display: inline-block; width: 10px; margin-left: 4px; opacity: .35; }
    th[aria-sort="ascending"] .arrow, th[aria-sort="descending"] .arrow { opacity: 1; color: var(--accent); }
    tr.finding { border-top: 1px solid var(--border); cursor: pointer; transition: background .12s; }
    tr.finding:hover { background: #1a2540; }
    tr.finding:focus-visible { outline: 2px solid var(--accent); outline-offset: -2px; }
    tr.finding.open { background: #18233b; }
    td.rank { color: var(--faint); font-variant-numeric: tabular-nums; width: 28px; }
    td.toggle { width: 18px; color: var(--faint); }
    .chev { display: inline-block; transition: transform .15s; }
    tr.finding.open .chev { transform: rotate(90deg); color: var(--accent); }
    .pkg { font-weight: 600; color: var(--text); }
    .ver { color: var(--muted); font-family: ui-monospace, Consolas, monospace; font-size: 12px; margin-left: 4px; }
    .adv { font-family: ui-monospace, Consolas, monospace; font-size: 12px; color: var(--text); }
    .aliases { color: var(--faint); font-size: 11px; margin-top: 2px; }
    .muted { color: var(--faint); }
    .pill { display: inline-flex; align-items: center; gap: 6px; padding: 3px 10px; border-radius: 999px; font-size: 11px;
            font-weight: 700; letter-spacing: .03em; border: 1px solid transparent; white-space: nowrap; }
    .pill::before { content: ""; width: 6px; height: 6px; border-radius: 50%; background: currentColor; }
    .pill.Critical { color: #fecaca; background: rgba(220,38,38,.22); border-color: rgba(248,113,113,.45); }
    .pill.High     { color: #fed7aa; background: rgba(234,88,12,.22); border-color: rgba(251,146,60,.45); }
    .pill.Medium   { color: #fef08a; background: rgba(202,138,4,.20); border-color: rgba(250,204,21,.40); }
    .pill.Low      { color: #b4dcfa; background: rgba(59,158,234,.18); border-color: rgba(59,158,234,.45); }
    .score { display: flex; align-items: center; gap: 8px; min-width: 130px; }
    .score .num { font-weight: 700; font-variant-numeric: tabular-nums; width: 34px; text-align: right; }
    .bar { flex: 1; height: 8px; background: var(--bg); border-radius: 999px; overflow: hidden; border: 1px solid var(--border-strong); }
    .bar > span { display: block; height: 100%; border-radius: 999px; }
    .bar .crit { background: linear-gradient(90deg, #f87171, #dc2626); }
    .bar .high { background: linear-gradient(90deg, #fdba74, #ea580c); }
    .bar .med  { background: linear-gradient(90deg, #fde047, #ca8a04); }
    .bar .low  { background: linear-gradient(90deg, #8cc8f4, #3b9eea); }
    td.depth { text-align: center; font-variant-numeric: tabular-nums; }
    .depth-badge { display: inline-block; min-width: 22px; padding: 2px 6px; border-radius: 6px; background: var(--bg); border: 1px solid var(--border-strong); color: #c3cbdb; font-size: 12px; }
    .chips { display: flex; flex-wrap: wrap; align-items: center; gap: 4px; }
    .chip { padding: 2px 8px; border-radius: 6px; background: var(--bg); border: 1px solid var(--border-strong); color: #c3cbdb;
            font-family: ui-monospace, Consolas, monospace; font-size: 11px; max-width: 160px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .chip-root { border-color: #1d4ed8; color: #bfdbfe; background: rgba(37,99,235,.15); }
    .chip-vuln { border-color: #b91c1c; color: #fecaca; background: rgba(220,38,38,.15); }
    .chip-arrow { color: var(--faint); font-size: 14px; }
    tr.detail { display: none; }
    tr.detail.open { display: table-row; }
    tr.detail td { background: #141d30; border-top: 1px dashed var(--border-strong); padding: 14px 16px 16px 48px; }
    .detail-grid { display: grid; grid-template-columns: minmax(260px, 2fr) minmax(200px, 1fr); gap: 18px; }
    .detail h4 { margin: 0 0 6px; font-size: 11px; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); }
    .fix { background: rgba(56,189,248,.08); border-left: 3px solid var(--accent); padding: 10px 12px; border-radius: 6px; line-height: 1.5; color: var(--text); }
    .facts { display: grid; grid-template-columns: auto 1fr; gap: 4px 14px; font-size: 12px; }
    .facts dt { color: var(--muted); }
    .facts dd { margin: 0; font-variant-numeric: tabular-nums; }
    .empty { text-align: center; color: var(--muted); padding: 28px; }

    footer { text-align: center; color: var(--faint); font-size: 12px; margin-top: 28px; }
    footer b { color: var(--muted); font-weight: 600; }

    @media print {
      body { background: #fff; color: #111; }
      .controls { display: none; }
      .card, .kpi, .hero, .posture { break-inside: avoid; }
    }
)CSS") + extraCss();
}

// ---------------------------------------------------------------------------
// Shared page chrome (fonts, chart libraries, CSS) for every RiskRadar page
// ---------------------------------------------------------------------------

inline string headAssets(bool withGraphLib) {
    string out = R"HTML(<link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet" />
  <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
  )HTML";
    if (withGraphLib)
        out += "  <script src=\"https://cdnjs.cloudflare.com/ajax/libs/vis-network/10.1.5/standalone/umd/vis-network.min.js\"></script>\n";
    out += "  <style>\n" + reportCss() + "\n  </style>";
    return out;
}

// ---------------------------------------------------------------------------
// Optional report sections: scan comparison and benchmark results
// ---------------------------------------------------------------------------

struct ReportExtras {
    string sourceFile;                                   // shown in the header
    const diff_engine::ScanDiff* diff = nullptr;         // --baseline / --compare
    const benchmark_engine::Result* bench = nullptr;     // --benchmark
};

inline string signedDelta(double d) {
    if (fabs(d) < 0.05) return "<span class=\"delta flat\">&plusmn;0.0</span>";
    return string("<span class=\"delta ") + (d > 0 ? "up\">+" : "down\">&minus;") + fmt1(fabs(d)) + "</span>";
}

inline string fixCellHtml(const RiskFinding& f) {
    if (!f.fixedVersion.empty()) {
        string out = "<div class=\"fixcell\"><span class=\"fixv\" title=\"Lowest version that clears the known advisories\">"
                   + escapeHtml(f.fixedVersion) + "</span>";
        if (!f.upgradeKind.empty()) out += "<span class=\"kind " + f.upgradeKind + "\">" + f.upgradeKind + "</span>";
        if (!f.unfixedIds.empty()) out += "<span class=\"nofix\" title=\"Some advisories have no fix yet\">+" + to_string(f.unfixedIds.size()) + " open</span>";
        return out + "</div>";
    }
    if (!f.unfixedIds.empty()) return "<span class=\"nofix\">No fix released</span>";
    return "<span class=\"muted\">&ndash;</span>";
}

inline string advisoryListHtml(const RiskFinding& f) {
    vector<string> ids = f.allAdvisories;
    if (ids.empty() && !f.advisoryId.empty()) ids.push_back(f.advisoryId);
    unordered_set<string> open(f.unfixedIds.begin(), f.unfixedIds.end());
    string out = "<div class=\"advlist\">";
    for (const auto& id : ids)
        out += "<span" + string(open.count(id) ? " class=\"open\" title=\"No fixed release yet\"" : "") + ">" + escapeHtml(id) + "</span>";
    return out + "</div>";
}

inline string scanLabel(const export_engine::ScanSnapshot& s) {
    string when = s.scannedAt;
    if (when.size() >= 16) when = when.substr(0, 10) + " " + when.substr(11, 5);
    return when.empty() ? "unknown time" : when;
}

inline string compareSectionHtml(const diff_engine::ScanDiff& d, const string& title) {
    ostringstream h;
    const auto& A = d.before;
    const auto& B = d.after;
    double riskDelta = d.riskAfter - d.riskBefore;
    h << "  <div class=\"card\" id=\"changes\">\n"
      << "    <div class=\"card-head\"><div><h2>" << title << "</h2>"
      << "<div class=\"sub\">Packages matched by ecosystem + name with a hash map (O(n + m)). Risk totals are the sum of all finding scores.</div></div>"
      << "<div class=\"seg\" id=\"diffFilter\">"
      << "<button type=\"button\" class=\"on\" data-f=\"\">All</button>"
      << "<button type=\"button\" data-f=\"fixed\">Fixed</button>"
      << "<button type=\"button\" data-f=\"new\">New</button>"
      << "<button type=\"button\" data-f=\"worse better\">Changed</button>"
      << "<button type=\"button\" data-f=\"unchanged\">Same risk</button></div></div>\n";

    auto side = [&](const char* lbl, const export_engine::ScanSnapshot& s) {
        string src = s.sourceFile.empty() ? s.root : s.sourceFile;
        h << "<div class=\"side\"><div class=\"lbl\">" << lbl << "</div><div class=\"v\" title=\"" << escapeHtml(src) << "\">"
          << escapeHtml(s.root.empty() ? src : s.root) << "</div><div class=\"s\">" << escapeHtml(scanLabel(s)) << " &middot; "
          << s.findings.size() << " finding(s)" << (src != s.root && !src.empty() ? " &middot; " + escapeHtml(src) : "") << "</div></div>";
    };
    h << "    <div class=\"diff-meta\">";
    side("Baseline", A);
    h << "<div class=\"to\">&rarr;</div>";
    side("Current", B);
    h << "</div>\n";

    h << "    <div class=\"dtiles\">"
      << "<div class=\"dtile tone-fixed\"><div class=\"k\">Fixed</div><div class=\"n\">" << d.fixed << "</div><div class=\"h\">no longer vulnerable</div></div>"
      << "<div class=\"dtile tone-new\"><div class=\"k\">New</div><div class=\"n\">" << d.added << "</div><div class=\"h\">newly vulnerable</div></div>"
      << "<div class=\"dtile tone-worse\"><div class=\"k\">Risk up</div><div class=\"n\">" << d.worse << "</div><div class=\"h\">still open, scored higher</div></div>"
      << "<div class=\"dtile tone-better\"><div class=\"k\">Risk down</div><div class=\"n\">" << d.better << "</div><div class=\"h\">still open, scored lower</div></div>"
      << "<div class=\"dtile tone-same\"><div class=\"k\">Same risk</div><div class=\"n\">" << d.unchanged << "</div><div class=\"h\">still open, same score</div></div>"
      << "<div class=\"dtile " << (riskDelta > 0.05 ? "tone-new" : riskDelta < -0.05 ? "tone-fixed" : "tone-same")
      << "\"><div class=\"k\">Total risk</div><div class=\"n\">" << fmt1(d.riskAfter) << "</div><div class=\"h\">was " << fmt1(d.riskBefore)
      << " &middot; " << signedDelta(riskDelta) << "</div></div>"
      << "</div>\n";

    h << "    <div class=\"table-wrap\"><table class=\"diff\" id=\"diffTable\"><thead><tr><th>Status</th><th>Package</th><th>Version</th>"
         "<th>Top advisory</th><th>Severity</th><th>Risk</th><th>&Delta;</th><th>Advisories</th></tr></thead><tbody>\n";
    if (d.entries.empty())
        h << "<tr><td colspan=\"8\" class=\"empty\">Neither scan has any findings.</td></tr>\n";
    for (const auto& e : d.entries) {
        const RiskFinding& cur = e.status == "fixed" ? e.before : e.after;
        string label = e.status == "fixed" ? "Fixed" : e.status == "new" ? "New" : e.status == "worse" ? "Risk up"
                     : e.status == "better" ? "Risk down" : "Same risk";
        string vBefore = e.status == "new" ? "" : e.before.version;
        string vAfter = e.status == "fixed" ? "" : e.after.version;
        h << "<tr data-st=\"" << e.status << "\"><td><span class=\"st " << e.status << "\">" << label << "</span></td>"
          << "<td><span class=\"pkg\">" << escapeHtml(cur.library) << "</span>"
          << (cur.ecosystem.empty() ? "" : "<div class=\"aliases\">" + escapeHtml(cur.ecosystem) + "</div>") << "</td><td class=\"vchg\">";
        if (e.status == "new") h << "<span class=\"muted\">&ndash;</span><span class=\"arr\">&rarr;</span><b>" << escapeHtml(vAfter.empty() ? "?" : vAfter) << "</b>";
        else if (e.status == "fixed") h << "<b>" << escapeHtml(vBefore.empty() ? "?" : vBefore) << "</b><span class=\"arr\">&rarr;</span><span title=\"Upgraded or removed\">resolved</span>";
        else if (vBefore != vAfter) h << escapeHtml(vBefore) << "<span class=\"arr\">&rarr;</span><b>" << escapeHtml(vAfter) << "</b>";
        else h << "<b>" << escapeHtml(vAfter.empty() ? "?" : vAfter) << "</b>";
        h << "</td><td><div class=\"adv\">" << escapeHtml(cur.advisoryId) << "</div></td>"
          << "<td><span class=\"pill " << severityClass(cur.severity) << "\">" << severityClass(cur.severity) << "</span></td>"
          << "<td class=\"vchg\">";
        if (e.status == "new") h << "<b>" << fmt1(e.after.riskScore) << "</b>";
        else if (e.status == "fixed") h << fmt1(e.before.riskScore) << "<span class=\"arr\">&rarr;</span><b>0.0</b>";
        else h << fmt1(e.before.riskScore) << "<span class=\"arr\">&rarr;</span><b>" << fmt1(e.after.riskScore) << "</b>";
        h << "</td><td>" << signedDelta(e.delta) << "</td><td class=\"idlist\">";
        size_t shown = 0;
        for (const auto& id : e.advisoriesAdded) { if (shown++ < 4) h << "<div class=\"plus\">+ " << escapeHtml(id) << "</div>"; }
        for (const auto& id : e.advisoriesResolved) { if (shown++ < 4) h << "<div class=\"minus\">" << escapeHtml(id) << "</div>"; }
        if (shown > 4) h << "<div>+" << (shown - 4) << " more</div>";
        if (shown == 0) h << "<span class=\"muted\">same set</span>";
        h << "</td></tr>\n";
    }
    h << "    </tbody></table></div>\n  </div>\n";
    return h.str();
}

inline string compareScript() {
    return R"JS(
  <script>
    (function () {
      const seg = document.getElementById('diffFilter');
      if (!seg) return;
      seg.addEventListener('click', e => {
        const b = e.target.closest('button'); if (!b) return;
        seg.querySelectorAll('button').forEach(x => x.classList.toggle('on', x === b));
        const want = b.dataset.f ? b.dataset.f.split(' ') : null;
        document.querySelectorAll('#diffTable tbody tr[data-st]').forEach(tr => {
          tr.style.display = !want || want.includes(tr.dataset.st) ? '' : 'none';
        });
      });
    })();
  </script>
)JS";
}

inline double expectedExponent(const string& model) {
    return model == "n2" ? 2.0 : model == "nlogn" ? 1.1 : 1.0;
}

inline string benchmarkSectionHtml(const benchmark_engine::Result& b) {
    ostringstream h;
    int maxN = b.sizes.empty() ? 0 : b.sizes.back();
    h << "  <div class=\"card\" id=\"benchmark\">\n"
      << "    <div class=\"card-head\"><div><h2>Algorithm benchmark</h2><div class=\"sub\">"
      << b.sizes.size() << " input sizes up to n = " << maxN << " &middot; median of " << b.repeats
      << " runs &middot; " << fmt1(b.totalSeconds) << " s total</div></div></div>\n"
      << "    <p class=\"bench-note\">Each chart plots measured time against input size <code>n</code> (solid) next to the best-fit curve of the "
         "algorithm's expected complexity (dashed, <code>c&middot;f(n)</code> fitted by least squares). The badge is the growth rate measured from the slope "
         "of log(time) vs log(n): about 1 means linear, a little above 1 means n&nbsp;log&nbsp;n, about 2 means quadratic. "
         "Graphs are random dependency trees with about 2 edges per node; the insertion-sort baseline is only run up to n = 20,000.</p>\n"
      << "    <div class=\"bench-grid\">\n";
    for (const auto& s : b.series) {
        double exp = expectedExponent(s.model);
        bool ok = s.slope > 0 && fabs(s.slope - exp) <= 0.3;
        h << "      <div class=\"mini\"><div class=\"mini-head\"><div><h3>" << escapeHtml(s.name) << "</h3><div class=\"o\">" << escapeHtml(s.bigO)
          << "</div></div><span class=\"growth " << (s.slope > 0 ? (ok ? "ok" : "off") : "") << "\" title=\"Slope of log(time) vs log(n)\">"
          << (s.slope > 0 ? "measured &asymp; n<sup>" + [&]{ ostringstream o; o << fixed << setprecision(2) << s.slope; return o.str(); }() + "</sup>" : "too fast to fit") << "</span></div>"
          << (s.note.empty() ? "" : "<div class=\"sub\" style=\"margin:-2px 0 8px\">" + escapeHtml(s.note) + "</div>")
          << "<div class=\"chart-box\" id=\"benchArea-" << s.key << "\"><canvas id=\"bench-" << s.key << "\" aria-label=\""
          << escapeHtml(s.name) << " time versus n\"></canvas></div></div>\n";
    }
    h << "    </div>\n";

    h << "    <div class=\"table-wrap\"><table class=\"bench\"><thead><tr><th>n</th><th>Edges</th>";
    for (const auto& s : b.series) h << "<th>" << escapeHtml(s.name) << "</th>";
    h << "</tr></thead><tbody>\n";
    for (size_t i = 0; i < b.sizes.size(); i++) {
        h << "<tr><td>" << b.sizes[i] << "</td><td>" << (i < b.edges.size() ? b.edges[i] : 0) << "</td>";
        for (const auto& s : b.series) {
            if (s.ms[i] < 0) h << "<td class=\"muted\">&ndash;</td>";
            else {
                ostringstream v; v << fixed << setprecision(s.ms[i] < 10 ? 3 : 1) << s.ms[i];
                h << "<td>" << v.str() << " ms</td>";
            }
        }
        h << "</tr>\n";
    }
    h << "    </tbody></table></div>\n  </div>\n";
    return h.str();
}

inline json benchmarkJson(const benchmark_engine::Result& b) {
    json series = json::array();
    for (const auto& s : b.series) {
        json ms = json::array();
        for (double v : s.ms) ms.push_back(v < 0 ? json(nullptr) : json(v));
        series.push_back({{"key", s.key}, {"name", s.name}, {"bigO", s.bigO}, {"model", s.model},
                          {"ms", ms}, {"c", s.c}, {"slope", s.slope}});
    }
    return {{"sizes", b.sizes}, {"series", series}};
}

inline string benchmarkScript(const benchmark_engine::Result& b) {
    return "\n  <script>\n    const BENCH = " + scriptSafeJson(benchmarkJson(b)) + ";\n" + R"JS(
    (function () {
      const css = getComputedStyle(document.documentElement);
      const ACCENT = css.getPropertyValue('--accent').trim(), MUTED = css.getPropertyValue('--muted').trim();
      const FAINT = css.getPropertyValue('--faint').trim(), GRID = '#1f2940', INK = css.getPropertyValue('--text').trim();
      const fmtN = n => n >= 1000 ? (n / 1000).toLocaleString() + 'k' : String(n);
      const fmtMs = v => v >= 100 ? v.toFixed(0) + ' ms' : v >= 1 ? v.toFixed(1) + ' ms' : (v * 1000).toFixed(0) + ' µs';
      const model = (m, n) => m === 'n2' ? n * n : m === 'nlogn' ? n * Math.log2(Math.max(2, n)) : n;
      BENCH.series.forEach(s => {
        const area = document.getElementById('benchArea-' + s.key);
        if (!window.Chart) { area.innerHTML = '<div class="chart-empty">Chart library could not be loaded (offline?). Timings are in the table below.</div>'; return; }
        const pts = BENCH.sizes.map((n, i) => ({ x: n, y: s.ms[i] })).filter(p => p.y !== null);
        if (!pts.length) { area.innerHTML = '<div class="chart-empty">Not measured at these sizes.</div>'; return; }
        const lo = pts[0].x, hi = pts[pts.length - 1].x, fit = [];
        for (let k = 0; k <= 40; k++) { const n = lo + (hi - lo) * k / 40; fit.push({ x: n, y: s.c * model(s.model, n) }); }
        new Chart(document.getElementById('bench-' + s.key), {
          type: 'line',
          data: { datasets: [
            { label: 'Measured', data: pts, borderColor: ACCENT, backgroundColor: ACCENT, borderWidth: 2,
              pointRadius: 4, pointHoverRadius: 6, pointBorderColor: '#0b101c', pointBorderWidth: 2, tension: 0 },
            { label: 'Fitted ' + s.bigO, data: fit, borderColor: FAINT, borderDash: [5, 4], borderWidth: 1.5,
              pointRadius: 0, pointHoverRadius: 0, tension: 0 }
          ] },
          options: {
            maintainAspectRatio: false, animation: false,
            interaction: { mode: 'nearest', intersect: false, axis: 'x' },
            scales: {
              x: { type: 'linear', min: 0, grid: { color: GRID }, border: { display: false },
                   title: { display: true, text: 'n (packages / findings)', color: MUTED }, ticks: { callback: v => fmtN(v), maxTicksLimit: 6 } },
              y: { min: 0, grid: { color: GRID }, border: { display: false },
                   title: { display: true, text: 'time', color: MUTED }, ticks: { callback: v => fmtMs(v), maxTicksLimit: 5 } }
            },
            plugins: {
              legend: { position: 'bottom', labels: { usePointStyle: true, pointStyle: 'line', boxWidth: 18, color: MUTED, font: { size: 11 } } },
              tooltip: { filter: it => it.datasetIndex === 0, callbacks: {
                title: it => 'n = ' + it[0].raw.x.toLocaleString(),
                label: it => s.name + ': ' + fmtMs(it.raw.y)
              } }
            }
          }
        });
      });
    })();
  </script>
)JS";
}

// Standalone page (compare / benchmark) in the same look as the main report.
inline void writeStandalonePage(const string& path, const string& title, const string& eyebrow, const string& heading,
                                const string& metaChips, const string& body, const string& scripts) {
    ofstream out(path);
    out << "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n  <meta charset=\"UTF-8\" />\n"
        << "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />\n"
        << "  <title>" << escapeHtml(title) << "</title>\n  " << headAssets(false) << "\n</head>\n<body>\n<div class=\"wrap\">\n"
        << R"HTML(  <header class="hero">
    <div>
      <div class="brand">
        <div class="logo">
          <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="12" cy="12" r="9" opacity=".55"/><circle cx="12" cy="12" r="5" opacity=".8"/>
            <path d="M12 12 L19 5"/><circle cx="12" cy="12" r="1.4" fill="#fff"/><circle cx="16.5" cy="9" r="1.2" fill="#fca5a5" stroke="none"/>
          </svg>
        </div>
        <div>
          <div class="eyebrow">)HTML" << eyebrow << "</div>\n          <h1>" << heading << "</h1>\n        </div>\n      </div>\n"
        << "      <div class=\"meta\">" << metaChips << "</div>\n    </div>\n  </header>\n\n"
        << body
        << "\n  <footer>Generated by <b>RiskRadar</b> on " << escapeHtml(currentScanDate()) << "</footer>\n</div>\n"
        << scripts << "</body>\n</html>\n";
}

inline string metaChip(const string& label, const string& value) {
    return "<span class=\"meta-chip\">" + label + " <b>" + escapeHtml(value) + "</b></span>";
}

inline void generateCompareReport(const string& path, const diff_engine::ScanDiff& d) {
    string chips = metaChip("Baseline", scanLabel(d.before)) + metaChip("Current", scanLabel(d.after))
                 + metaChip("Project", d.after.root.empty() ? d.before.root : d.after.root);
    writeStandalonePage(path, "RiskRadar Scan Comparison", "RiskRadar &middot; Scan Comparison",
                        "What changed between two scans", chips, compareSectionHtml(d, "Changes between scans"), compareScript());
}

inline void generateBenchmarkReport(const string& path, const benchmark_engine::Result& b) {
    string chips = metaChip("Sizes", to_string(b.sizes.size())) + metaChip("Largest n", to_string(b.sizes.empty() ? 0 : b.sizes.back()))
                 + metaChip("Runs per point", to_string(b.repeats));
    writeStandalonePage(path, "RiskRadar Benchmark", "RiskRadar &middot; Benchmark",
                        "Algorithm running time vs. input size", chips, benchmarkSectionHtml(b), benchmarkScript(b));
}

inline void generateHtmlReport(
    const string& outputPath,
    const string& root,
    const DependencyGraph& graph,
    const GraphMetrics& metrics,
    const vector<RiskFinding>& findings,
    const ReportExtras& extras = ReportExtras()
) {
    int crit = 0, high = 0, med = 0, low = 0;
    unordered_map<string, int> worstSeverity;   // library -> highest severity rank (for graph colouring)

    for (const auto& f : findings) {
        int r = severityRank(f.severity);
        if (r < 1) r = 1;
        int& w = worstSeverity[f.library];
        w = max(w, r);
        if (f.severity == "Critical") crit++;
        else if (f.severity == "High") high++;
        else if (f.severity == "Medium") med++;
        else low++;
    }

    const string scanDate = currentScanDate();
    int fixable = 0, noFix = 0;
    for (const auto& f : findings) {
        if (!f.fixedVersion.empty()) fixable++;
        else if (!f.unfixedIds.empty()) noFix++;
    }
    const int cycles = static_cast<int>(metrics.backEdges.size());

    string postureClass, postureText;
    if (findings.empty())  { postureClass = "Clean";    postureText = "No known vulnerabilities"; }
    else if (crit > 0)     { postureClass = "Critical"; postureText = "Critical risk"; }
    else if (high > 0)     { postureClass = "High";     postureText = "High risk"; }
    else if (med > 0)      { postureClass = "Medium";   postureText = "Moderate risk"; }
    else                   { postureClass = "Low";      postureText = "Low risk"; }

    // Data handed to the front-end charts (same values as before, plus severity for colouring)
    json chartFindings = json::array();
    for (const auto& f : findings) {
        chartFindings.push_back({
            {"library", f.library},
            {"version", f.version},
            {"advisory", f.advisoryId},
            {"severity", severityClass(f.severity)},
            {"score", f.riskScore},
            {"impact", f.impact},
            {"likelihood", f.likelihood},
            {"r", max(8.0, f.riskScore / 4.2)}
        });
    }

    const json sevColor = {
        {"Critical", "#dc3c3d"}, {"High", "#f5862e"}, {"Medium", "#f5c518"}, {"Low", "#3b9eea"}
    };
    const string rankName[] = {"", "Low", "Medium", "High", "Critical"};

    // ---- Dependency graph: node size = risk score, colour = worst severity ----
    unordered_map<string, const RiskFinding*> worstByLib;   // highest-risk finding per library
    for (const auto& f : findings) {
        auto it = worstByLib.find(f.library);
        if (it == worstByLib.end() || f.riskScore > it->second->riskScore) worstByLib[f.library] = &f;
    }
    const json sevBorder = {
        {"Critical", "#f08a8b"}, {"High", "#f9b27a"}, {"Medium", "#f9dc6e"}, {"Low", "#8cc6f3"}
    };
    unordered_set<string> backEdgeKeys;
    for (const auto& e : metrics.backEdges) backEdgeKeys.insert(e.first + "\x1f" + e.second);

    json visNodes = json::array();
    json nodeMeta = json::object();
    for (const auto& n : graph.getNodes()) {
        int d = (metrics.depth.find(n) != metrics.depth.end()) ? metrics.depth.at(n) : -1;
        auto fo = metrics.fanOut.find(n);
        auto in = metrics.inDegree.find(n);
        auto wIt = worstByLib.find(n);
        const RiskFinding* w = (wIt != worstByLib.end()) ? wIt->second : nullptr;

        json node = {{"id", n}, {"label", n}, {"shape", "dot"}};
        json meta = {
            {"name", n}, {"depth", d},
            {"fanOut", fo != metrics.fanOut.end() ? fo->second : 0},
            {"inDegree", in != metrics.inDegree.end() ? in->second : 0}
        };
        auto colours = [](const string& bg, const string& border) {
            return json{{"background", bg}, {"border", border},
                        {"highlight", {{"background", bg}, {"border", "#ffffff"}}},
                        {"hover", {{"background", bg}, {"border", "#ffffff"}}}};
        };

        if (n == root) {
            node["shape"] = "hexagon";
            node["size"] = 28;
            node["color"] = colours("#1e3a8a", "#60a5fa");
            node["borderWidth"] = 3;
            node["shadow"] = {{"enabled", true}, {"color", "rgba(96,165,250,0.55)"}, {"size", 22}, {"x", 0}, {"y", 0}};
            node["font"] = {{"color", "#e8ecf4"}, {"size", 15}, {"bold", true}};
            meta["kind"] = "root";
        } else if (w) {
            string sev = severityClass(w->severity);
            string fill = sevColor[sev].get<string>();
            node["size"] = 14.0 + (w->riskScore / 100.0) * 26.0;   // 14px at 0 .. 40px at 100
            node["color"] = colours(fill, sevBorder[sev].get<string>());
            node["borderWidth"] = 2;
            bool glow = (sev == "Critical" || sev == "High");
            node["shadow"] = {{"enabled", glow}, {"color", fill}, {"size", 24}, {"x", 0}, {"y", 0}};
            node["font"] = {{"color", "#e8ecf4"}, {"size", 14}, {"bold", true}};
            meta["kind"] = "vuln";
            meta["severity"] = sev;
            meta["risk"] = w->riskScore;
            meta["advisory"] = w->advisoryId;
            meta["version"] = w->version;
            meta["impact"] = w->impact;
            meta["likelihood"] = w->likelihood;
            meta["fix"] = w->remediation;
            meta["path"] = w->path;
        } else if (d >= 0) {
            node["size"] = 10;
            node["color"] = colours("#0f2a20", "#22c55e");
            node["borderWidth"] = 1.5;
            node["font"] = {{"color", "#97a3ba"}, {"size", 12}};
            meta["kind"] = "clean";
        } else {
            node["size"] = 8;
            node["color"] = colours("#1a2133", "#475569");
            node["borderWidth"] = 1;
            node["font"] = {{"color", "#65718a"}, {"size", 11}};
            meta["kind"] = "unreachable";
        }
        // Rows follow the BFS depth; unreachable packages sit on a row below
        node["level"] = (d >= 0) ? d : metrics.maxDepth + 1;
        visNodes.push_back(node);
        nodeMeta[n] = meta;
    }

    json visEdges = json::array();
    for (const auto& kv : graph.getAdj()) {
        for (const auto& to : kv.second) {
            auto wIt = worstByLib.find(to);
            json e = {{"from", kv.first}, {"to", to}};
            if (backEdgeKeys.count(kv.first + "\x1f" + to)) {
                e["color"] = {{"color", "#f5c518"}, {"opacity", 0.9}};
                e["dashes"] = true;
                e["width"] = 1.5;
            } else if (wIt != worstByLib.end()) {
                e["color"] = {{"color", sevColor[severityClass(wIt->second->severity)].get<string>()}, {"opacity", 0.9}};
                e["width"] = 2.2;
            } else {
                e["color"] = {{"color", "#3b4a66"}, {"opacity", 0.8}};
                e["width"] = 1;
            }
            visEdges.push_back(e);
        }
    }

    json reportData = {
        {"findings", chartFindings},
        {"counts", {{"Critical", crit}, {"High", high}, {"Medium", med}, {"Low", low}}},
        {"colors", sevColor},
        {"nodes", visNodes},
        {"edges", visEdges},
        {"nodeMeta", nodeMeta}
    };

    ofstream out(outputPath);
    out << R"HTML(<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>RiskRadar Report — )HTML" << escapeHtml(root) << R"HTML(</title>
  )HTML" << headAssets(true) << R"HTML(
</head>
<body>
<div class="wrap">

  <header class="hero">
    <div>
      <div class="brand">
        <div class="logo">
          <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="12" cy="12" r="9" opacity=".55"/><circle cx="12" cy="12" r="5" opacity=".8"/>
            <path d="M12 12 L19 5"/><circle cx="12" cy="12" r="1.4" fill="#fff"/><circle cx="16.5" cy="9" r="1.2" fill="#fca5a5" stroke="none"/>
          </svg>
        </div>
        <div>
          <div class="eyebrow">RiskRadar &middot; Security Report</div>
          <h1>Dependency &amp; Vulnerability Risk Assessment</h1>
        </div>
      </div>
      <div class="meta">
        <span class="meta-chip">
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 7l9-4 9 4-9 4-9-4z"/><path d="M3 12l9 4 9-4"/><path d="M3 17l9 4 9-4"/></svg>
          Project <b>)HTML" << escapeHtml(root) << R"HTML(</b>
        </span>
        <span class="meta-chip">
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="5" width="18" height="16" rx="2"/><path d="M16 3v4M8 3v4M3 10h18"/></svg>
          Scanned <b>)HTML" << escapeHtml(scanDate) << R"HTML(</b>
        </span>
        <span class="meta-chip">
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5"/><path d="M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/></svg>
          Advisories <b>OSV.dev (live)</b>
        </span>)HTML";
    if (!extras.sourceFile.empty()) {
        out << "\n        <span class=\"meta-chip\"><svg width=\"13\" height=\"13\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\"><path d=\"M14 3H6a2 2 0 00-2 2v14a2 2 0 002 2h12a2 2 0 002-2V9z\"/><path d=\"M14 3v6h6\"/></svg>"
            << "File <b>" << escapeHtml(extras.sourceFile) << "</b></span>";
    }
    out << R"HTML(
      </div>
    </div>
    <div class="posture )HTML" << postureClass << R"HTML(">
      <span class="dot"></span>
      <div><div class="lbl">Overall posture</div><div class="val">)HTML" << postureText << R"HTML(</div></div>
    </div>
  </header>

  <section class="kpis">
    <div class="kpi">
      <div class="ico"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 8l-9-5-9 5 9 5 9-5z"/><path d="M3 8v8l9 5 9-5V8"/><path d="M12 13v8"/></svg></div>
      <div><div class="k">Reachable packages</div><div class="num">)HTML" << metrics.reachableCount << R"HTML(</div><div class="hint">via BFS from root</div></div>
    </div>
    <div class="kpi">
      <div class="ico"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="6" cy="5" r="2"/><circle cx="12" cy="12" r="2"/><circle cx="18" cy="19" r="2"/><path d="M7.5 6.5l3 4M13.5 13.5l3 4"/></svg></div>
      <div><div class="k">Max dependency depth</div><div class="num">)HTML" << metrics.maxDepth << R"HTML(</div><div class="hint">levels below root</div></div>
    </div>
    <div class="kpi )HTML" << (findings.empty() ? "t-good" : "") << R"HTML(">
      <div class="ico"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="8" y="6" width="8" height="14" rx="4"/><path d="M12 20v-9M8 11H4M20 11h-4M8 16H5M19 16h-3M9 7L7 4M15 7l2-3"/></svg></div>
      <div><div class="k">Vulnerabilities found</div><div class="num">)HTML" << findings.size() << R"HTML(</div><div class="hint">across )HTML" << worstSeverity.size() << R"HTML( package(s)</div></div>
    </div>
    <div class="kpi t-crit">
      <div class="ico"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M7.9 2h8.2L22 7.9v8.2L16.1 22H7.9L2 16.1V7.9z"/><path d="M12 8v5M12 16.5v.01"/></svg></div>
      <div><div class="k">Critical</div><div class="num">)HTML" << crit << R"HTML(</div><div class="hint">fix immediately</div></div>
    </div>
    <div class="kpi t-high">
      <div class="ico"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.3 3.9L1.8 18a2 2 0 001.7 3h17a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0z"/><path d="M12 9v4M12 17v.01"/></svg></div>
      <div><div class="k">High</div><div class="num">)HTML" << high << R"HTML(</div><div class="hint">fix this cycle</div></div>
    </div>
    <div class="kpi t-muted">
      <div class="ico"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 01-15.5 6.2M3 12a9 9 0 0115.5-6.2"/><path d="M21 4v5h-5M3 20v-5h5"/></svg></div>
      <div><div class="k">Cycles detected</div><div class="num">)HTML" << cycles << R"HTML(</div><div class="hint">back edges during BFS</div></div>
    </div>
    <div class="kpi t-good">
      <div class="ico"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 19V5M5 12l7-7 7 7"/></svg></div>
      <div><div class="k">Fixable by upgrade</div><div class="num">)HTML" << fixable << R"HTML(<span style="font-size:15px;color:var(--faint);font-weight:500"> / )HTML" << findings.size() << R"HTML(</span></div><div class="hint">)HTML"
        << (noFix > 0 ? to_string(noFix) + " with no fix released" : string("safe version known")) << R"HTML(</div></div>
    </div>
  </section>
)HTML";
    if (extras.diff) out << compareSectionHtml(*extras.diff, "Changes since baseline scan");
    out << R"HTML(

  <section class="grid">
    <div class="card">
      <div class="card-head"><div><h2>Severity breakdown</h2><div class="sub">Findings per severity level</div></div></div>
      <div id="donutArea" class="donut">
        <div class="donut-box">
          <canvas id="pieChart" aria-label="Severity breakdown chart"></canvas>
          <div class="donut-center"><div><div class="n">)HTML" << findings.size() << R"HTML(</div><div class="l">findings</div></div></div>
        </div>
        <ul class="legend" id="sevLegend"></ul>
      </div>
    </div>
    <div class="card">
      <div class="card-head"><div><h2>Impact vs. likelihood</h2><div class="sub">Each bubble is a finding; size shows its risk score</div></div></div>
      <div class="chart-box" id="bubbleArea"><canvas id="bubbleChart" aria-label="Impact versus likelihood chart"></canvas></div>
    </div>
  </section>

  <div class="card">
    <div class="card-head"><div><h2>Risk score by finding</h2><div class="sub">0&ndash;100, in priority order (merge sort by risk score)</div></div></div>
    <div class="bar-scroll" id="barArea"><div class="chart-box" id="barBox"><canvas id="barChart" aria-label="Risk score by finding chart"></canvas></div></div>
  </div>

  <div class="card">
    <div class="card-head">
      <div><h2>Dependency tree</h2><div class="sub">Rows follow BFS depth from the root. Hover a package for details; scroll to zoom, drag to pan.</div></div>
      <button class="graph-btn" id="fitBtn" type="button">Reset view</button>
    </div>
    <div class="keys" style="margin-bottom:12px">
      <span class="key"><span class="hex"></span>Root</span>
      <span class="key"><span class="dot" style="background:var(--crit);border-color:#f08a8b"></span>Critical</span>
      <span class="key"><span class="dot" style="background:var(--high);border-color:#f9b27a"></span>High</span>
      <span class="key"><span class="dot" style="background:var(--med);border-color:#f9dc6e"></span>Medium</span>
      <span class="key"><span class="dot" style="background:var(--low);border-color:#8cc6f3"></span>Low</span>
      <span class="key"><span class="dot" style="background:#0f2a20;border-color:var(--good)"></span>Clean</span>
      <span class="key"><span class="dot" style="background:#1a2133;border-color:#475569"></span>Unreachable</span>
      <span class="key"><span class="sizes"><b style="width:6px;height:6px"></b><b style="width:9px;height:9px"></b><b style="width:13px;height:13px"></b></span>Size = risk score</span>
      <span class="key"><span class="ln" style="border-color:var(--crit)"></span>Edge into vulnerable package</span>
      <span class="key"><span class="ln" style="border-top-style:dashed;border-color:var(--med)"></span>Cycle edge</span>
    </div>
    <div id="graphBox"></div>
  </div>

  <div class="card">
    <div class="table-head">
      <h2>Prioritized findings &amp; remediation</h2>
      <span class="hint">Click a row to see how to fix it. Click a column header to sort.</span>
    </div>
    <div class="controls">
      <input id="searchBox" type="text" placeholder="Filter by package, CVE, or path..." />
      <select id="sevFilter">
        <option value="">All Severities</option>
        <option value="Critical">Critical</option>
        <option value="High">High</option>
        <option value="Medium">Medium</option>
        <option value="Low">Low</option>
      </select>
      <button type="button" id="expandAll">Expand all</button>
      <span class="count" id="rowCount"></span>
    </div>
    <div class="table-wrap">
    <table id="findingsTable">
      <thead>
        <tr>
          <th></th>
          <th class="sortable" data-key="rank" data-type="num" tabindex="0" aria-sort="ascending">#<span class="arrow">&#9650;</span></th>
          <th class="sortable" data-key="pkg" data-type="text" tabindex="0">Package<span class="arrow">&#9650;</span></th>
          <th class="sortable" data-key="adv" data-type="text" tabindex="0">Advisory<span class="arrow">&#9650;</span></th>
          <th class="sortable" data-key="sev" data-type="num" tabindex="0">Severity<span class="arrow">&#9650;</span></th>
          <th class="sortable" data-key="risk" data-type="num" tabindex="0">Risk<span class="arrow">&#9650;</span></th>
          <th>Upgrade to</th>
          <th class="sortable" data-key="depth" data-type="num" tabindex="0">Depth<span class="arrow">&#9650;</span></th>
          <th>Dependency Path</th>
        </tr>
      </thead>
      <tbody>
)HTML";

    if (findings.empty()) {
        out << "        <tr><td colspan=\"9\" class=\"empty\">No known vulnerabilities were found in the reachable dependencies.</td></tr>\n";
    }

    for (size_t i = 0; i < findings.size(); i++) {
        const RiskFinding& f = findings[i];
        double pct = max(0.0, min(100.0, f.riskScore));
        string aliasLine = f.aliases.empty() ? "" : "<div class=\"aliases\">" + escapeHtml(joinAliases(f.aliases)) + "</div>";
        string allAliases;
        for (size_t a = 0; a < f.aliases.size(); a++) allAliases += (a ? ", " : "") + f.aliases[a];
        string searchText = f.library + " " + f.version + " " + f.advisoryId + " " + allAliases + " "
                          + formatPath(f.path) + " " + f.remediation + " " + f.severity;
        transform(searchText.begin(), searchText.end(), searchText.begin(), ::tolower);

        out << "        <tr class=\"finding\" tabindex=\"0\" aria-expanded=\"false\""
            << " data-sev=\"" << f.severity << "\""
            << " data-rank=\"" << (i + 1) << "\""
            << " data-pkg=\"" << escapeHtml(f.library) << "\""
            << " data-adv=\"" << escapeHtml(f.advisoryId) << "\""
            << " data-sevrank=\"" << severityRank(f.severity) << "\""
            << " data-risk=\"" << fmt1(f.riskScore) << "\""
            << " data-depth=\"" << f.depth << "\""
            << " data-search=\"" << escapeHtml(searchText) << "\">"
            << "<td class=\"toggle\"><span class=\"chev\">&#9656;</span></td>"
            << "<td class=\"rank\">" << (i + 1) << "</td>"
            << "<td><span class=\"pkg\">" << escapeHtml(f.library) << "</span>"
            << (f.version.empty() ? "" : "<span class=\"ver\">@" + escapeHtml(f.version) + "</span>") << "</td>"
            << "<td><div class=\"adv\">" << escapeHtml(f.advisoryId) << "</div>" << aliasLine << "</td>"
            << "<td><span class=\"pill " << f.severity << "\">" << f.severity << "</span></td>"
            << "<td><div class=\"score\"><span class=\"num\">" << fmt1(f.riskScore) << "</span>"
            << "<div class=\"bar\" title=\"Risk " << fmt1(f.riskScore) << " / 100\"><span class=\"" << riskBand(f.riskScore)
            << "\" style=\"width:" << fmt1(pct) << "%\"></span></div></div></td>"
            << "<td>" << fixCellHtml(f) << "</td>"
            << "<td class=\"depth\"><span class=\"depth-badge\">" << f.depth << "</span></td>"
            << "<td>" << pathChipsHtml(f.path) << "</td></tr>\n";

        out << "        <tr class=\"detail\"><td colspan=\"9\"><div class=\"detail-grid\">"
            << "<div><h4>Remediation</h4><div class=\"fix\">" << escapeHtml(f.remediation) << "</div>"
            << (allAliases.empty() ? "" : "<h4 style=\"margin-top:12px\">Also known as</h4><div class=\"adv\">" + escapeHtml(allAliases) + "</div>")
            << "<h4 style=\"margin-top:12px\">Advisories considered for the fix"
            << (f.unfixedIds.empty() ? "" : " <span class=\"nofix\" style=\"text-transform:none;letter-spacing:0\">(red = no fix yet)</span>") << "</h4>"
            << advisoryListHtml(f)
            << "</div>"
            << "<div><h4>Score breakdown</h4><dl class=\"facts\">"
            << "<dt>Impact</dt><dd>" << fmt1(f.impact) << " / 10</dd>"
            << "<dt>Likelihood</dt><dd>" << fmt1(f.likelihood) << " / 10</dd>"
            << "<dt>Fan-out</dt><dd>" << f.fanOut << "</dd>"
            << "<dt>Cost factor</dt><dd>" << fmt1(f.costFactor) << "</dd>"
            << (f.fixedVersion.empty() ? "" : "<dt>Safe version</dt><dd><b style=\"color:#bbf7d0\">" + escapeHtml(f.fixedVersion) + "</b>"
                + (f.upgradeKind.empty() ? "" : " (" + f.upgradeKind + " upgrade)") + "</dd>")
            << (f.ecosystem.empty() ? "" : "<dt>Ecosystem</dt><dd>" + escapeHtml(f.ecosystem) + "</dd>")
            << "</dl></div></div></td></tr>\n";
    }

    out << R"HTML(      </tbody>
    </table>
    </div>
  </div>

  <script>
    // Table script runs on its own so sorting/filtering still work if the chart CDNs are offline.
    // ---------- Findings table: filter, expand, sort ----------
    const searchBox = document.getElementById('searchBox');
    const sevFilter = document.getElementById('sevFilter');
    const tbody = document.querySelector('#findingsTable tbody');
    const rowCount = document.getElementById('rowCount');
    const expandAllBtn = document.getElementById('expandAll');
    // Each finding row is followed by its detail row; keep them as pairs.
    const pairs = Array.from(tbody.querySelectorAll('tr.finding')).map(r => ({ row: r, detail: r.nextElementSibling }));

    function setOpen(p, open) {
      p.row.classList.toggle('open', open);
      p.detail.classList.toggle('open', open);
      p.row.setAttribute('aria-expanded', open ? 'true' : 'false');
    }
    pairs.forEach(p => {
      p.row.addEventListener('click', () => setOpen(p, !p.row.classList.contains('open')));
      p.row.addEventListener('keydown', e => {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); setOpen(p, !p.row.classList.contains('open')); }
      });
    });

    function filterTable() {
      const q = searchBox.value.trim().toLowerCase();
      const sev = sevFilter.value;
      let shown = 0;
      pairs.forEach(p => {
        const ok = (!q || p.row.dataset.search.includes(q)) && (!sev || p.row.dataset.sev === sev);
        p.row.style.display = ok ? '' : 'none';
        p.detail.style.display = ok ? '' : 'none';
        if (ok) shown++;
      });
      rowCount.textContent = pairs.length ? `Showing ${shown} of ${pairs.length}` : '';
    }
    searchBox.addEventListener('input', filterTable);
    sevFilter.addEventListener('change', filterTable);

    expandAllBtn.addEventListener('click', () => {
      const visible = pairs.filter(p => p.row.style.display !== 'none');
      const openAll = visible.some(p => !p.row.classList.contains('open'));
      visible.forEach(p => setOpen(p, openAll));
      expandAllBtn.textContent = openAll ? 'Collapse all' : 'Expand all';
    });

    // Display-only sort: the C++ merge sort order is kept in the "#" column.
    const keyAttr = { rank: 'rank', pkg: 'pkg', adv: 'adv', sev: 'sevrank', risk: 'risk', depth: 'depth' };
    const headers = document.querySelectorAll('#findingsTable th.sortable');
    function sortBy(th) {
      const key = keyAttr[th.dataset.key];
      const isNum = th.dataset.type === 'num';
      const current = th.getAttribute('aria-sort');
      // Severity and risk start high-to-low; everything else starts low-to-high.
      const firstDir = (th.dataset.key === 'sev' || th.dataset.key === 'risk') ? 'descending' : 'ascending';
      const dir = current ? (current === 'ascending' ? 'descending' : 'ascending') : firstDir;
      headers.forEach(h => { h.removeAttribute('aria-sort'); h.querySelector('.arrow').innerHTML = '&#9650;'; });
      th.setAttribute('aria-sort', dir);
      th.querySelector('.arrow').innerHTML = dir === 'ascending' ? '&#9650;' : '&#9660;';
      const sign = dir === 'ascending' ? 1 : -1;
      pairs.sort((a, b) => {
        const va = a.row.dataset[key], vb = b.row.dataset[key];
        const c = isNum ? (parseFloat(va) - parseFloat(vb)) : va.localeCompare(vb, undefined, { sensitivity: 'base' });
        return c !== 0 ? sign * c : (parseFloat(a.row.dataset.rank) - parseFloat(b.row.dataset.rank));
      });
      pairs.forEach(p => { tbody.appendChild(p.row); tbody.appendChild(p.detail); });
    }
    headers.forEach(th => {
      th.addEventListener('click', () => sortBy(th));
      th.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); sortBy(th); } });
    });
    filterTable();
  </script>
)HTML";
    if (extras.bench) out << benchmarkSectionHtml(*extras.bench);
    out << R"HTML(
  <footer>Generated by <b>RiskRadar</b> on )HTML" << escapeHtml(scanDate) << R"HTML( &middot; Advisory data from OSV.dev</footer>
</div>

  <script>
    const REPORT = )HTML" << scriptSafeJson(reportData) << R"HTML(;
    const SEVERITIES = ['Critical', 'High', 'Medium', 'Low'];
    const css = getComputedStyle(document.documentElement);
    const INK = css.getPropertyValue('--text').trim();
    const MUTED = css.getPropertyValue('--muted').trim();
    const GRID = '#1f2940';
    const SURFACE = css.getPropertyValue('--surface').trim();
    const hasData = REPORT.findings.length > 0;

    function emptyState(el, msg) { el.innerHTML = '<div class="chart-empty">' + msg + '</div>'; }

    if (window.Chart) {
      Chart.defaults.font.family = css.getPropertyValue('--sans');
      Chart.defaults.font.size = 12;
      Chart.defaults.color = MUTED;
      Chart.defaults.borderColor = GRID;
      Object.assign(Chart.defaults.plugins.tooltip, {
        backgroundColor: '#0b1220', borderColor: '#2f3c58', borderWidth: 1, titleColor: INK, bodyColor: MUTED,
        padding: 10, cornerRadius: 8, boxPadding: 4, usePointStyle: true,
        titleFont: { weight: '600' }
      });
    }

    // ---- Severity doughnut + HTML legend ----
    (function () {
      const total = REPORT.findings.length;
      document.getElementById('sevLegend').innerHTML = SEVERITIES.map(s => {
        const c = REPORT.counts[s];
        const pct = total ? Math.round(c * 100 / total) + '%' : '–';
        return '<li><span class="sw" style="background:' + REPORT.colors[s] + '"></span><span class="nm">' + s +
               '</span><span class="ct">' + c + '</span><span class="pc">' + pct + '</span></li>';
      }).join('');
      if (!window.Chart) return;
      new Chart(document.getElementById('pieChart'), {
        type: 'doughnut',
        data: {
          labels: hasData ? SEVERITIES : ['None'],
          datasets: [{
            data: hasData ? SEVERITIES.map(s => REPORT.counts[s]) : [1],
            backgroundColor: hasData ? SEVERITIES.map(s => REPORT.colors[s]) : ['#1f2940'],
            borderColor: SURFACE, borderWidth: 2, borderRadius: 4, hoverOffset: 6
          }]
        },
        options: {
          cutout: '70%', maintainAspectRatio: false,
          plugins: { legend: { display: false }, tooltip: { enabled: hasData } }
        }
      });
    })();

    // ---- Impact vs likelihood bubbles ----
    (function () {
      const area = document.getElementById('bubbleArea');
      if (!hasData) return emptyState(area, 'No findings to plot.');
      if (!window.Chart) return emptyState(area, 'Chart library could not be loaded (offline?).');
      new Chart(document.getElementById('bubbleChart'), {
        type: 'bubble',
        data: {
          datasets: SEVERITIES.filter(s => REPORT.counts[s] > 0).map(s => ({
            label: s,
            data: REPORT.findings.filter(f => f.severity === s)
                   .map(f => ({ x: f.likelihood, y: f.impact, r: f.r, f: f })),
            backgroundColor: REPORT.colors[s] + 'b3',
            borderColor: SURFACE, borderWidth: 2,
            hoverBackgroundColor: REPORT.colors[s], hoverBorderColor: INK
          }))
        },
        options: {
          maintainAspectRatio: false,
          scales: {
            x: { min: 0, max: 10, title: { display: true, text: 'Likelihood (0–10)', color: MUTED }, grid: { color: GRID }, border: { display: false } },
            y: { min: 0, max: 10, title: { display: true, text: 'Impact (0–10)', color: MUTED }, grid: { color: GRID }, border: { display: false } }
          },
          plugins: {
            legend: { position: 'top', align: 'end', labels: { usePointStyle: true, pointStyle: 'circle', boxWidth: 8, color: MUTED } },
            tooltip: { callbacks: {
              title: items => items[0].raw.f.library + (items[0].raw.f.version ? ' @' + items[0].raw.f.version : ''),
              label: item => [
                item.raw.f.advisory + ' · ' + item.raw.f.severity,
                'Risk ' + item.raw.f.score.toFixed(1) + '/100',
                'Impact ' + item.raw.f.impact.toFixed(1) + ' · Likelihood ' + item.raw.f.likelihood.toFixed(1)
              ]
            } }
          }
        }
      });
    })();

    // ---- Risk score bars (horizontal, priority order) ----
    (function () {
      const area = document.getElementById('barArea');
      if (!hasData) return emptyState(area, 'No findings to plot.');
      if (!window.Chart) return emptyState(area, 'Chart library could not be loaded (offline?).');
      const fs = REPORT.findings;
      document.getElementById('barBox').style.height = Math.max(180, fs.length * 30 + 50) + 'px';
      const short = s => s.length > 28 ? s.slice(0, 27) + '…' : s;
      new Chart(document.getElementById('barChart'), {
        type: 'bar',
        data: {
          labels: fs.map(f => short(f.library)),
          datasets: [{
            label: 'Risk score',
            data: fs.map(f => f.score),
            backgroundColor: fs.map(f => REPORT.colors[f.severity]),
            borderRadius: 4, borderSkipped: 'start', barThickness: 16, maxBarThickness: 18
          }]
        },
        options: {
          indexAxis: 'y', maintainAspectRatio: false,
          scales: {
            x: { min: 0, max: 100, position: 'top', grid: { color: GRID }, border: { display: false }, ticks: { stepSize: 20 } },
            y: { grid: { display: false }, border: { color: '#2f3c58' }, ticks: { color: INK } }
          },
          plugins: {
            legend: { display: false },
            tooltip: { callbacks: {
              title: items => { const f = fs[items[0].dataIndex]; return f.library + (f.version ? ' @' + f.version : ''); },
              label: item => { const f = fs[item.dataIndex]; return [f.advisory + ' · ' + f.severity, 'Risk ' + f.score.toFixed(1) + '/100']; }
            } }
          }
        }
      });
    })();

    // ---- Dependency graph ----
    (function () {
      const box = document.getElementById('graphBox');
      if (!window.vis) return emptyState(box, 'Graph library could not be loaded (offline?).');
      const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

      function tooltip(m) {
        const el = document.createElement('div');
        el.className = 'tip';
        let h = '<div class="t">' + esc(m.name) + (m.version ? ' <span>@' + esc(m.version) + '</span>' : '') + '</div>';
        if (m.kind === 'root') h += '<div class="s">Project root</div>';
        else if (m.kind === 'unreachable') h += '<div class="s">Not reachable from the root</div>';
        else if (m.kind === 'clean') h += '<div class="s">No known advisories</div>';
        else {
          const c = REPORT.colors[m.severity] || '#65718a';
          h += '<span class="badge" style="background:' + c + '">' + esc(m.severity).toUpperCase() + '</span>';
          h += '<div class="r"><span>Risk score</span><span style="color:' + c + ';font-weight:700">' + m.risk.toFixed(1) + ' / 100</span></div>';
          h += '<div class="meter"><div style="width:' + Math.min(100, m.risk) + '%;background:' + c + '"></div></div>';
          h += '<div class="r"><span>Advisory</span><span>' + esc(m.advisory) + '</span></div>';
          h += '<div class="r"><span>Impact / Likelihood</span><span>' + m.impact.toFixed(1) + ' / ' + m.likelihood.toFixed(1) + '</span></div>';
        }
        if (m.depth >= 0) h += '<div class="r"><span>Depth from root</span><span>' + m.depth + '</span></div>';
        h += '<div class="r"><span>Fan-out / In-degree</span><span>' + m.fanOut + ' / ' + m.inDegree + '</span></div>';
        if (m.kind === 'vuln') {
          h += '<div class="blk"><b>Shortest path</b>' + m.path.map(p => '<span class="hop">' + esc(p) + '</span>').join('<span class="arrow">&rarr;</span>') + '</div>';
          h += '<div class="blk"><b>Remediation</b>' + esc(m.fix) + '</div>';
        }
        el.innerHTML = h;
        return el;
      }

      const nodes = REPORT.nodes.map(n => Object.assign({}, n, REPORT.nodeMeta[n.id] ? { title: tooltip(REPORT.nodeMeta[n.id]) } : {}));
      const network = new vis.Network(
        box,
        { nodes: new vis.DataSet(nodes), edges: new vis.DataSet(REPORT.edges) },
        {
          layout: { hierarchical: { direction: 'UD', levelSeparation: 115, nodeSpacing: 150, treeSpacing: 180 } },
          physics: false,
          interaction: { hover: true, tooltipDelay: 80 },
          nodes: { font: { face: 'Inter, system-ui, sans-serif', strokeWidth: 4, strokeColor: '#0b101c' } },
          edges: {
            arrows: { to: { enabled: true, scaleFactor: 0.55 } },
            smooth: { type: 'cubicBezier', forceDirection: 'vertical', roundness: 0.45 },
            hoverWidth: 1.5, selectionWidth: 2
          }
        }
      );
      document.getElementById('fitBtn').addEventListener('click', () => network.fit({ animation: { duration: 500 } }));
    })();

  </script>
)HTML";
    if (extras.diff) out << compareScript();
    if (extras.bench) out << benchmarkScript(*extras.bench);
    out << R"HTML(</body>
</html>
)HTML";
    out.close();
}

} // namespace report_engine
