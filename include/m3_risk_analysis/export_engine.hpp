#pragma once

// ==========================================================================
//  RiskRadar | Module 3: Risk Scoring, Ranking & Analysis
//  File  : export_engine.hpp
//
//  Purpose : saves a scan as JSON (format riskradar-scan/1) or CSV, and loads
//            a saved JSON scan back. The JSON round trip is what scan
//            comparison (--baseline / --compare) reads.
//  Data structures : ScanSnapshot (scan metadata + vector<RiskFinding>).
//  Key functions : writeJson, loadJson, writeCsv, findingToJson, findingFromJson,
//                  csvCell (RFC 4180 quoting and formula-injection guard).
//  Used by : main.cpp, diff_engine.hpp (this module).
// ==========================================================================

// Machine-readable exports: JSON (round-trips, used by --compare) and CSV
// (opens in Excel / Sheets). Both list findings in the merge-sorted order.

#include <string>
#include <vector>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <ctime>
#include <stdexcept>
#include <nlohmann/json.hpp>
#include "m1_parsing_graph/graph_engine.hpp"
#include "m3_risk_analysis/risk_engine.hpp"

namespace export_engine {

using namespace std;
using json = nlohmann::json;

const char* const kSchema = "riskradar-scan/1";

struct ScanSnapshot {
    string root;
    string sourceFile;
    string scannedAt;          // ISO-8601 local time
    double costMultiplier = 1.0;
    int totalNodes = 0;
    int reachable = 0;
    int maxDepth = 0;
    int cycles = 0;
    vector<RiskFinding> findings;
};

inline string isoNow() {
    time_t now = time(nullptr);
    tm local{};
#ifdef _WIN32
    localtime_s(&local, &now);
#else
    localtime_r(&now, &local);
#endif
    char buf[32];
    strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%S", &local);
    return buf;
}

inline double round1(double v) { return static_cast<long long>(v * 10.0 + (v >= 0 ? 0.5 : -0.5)) / 10.0; }

inline json findingToJson(const RiskFinding& f, size_t rank) {
    return {
        {"rank", rank},
        {"package", f.library},
        {"version", f.version},
        {"ecosystem", f.ecosystem},
        {"advisory", f.advisoryId},
        {"aliases", f.aliases},
        {"allAdvisories", f.allAdvisories},
        {"severity", f.severity},
        {"riskScore", round1(f.riskScore)},
        {"impact", round1(f.impact)},
        {"likelihood", round1(f.likelihood)},
        {"costFactor", round1(f.costFactor)},
        {"depth", f.depth},
        {"fanOut", f.fanOut},
        {"path", f.path},
        {"fixedVersion", f.fixedVersion},
        {"upgradeKind", f.upgradeKind},
        {"unfixedAdvisories", f.unfixedIds},
        {"remediation", f.remediation}
    };
}

inline vector<string> stringList(const json& j, const char* key) {
    vector<string> out;
    if (j.contains(key) && j[key].is_array())
        for (const auto& x : j[key]) if (x.is_string()) out.push_back(x.get<string>());
    return out;
}

inline RiskFinding findingFromJson(const json& j) {
    RiskFinding f;
    f.library = j.value("package", "");
    f.version = j.value("version", "");
    f.ecosystem = j.value("ecosystem", "");
    f.advisoryId = j.value("advisory", "");
    f.aliases = stringList(j, "aliases");
    f.allAdvisories = stringList(j, "allAdvisories");
    f.severity = j.value("severity", "Low");
    f.riskScore = j.value("riskScore", 0.0);
    f.impact = j.value("impact", 0.0);
    f.likelihood = j.value("likelihood", 0.0);
    f.costFactor = j.value("costFactor", 0.0);
    f.depth = j.value("depth", 1);
    f.fanOut = j.value("fanOut", 0);
    f.path = stringList(j, "path");
    f.fixedVersion = j.value("fixedVersion", "");
    f.upgradeKind = j.value("upgradeKind", "");
    f.unfixedIds = stringList(j, "unfixedAdvisories");
    f.remediation = j.value("remediation", "");
    return f;
}

inline json snapshotToJson(const ScanSnapshot& s) {
    int crit = 0, high = 0, med = 0, low = 0, fixable = 0;
    for (const auto& f : s.findings) {
        if (f.severity == "Critical") crit++;
        else if (f.severity == "High") high++;
        else if (f.severity == "Medium") med++;
        else low++;
        if (!f.fixedVersion.empty()) fixable++;
    }
    json findings = json::array();
    for (size_t i = 0; i < s.findings.size(); i++) findings.push_back(findingToJson(s.findings[i], i + 1));
    return {
        {"schema", kSchema},
        {"tool", "RiskRadar"},
        {"scannedAt", s.scannedAt},
        {"sourceFile", s.sourceFile},
        {"root", s.root},
        {"costMultiplier", s.costMultiplier},
        {"graph", {{"nodes", s.totalNodes}, {"reachable", s.reachable}, {"maxDepth", s.maxDepth}, {"cycles", s.cycles}}},
        {"summary", {{"findings", s.findings.size()}, {"Critical", crit}, {"High", high},
                     {"Medium", med}, {"Low", low}, {"fixable", fixable}}},
        {"findings", findings}
    };
}

inline bool writeJson(const string& path, const ScanSnapshot& s) {
    ofstream out(path);
    if (!out.is_open()) return false;
    out << snapshotToJson(s).dump(2) << "\n";
    return true;
}

inline ScanSnapshot loadJson(const string& path) {
    ifstream in(path);
    if (!in.is_open()) throw runtime_error("cannot open '" + path + "'");
    json j;
    try { in >> j; } catch (const exception& e) { throw runtime_error("'" + path + "' is not valid JSON"); }
    if (!j.is_object() || !j.contains("findings") || !j["findings"].is_array())
        throw runtime_error("'" + path + "' is not a RiskRadar JSON export (run a scan with --json first)");

    ScanSnapshot s;
    s.root = j.value("root", "");
    s.sourceFile = j.value("sourceFile", "");
    s.scannedAt = j.value("scannedAt", "");
    s.costMultiplier = j.value("costMultiplier", 1.0);
    if (j.contains("graph") && j["graph"].is_object()) {
        s.totalNodes = j["graph"].value("nodes", 0);
        s.reachable = j["graph"].value("reachable", 0);
        s.maxDepth = j["graph"].value("maxDepth", 0);
        s.cycles = j["graph"].value("cycles", 0);
    }
    for (const auto& f : j["findings"]) if (f.is_object()) s.findings.push_back(findingFromJson(f));
    return s;
}

// RFC 4180 quoting; also neutralises leading = + - @ so spreadsheets don't run formulas.
inline string csvCell(const string& v) {
    string s = v;
    if (!s.empty() && (s[0] == '=' || s[0] == '+' || s[0] == '-' || s[0] == '@')) s = "'" + s;
    bool quote = s.find_first_of(",\"\n\r") != string::npos;
    string out;
    for (char c : s) { if (c == '"') out += "\"\""; else out += c; }
    return quote ? "\"" + out + "\"" : out;
}

inline string joinWith(const vector<string>& v, const string& sep) {
    string out;
    for (size_t i = 0; i < v.size(); i++) out += (i ? sep : "") + v[i];
    return out;
}

inline string num1(double v) {
    ostringstream ss;
    ss << fixed << setprecision(1) << v;
    return ss.str();
}

inline bool writeCsv(const string& path, const ScanSnapshot& s) {
    ofstream out(path);
    if (!out.is_open()) return false;
    out << "\xEF\xBB\xBF";   // UTF-8 BOM so Excel opens the file as UTF-8
    out << "rank,package,version,ecosystem,advisory,aliases,severity,risk_score,impact,likelihood,"
           "cost_factor,depth,fan_out,fixed_version,upgrade_kind,unfixed_advisories,path,remediation\n";
    for (size_t i = 0; i < s.findings.size(); i++) {
        const RiskFinding& f = s.findings[i];
        out << (i + 1) << ','
            << csvCell(f.library) << ',' << csvCell(f.version) << ',' << csvCell(f.ecosystem) << ','
            << csvCell(f.advisoryId) << ',' << csvCell(joinWith(f.aliases, " ")) << ','
            << f.severity << ',' << num1(f.riskScore) << ',' << num1(f.impact) << ',' << num1(f.likelihood) << ','
            << num1(f.costFactor) << ',' << f.depth << ',' << f.fanOut << ','
            << csvCell(f.fixedVersion) << ',' << f.upgradeKind << ',' << csvCell(joinWith(f.unfixedIds, " ")) << ','
            << csvCell(joinWith(f.path, " > ")) << ',' << csvCell(f.remediation) << '\n';
    }
    return true;
}

} // namespace export_engine
