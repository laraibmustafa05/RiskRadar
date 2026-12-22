#pragma once

// ==========================================================================
//  RiskRadar | Module 3: Risk Scoring, Ranking & Analysis
//  File  : diff_engine.hpp
//
//  Purpose : compares two scans and labels every vulnerable package as
//            fixed / new / risk up / risk down / unchanged.
//  Data structures : unordered_map keyed on ecosystem|name, unordered_set of
//                    advisory ids; DiffEntry and ScanDiff records.
//  Algorithms : hash-map matching, O(n + m) instead of O(n * m) pairwise.
//  Key functions : compare, keyOf, advisorySet.
//  Depends on : export_engine::ScanSnapshot and RiskFinding (this module).
// ==========================================================================

// Scan comparison: diff two scans (JSON exports, or a baseline JSON and the
// current run) and sort every vulnerable package into
//   fixed      - vulnerable before, not any more (upgraded or removed)
//   new        - vulnerable now, wasn't before
//   worse      - still vulnerable, risk score went up
//   better     - still vulnerable, risk score went down
//   unchanged  - still vulnerable, same score
// Packages are matched with a hash map keyed on ecosystem + package name, so
// the diff is O(n + m) instead of comparing every pair (O(n * m)).

#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <algorithm>
#include <cmath>
#include "m3_risk_analysis/risk_engine.hpp"
#include "m3_risk_analysis/export_engine.hpp"

namespace diff_engine {

using namespace std;

struct DiffEntry {
    string status;              // fixed / new / worse / better / unchanged
    RiskFinding before;         // empty for "new"
    RiskFinding after;          // empty for "fixed"
    double delta = 0.0;         // after.riskScore - before.riskScore
    vector<string> advisoriesResolved;
    vector<string> advisoriesAdded;
};

struct ScanDiff {
    export_engine::ScanSnapshot before, after;
    vector<DiffEntry> entries;  // fixed, new, worse, better, unchanged; by risk inside each
    int fixed = 0, added = 0, worse = 0, better = 0, unchanged = 0;
    double riskBefore = 0.0, riskAfter = 0.0;   // sum of risk scores
};

inline string keyOf(const RiskFinding& f) {
    return graph_utils::toLower(f.ecosystem) + "|" + graph_utils::toLower(f.library);
}

inline vector<string> advisorySet(const RiskFinding& f) {
    vector<string> ids = f.allAdvisories;
    if (ids.empty() && !f.advisoryId.empty()) ids.push_back(f.advisoryId);
    return ids;
}

inline int statusOrder(const string& s) {
    if (s == "new") return 0;
    if (s == "worse") return 1;
    if (s == "fixed") return 2;
    if (s == "better") return 3;
    return 4;
}

inline ScanDiff compare(const export_engine::ScanSnapshot& before, const export_engine::ScanSnapshot& after) {
    ScanDiff d;
    d.before = before;
    d.after = after;

    unordered_map<string, const RiskFinding*> oldByKey;
    for (const auto& f : before.findings) {
        d.riskBefore += f.riskScore;
        auto it = oldByKey.find(keyOf(f));
        if (it == oldByKey.end() || f.riskScore > it->second->riskScore) oldByKey[keyOf(f)] = &f;
    }

    unordered_set<string> seen;
    for (const auto& f : after.findings) {
        d.riskAfter += f.riskScore;
        string k = keyOf(f);
        if (!seen.insert(k).second) continue;

        DiffEntry e;
        e.after = f;
        auto it = oldByKey.find(k);
        if (it == oldByKey.end()) {
            e.status = "new";
            e.delta = f.riskScore;
            e.advisoriesAdded = advisorySet(f);
        } else {
            e.before = *it->second;
            e.delta = f.riskScore - e.before.riskScore;
            e.status = fabs(e.delta) < 0.05 ? "unchanged" : (e.delta > 0 ? "worse" : "better");

            vector<string> a = advisorySet(e.before), b = advisorySet(f);
            unordered_set<string> sa(a.begin(), a.end()), sb(b.begin(), b.end());
            for (const auto& id : a) if (!sb.count(id)) e.advisoriesResolved.push_back(id);
            for (const auto& id : b) if (!sa.count(id)) e.advisoriesAdded.push_back(id);
        }
        d.entries.push_back(e);
    }

    for (const auto& kv : oldByKey) {
        if (seen.count(kv.first)) continue;
        DiffEntry e;
        e.status = "fixed";
        e.before = *kv.second;
        e.delta = -kv.second->riskScore;
        e.advisoriesResolved = advisorySet(e.before);
        d.entries.push_back(e);
    }

    for (const auto& e : d.entries) {
        if (e.status == "fixed") d.fixed++;
        else if (e.status == "new") d.added++;
        else if (e.status == "worse") d.worse++;
        else if (e.status == "better") d.better++;
        else d.unchanged++;
    }

    // Uses std::stable_sort only for presentation order; ranking inside a scan stays merge sort.
    stable_sort(d.entries.begin(), d.entries.end(), [](const DiffEntry& x, const DiffEntry& y) {
        int a = statusOrder(x.status), b = statusOrder(y.status);
        if (a != b) return a < b;
        double rx = max(x.before.riskScore, x.after.riskScore), ry = max(y.before.riskScore, y.after.riskScore);
        if (rx != ry) return rx > ry;
        return (x.after.library.empty() ? x.before.library : x.after.library)
             < (y.after.library.empty() ? y.before.library : y.after.library);
    });
    return d;
}

} // namespace diff_engine
