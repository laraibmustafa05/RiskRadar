#pragma once

// ==========================================================================
//  RiskRadar | Module 3: Risk Scoring, Ranking & Analysis
//  File  : risk_engine.hpp
//
//  Purpose : turns each advisory into a scored finding and ranks them.
//  Data structures : RiskFinding record (the main result type of the tool).
//  Algorithms : risk model: impact (from CVSS or severity) and likelihood
//               (from BFS depth and fan-out) give a base score up to 80, with
//               depth decay, plus a cost component; capped at 100.
//               Merge sort (O(n log n), stable) orders findings by risk, then
//               impact, then depth, then name (comesBefore).
//  Key functions : computeComponents, computeRiskScore, normalizeSeverity,
//                  comesBefore, merge, mergeSort.
//  Inputs : AdvisoryInfo (Module 2), BFS depth and fan-out (Module 1).
// ==========================================================================

#include <string>
#include <vector>
#include <algorithm>
#include "m1_parsing_graph/graph_engine.hpp"
#include "m2_vulnerability_lookup/osv_engine.hpp"

using namespace std;

struct RiskFinding {
    string library;
    string version;
    string ecosystem;
    string advisoryId;
    vector<string> aliases;
    int depth = 1;
    int fanOut = 0;
    double impact = 5.0;
    double likelihood = 5.0;
    double costFactor = 10.0;
    double riskScore = 0.0;
    string severity;
    string remediation;
    vector<string> path;
    // Fix suggestion (filled from AdvisoryInfo::fix)
    string fixedVersion;            // lowest safe version, empty if unknown / no fix
    string upgradeKind;             // major / minor / patch
    vector<string> unfixedIds;      // advisories with no released fix
    vector<string> allAdvisories;   // every advisory OSV listed for this package
};

namespace risk_engine {

inline string normalizeSeverity(double score, const string& osvLabel) {
    string low = graph_utils::toLower(osvLabel);
    if (low == "critical") return "Critical";
    if (low == "high") return "High";
    if (low == "moderate" || low == "medium") return "Medium";
    if (low == "low") return "Low";

    if (score >= 80.0) return "Critical";
    if (score >= 55.0) return "High";
    if (score >= 30.0) return "Medium";
    return "Low";
}

inline void computeComponents(
    const AdvisoryInfo& adv,
    int depth,
    int fanOut,
    double costMultiplier,
    double& impactOut,
    double& likelihoodOut,
    double& costOut
) {
    if (adv.cvssScore >= 0.0) {
        impactOut = min(10.0, max(1.0, adv.cvssScore));
    } else {
        string sev = graph_utils::toLower(adv.severityLabel);
        if (sev == "critical") impactOut = 9.2;
        else if (sev == "high") impactOut = 7.8;
        else if (sev == "moderate" || sev == "medium") impactOut = 5.6;
        else if (sev == "low") impactOut = 3.5;
        else impactOut = 6.0;
    }

    // Closer to root + higher fan-out slightly increases practical exposure likelihood
    double depthBoost = (depth <= 1) ? 1.5 : max(0.0, 1.2 - 0.25 * (depth - 1));
    double fanBoost = min(1.5, fanOut * 0.2);
    likelihoodOut = min(10.0, max(1.5, 4.5 + depthBoost + fanBoost));

    costOut = min(25.0, max(0.0, (impactOut * 1.4 + fanOut * 0.8) * costMultiplier));
}

inline double computeRiskScore(double impact, double likelihood, double costFactor, int depth) {
    double base = (impact / 10.0) * (likelihood / 10.0) * 80.0; // up to 80
    double depthDecay = (depth <= 1) ? 1.0 : max(0.75, 1.0 - 0.04 * (depth - 1));
    double total = (base * depthDecay) + (costFactor * 0.8);
    return min(100.0, max(0.0, total));
}

inline bool comesBefore(const RiskFinding& a, const RiskFinding& b) {
    if (a.riskScore != b.riskScore) return a.riskScore > b.riskScore;
    if (a.impact != b.impact) return a.impact > b.impact;
    if (a.depth != b.depth) return a.depth < b.depth;
    return a.library < b.library;
}

inline void merge(vector<RiskFinding>& arr, int left, int mid, int right) {
    int n1 = mid - left + 1;
    int n2 = right - mid;

    vector<RiskFinding> L(n1), R(n2);
    for (int i = 0; i < n1; i++) L[i] = arr[left + i];
    for (int j = 0; j < n2; j++) R[j] = arr[mid + 1 + j];

    int i = 0, j = 0, k = left;
    while (i < n1 && j < n2) {
        if (comesBefore(L[i], R[j])) arr[k++] = L[i++];
        else arr[k++] = R[j++];
    }
    while (i < n1) arr[k++] = L[i++];
    while (j < n2) arr[k++] = R[j++];
}

inline void mergeSort(vector<RiskFinding>& arr, int left, int right) {
    if (left >= right) return;
    int mid = left + (right - left) / 2;
    mergeSort(arr, left, mid);
    mergeSort(arr, mid + 1, right);
    merge(arr, left, mid, right);
}

} // namespace risk_engine