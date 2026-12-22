#pragma once

// ==========================================================================
//  RiskRadar | Module 3: Risk Scoring, Ranking & Analysis
//  File  : benchmark_engine.hpp
//
//  Purpose : measures how the project's algorithms scale with input size n
//            and checks the results against their expected Big-O.
//  Algorithms : median-of-k timing; least-squares fit of c*f(n); log-log
//               slope as the measured growth rate; an O(n^2) insertion sort
//               baseline for contrast with merge sort.
//  Key functions : run, medianMs, fit, makeGraph, makeFindings, insertionSort.
//  Depends on : DependencyGraph (Module 1), risk_engine and
//               diff_engine (this module).
// ==========================================================================

// Benchmark mode: times RiskRadar's own algorithms on generated inputs of
// growing size n, so the measured curves can be compared with their Big-O.
//
//   Graph build     DependencyGraph::addEdge          ~ O(V + E)
//   BFS             DependencyGraph::analyzeBFS        ~ O(V + E)  (+ path copies, O(V * depth))
//   Risk scoring    risk_engine::compute*              ~ O(n)
//   Merge sort      risk_engine::mergeSort             ~ O(n log n)
//   Scan diff       diff_engine::compare (hash map)    ~ O(n + m)
//   Insertion sort  baseline written here only to show what O(n^2) looks like
//
// Each point is the median of several runs. The empirical growth rate is the
// slope of log(time) against log(n): about 1.0 for linear, a little above 1
// for n log n, about 2.0 for quadratic.

#include <string>
#include <vector>
#include <chrono>
#include <random>
#include <cmath>
#include <algorithm>
#include <functional>
#include "m1_parsing_graph/graph_engine.hpp"
#include "m3_risk_analysis/risk_engine.hpp"
#include "m2_vulnerability_lookup/osv_engine.hpp"
#include "m3_risk_analysis/diff_engine.hpp"

namespace benchmark_engine {

using namespace std;

struct Series {
    string key;          // build / bfs / score / msort / diff / isort
    string name;         // label shown in charts
    string bigO;         // expected complexity, e.g. "O(n log n)"
    string model;        // n / nlogn / n2 (used to draw the reference curve)
    vector<double> ms;   // one per size; < 0 means skipped
    string note;         // what to look for in this curve
    double slope = 0.0;  // fitted exponent from log-log regression
    double c = 0.0;      // least-squares constant for the reference curve
};

struct Result {
    vector<int> sizes;
    vector<int> edges;   // edges in the generated graph for each size
    vector<Series> series;
    int repeats = 3;
    double totalSeconds = 0.0;
};

inline vector<int> defaultSizes(int maxN) {
    vector<int> out;
    for (int base = 1000; base <= maxN; base *= 10) {
        for (int m : {1, 2, 5}) {
            long long n = 1LL * base * m;
            if (n <= maxN) out.push_back(static_cast<int>(n));
        }
    }
    if (out.empty() || out.back() != maxN) {
        if (maxN >= 100) out.push_back(maxN);
    }
    sort(out.begin(), out.end());
    out.erase(unique(out.begin(), out.end()), out.end());
    return out;
}

// ----------------------------------------------------------- input builders

// Random dependency graph: node i picks a parent among 0..i-1 (random recursive
// tree, so depth grows like log n), plus one extra forward edge per node and a
// few back edges so BFS also sees cycles. Roughly E = 2V.
struct GraphInput { vector<pair<string, string>> edges; string root; };

inline GraphInput makeGraph(int n, mt19937& rng) {
    GraphInput in;
    in.root = "app";
    vector<string> names(n);
    names[0] = in.root;
    for (int i = 1; i < n; i++) names[i] = "pkg-" + to_string(i);
    in.edges.reserve(static_cast<size_t>(n) * 2);
    for (int i = 1; i < n; i++) {
        uniform_int_distribution<int> parent(0, i - 1);
        in.edges.push_back({names[parent(rng)], names[i]});
    }
    for (int i = 1; i < n; i++) {
        uniform_int_distribution<int> any(1, n - 1);
        int j = any(rng);
        if (j != i) in.edges.push_back({names[min(i, j)], names[max(i, j)]});
    }
    for (int k = 0; k < max(1, n / 100); k++) {
        uniform_int_distribution<int> any(1, n - 1);
        int a = any(rng), b = any(rng);
        if (a != b) in.edges.push_back({names[max(a, b)], names[min(a, b)]});
    }
    return in;
}

struct ScoreInput { AdvisoryInfo adv; int depth; int fanOut; };

inline vector<ScoreInput> makeScoreInputs(int n, mt19937& rng) {
    static const char* labels[] = {"CRITICAL", "HIGH", "MODERATE", "LOW", ""};
    uniform_real_distribution<double> cvss(0.0, 10.0);
    uniform_int_distribution<int> pick(0, 4), depth(1, 8), fan(0, 12), coin(0, 1);
    vector<ScoreInput> out(n);
    for (auto& s : out) {
        s.adv.found = true;
        s.adv.cvssScore = coin(rng) ? cvss(rng) : -1.0;
        s.adv.severityLabel = labels[pick(rng)];
        s.depth = depth(rng);
        s.fanOut = fan(rng);
    }
    return out;
}

inline vector<RiskFinding> makeFindings(int n, mt19937& rng) {
    uniform_real_distribution<double> score(0.0, 100.0), ten(0.0, 10.0);
    uniform_int_distribution<int> depth(1, 8);
    vector<RiskFinding> out(n);
    for (int i = 0; i < n; i++) {
        RiskFinding& f = out[i];
        f.library = "pkg-" + to_string(i);
        f.version = "1." + to_string(i % 40) + ".0";
        f.ecosystem = "PyPI";
        f.advisoryId = "GHSA-bench-" + to_string(i);
        f.riskScore = floor(score(rng) * 10.0) / 10.0;   // 1 decimal, so ties happen like in real scans
        f.impact = ten(rng);
        f.likelihood = ten(rng);
        f.depth = depth(rng);
        f.severity = risk_engine::normalizeSeverity(f.riskScore, "");
        f.path = {"app", f.library};
    }
    return out;
}

// Baseline only (not used by the scanner): O(n^2) insertion sort with the same comparator.
inline void insertionSort(vector<RiskFinding>& a) {
    for (size_t i = 1; i < a.size(); i++) {
        RiskFinding key = std::move(a[i]);
        size_t j = i;
        while (j > 0 && risk_engine::comesBefore(key, a[j - 1])) { a[j] = std::move(a[j - 1]); j--; }
        a[j] = std::move(key);
    }
}

// ------------------------------------------------------------------ timing

inline double medianMs(int repeats, const function<void()>& setup, const function<void()>& work) {
    vector<double> runs;
    for (int r = 0; r < repeats; r++) {
        setup();
        auto t0 = chrono::steady_clock::now();
        work();
        auto t1 = chrono::steady_clock::now();
        runs.push_back(chrono::duration<double, milli>(t1 - t0).count());
    }
    sort(runs.begin(), runs.end());
    return runs[runs.size() / 2];
}

inline double modelValue(const string& model, double n) {
    if (model == "nlogn") return n * log2(max(2.0, n));
    if (model == "n2") return n * n;
    return n;
}

inline void fit(Series& s, const vector<int>& sizes) {
    // log-log slope over points that took long enough to measure reliably
    double sx = 0, sy = 0, sxx = 0, sxy = 0, sf2 = 0, stf = 0;
    int k = 0;
    for (size_t i = 0; i < sizes.size(); i++) {
        if (s.ms[i] <= 0) continue;
        double f = modelValue(s.model, sizes[i]);
        sf2 += f * f;
        stf += s.ms[i] * f;
        if (s.ms[i] < 0.02) continue;
        double x = log(static_cast<double>(sizes[i])), y = log(s.ms[i]);
        sx += x; sy += y; sxx += x * x; sxy += x * y; k++;
    }
    if (k >= 2) {
        double den = k * sxx - sx * sx;
        if (den != 0) s.slope = (k * sxy - sx * sy) / den;
    }
    if (sf2 > 0) s.c = stf / sf2;
}

using Progress = function<void(const string&)>;

inline Result run(int maxN, int repeats = 3, int insertionCap = 20000, const Progress& progress = nullptr) {
    Result res;
    res.repeats = max(1, repeats);
    res.sizes = defaultSizes(max(100, maxN));
    res.series = {
        {"build", "Graph build", "O(V + E)", "n", {}, ""},
        {"bfs", "BFS traversal", "O(V + E)", "n", {}, ""},
        {"score", "Risk scoring", "O(n)", "n", {}, ""},
        {"msort", "Merge sort", "O(n log n)", "nlogn", {}, ""},
        {"diff", "Scan diff (hash map)", "O(n + m)", "n", {}, ""},
        {"isort", "Insertion sort (baseline)", "O(n\xC2\xB2)", "n2", {}, ""},
    };
    res.series[0].note = "addEdge() checks the parent's list for duplicates, so busy parents cost a little more than O(1) per edge.";
    res.series[1].note = "BFS copies each node's full path from the root, which adds O(V \xC3\x97 depth) on top of O(V + E). That's why it grows a bit faster than linear.";
    res.series[2].note = "Constant work per finding: a straight line.";
    res.series[3].note = "Splits in half log n times and merges n items per level.";
    res.series[4].note = "One hash map lookup per package. Copying both scans and building string keys dominates.";
    res.series[5].note = "Shown for contrast: doubling n roughly quadruples the time.";
    for (auto& s : res.series) s.ms.assign(res.sizes.size(), -1.0);

    auto started = chrono::steady_clock::now();
    mt19937 rng(214);   // fixed seed: same inputs on every run
    volatile double sink = 0;

    for (size_t si = 0; si < res.sizes.size(); si++) {
        int n = res.sizes[si];
        if (progress) progress("n = " + to_string(n));

        GraphInput gi = makeGraph(n, rng);
        res.edges.push_back(static_cast<int>(gi.edges.size()));

        DependencyGraph g;
        res.series[0].ms[si] = medianMs(res.repeats, [&] { g = DependencyGraph(); }, [&] {
            for (const auto& e : gi.edges) g.addEdge(e.first, e.second);
        });

        GraphMetrics m;
        res.series[1].ms[si] = medianMs(res.repeats, [] {}, [&] { m = g.analyzeBFS(gi.root); });
        sink = sink + m.reachableCount;

        vector<ScoreInput> si_in = makeScoreInputs(n, rng);
        res.series[2].ms[si] = medianMs(res.repeats, [] {}, [&] {
            double acc = 0;
            for (const auto& x : si_in) {
                double imp, lik, cost;
                risk_engine::computeComponents(x.adv, x.depth, x.fanOut, 1.0, imp, lik, cost);
                double r = risk_engine::computeRiskScore(imp, lik, cost, x.depth);
                acc += r + risk_engine::normalizeSeverity(r, x.adv.severityLabel).size();
            }
            sink = sink + acc;
        });

        vector<RiskFinding> base = makeFindings(n, rng), work;
        res.series[3].ms[si] = medianMs(res.repeats, [&] { work = base; }, [&] {
            risk_engine::mergeSort(work, 0, static_cast<int>(work.size()) - 1);
        });

        // diff: two scans of n findings each, ~10% fixed, ~10% new, rest rescored
        export_engine::ScanSnapshot a, b;
        a.findings = base;
        b.findings = base;
        for (int i = 0; i < n; i += 10) b.findings[i].library += "-new";
        for (int i = 5; i < n; i += 10) b.findings[i].riskScore = max(0.0, b.findings[i].riskScore - 7.5);
        res.series[4].ms[si] = medianMs(res.repeats, [] {}, [&] {
            diff_engine::ScanDiff d = diff_engine::compare(a, b);
            sink = sink + d.fixed;
        });

        if (n <= insertionCap) {
            res.series[5].ms[si] = medianMs(max(1, res.repeats - 1), [&] { work = base; }, [&] { insertionSort(work); });
        }
    }
    (void)sink;

    for (auto& s : res.series) fit(s, res.sizes);
    res.totalSeconds = chrono::duration<double>(chrono::steady_clock::now() - started).count();
    return res;
}

} // namespace benchmark_engine
