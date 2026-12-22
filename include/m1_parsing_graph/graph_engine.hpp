#pragma once

// ==========================================================================
//  RiskRadar | Module 1: Dependency Parsing & Graph
//  File  : graph_engine.hpp
//
//  Purpose : stores the dependency graph, runs BFS over it, and parses the
//            original file formats (package-lock.json, Pipfile.lock,
//            package.json, requirements.txt).
//  Data structures : adjacency list  unordered_map<string, vector<string>>,
//                    node set         unordered_set<string>,
//                    PackageSpec / GraphMetrics records, StringQueue.
//  Algorithms : BFS from the root (O(V + E)) giving depth, shortest path,
//               fan-out, in-degree and back edges (cycles) for every package.
//  Key functions : DependencyGraph::addEdge, DependencyGraph::analyzeBFS,
//                  graph_utils::parseDependencyFile, trim / toLower helpers.
//  Used by : every other module (PackageSpec, GraphMetrics, graph_utils).
// ==========================================================================

#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <fstream>
#include <sstream>
#include <cctype>
#include <algorithm>
#include <nlohmann/json.hpp>
#include "m1_parsing_graph/string_queue.hpp"

using namespace std;
using json = nlohmann::json;

struct PackageSpec {
    string name;
    string version;
    string ecosystem;
};

struct GraphMetrics {
    unordered_map<string, int> depth;
    unordered_map<string, vector<string>> shortestPath;
    unordered_map<string, int> fanOut;
    unordered_map<string, int> inDegree;
    vector<pair<string, string>> backEdges; // Detected cycles
    int reachableCount = 0;
    int maxDepth = 0;
};

class DependencyGraph {
private:
    unordered_map<string, vector<string>> adj;
    unordered_set<string> nodes;

public:
    void ensureNode(const string& u) {
        if (u.empty()) return;
        nodes.insert(u);
        if (adj.find(u) == adj.end()) adj[u] = {};
    }

    void addEdge(const string& u, const string& v) {
        if (u.empty() || v.empty() || u == v) return;
        ensureNode(u);
        ensureNode(v);
        for (const auto& nxt : adj[u]) {
            if (nxt == v) return;
        }
        adj[u].push_back(v);
    }

    const unordered_map<string, vector<string>>& getAdj() const { return adj; }
    const unordered_set<string>& getNodes() const { return nodes; }

    GraphMetrics analyzeBFS(const string& root) const {
        GraphMetrics metrics;
        if (nodes.find(root) == nodes.end()) return metrics;

        for (const auto& kv : adj) {
            metrics.fanOut[kv.first] = static_cast<int>(kv.second.size());
            for (const auto& v : kv.second) {
                metrics.inDegree[v]++;
            }
        }

        // State: 0 = unvisited, 1 = in queue/active, 2 = processed
        unordered_map<string, int> state;
        for (const auto& n : nodes) state[n] = 0;

        StringQueue q;
        state[root] = 1;
        metrics.depth[root] = 0;
        metrics.shortestPath[root] = {root};
        q.enqueue(root);

        while (!q.isEmpty()) {
            string curr = q.dequeue();
            int d = metrics.depth[curr];
            vector<string> p = metrics.shortestPath[curr];

            auto it = adj.find(curr);
            if (it != adj.end()) {
                for (const auto& nxt : it->second) {
                    if (state[nxt] == 0) {
                        state[nxt] = 1;
                        metrics.depth[nxt] = d + 1;
                        if (d + 1 > metrics.maxDepth) metrics.maxDepth = d + 1;

                        vector<string> np = p;
                        np.push_back(nxt);
                        metrics.shortestPath[nxt] = np;
                        metrics.reachableCount++;
                        q.enqueue(nxt);
                    } else if (state[nxt] == 1) {
                        metrics.backEdges.push_back({curr, nxt});
                    }
                }
            }
            state[curr] = 2;
        }

        return metrics;
    }
};

namespace graph_utils {

inline string trim(const string& s) {
    size_t a = 0;
    while (a < s.size() && isspace(static_cast<unsigned char>(s[a]))) a++;
    size_t b = s.size();
    while (b > a && isspace(static_cast<unsigned char>(s[b - 1]))) b--;
    return s.substr(a, b - a);
}

inline string toLower(string s) {
    for (char& c : s) c = static_cast<char>(tolower(static_cast<unsigned char>(c)));
    return s;
}

inline bool endsWith(const string& str, const string& suffix) {
    if (str.size() < suffix.size()) return false;
    return toLower(str.substr(str.size() - suffix.size())) == toLower(suffix);
}

inline string cleanVersion(string v) {
    v = trim(v);
    while (!v.empty() && (v[0] == '^' || v[0] == '~' || v[0] == '=' ||
                          v[0] == '>' || v[0] == '<' || v[0] == '!')) {
        v.erase(0, 1);
        v = trim(v);
    }
    size_t comma = v.find(',');
    if (comma != string::npos) v = trim(v.substr(0, comma));
    return v;
}

inline string extractNodeNameFromLockKey(const string& key, const string& rootName) {
    if (key.empty()) return rootName;
    size_t pos = key.rfind("node_modules/");
    if (pos != string::npos) return key.substr(pos + 13);
    return key;
}

inline bool parseDependencyFile(
    const string& filePath,
    string& rootOut,
    string& defaultEcoOut,
    DependencyGraph& graphOut,
    unordered_map<string, PackageSpec>& specsOut
) {
    ifstream in(filePath);
    if (!in.is_open()) return false;

    stringstream ss;
    ss << in.rdbuf();
    string content = ss.str();

    graphOut = DependencyGraph();
    specsOut.clear();

    // 1. npm package-lock.json
    if (endsWith(filePath, "package-lock.json")) {
        json j = json::parse(content);
        rootOut = j.value("name", "NpmApplication");
        defaultEcoOut = "npm";
        graphOut.ensureNode(rootOut);

        if (j.contains("packages") && j["packages"].is_object()) {
            for (auto it = j["packages"].begin(); it != j["packages"].end(); ++it) {
                string key = it.key();
                const json& obj = it.value();
                if (key.empty() || !obj.is_object()) continue;

                string pkg = extractNodeNameFromLockKey(key, rootOut);
                if (pkg.empty()) continue;

                string ver = (obj.contains("version") && obj["version"].is_string())
                    ? cleanVersion(obj["version"].get<string>()) : "";
                specsOut[pkg] = {pkg, ver, "npm"};
                graphOut.ensureNode(pkg);

                if (key.find("node_modules/") == 0 && key.find('/', 13) == string::npos) {
                    graphOut.addEdge(rootOut, pkg);
                }
            }

            for (auto it = j["packages"].begin(); it != j["packages"].end(); ++it) {
                string key = it.key();
                const json& obj = it.value();
                if (!obj.is_object()) continue;

                string parent = extractNodeNameFromLockKey(key, rootOut);
                if (obj.contains("dependencies") && obj["dependencies"].is_object()) {
                    for (auto depIt = obj["dependencies"].begin(); depIt != obj["dependencies"].end(); ++depIt) {
                        string child = depIt.key();
                        if (specsOut.find(child) == specsOut.end()) {
                            string cVer = depIt.value().is_string() ? cleanVersion(depIt.value().get<string>()) : "";
                            specsOut[child] = {child, cVer, "npm"};
                        }
                        graphOut.addEdge(parent, child);
                    }
                }
            }
        } else if (j.contains("dependencies") && j["dependencies"].is_object()) {
            for (auto it = j["dependencies"].begin(); it != j["dependencies"].end(); ++it) {
                string pkg = it.key();
                const json& obj = it.value();
                string ver = (obj.is_object() && obj.contains("version") && obj["version"].is_string())
                    ? cleanVersion(obj["version"].get<string>()) : "";
                specsOut[pkg] = {pkg, ver, "npm"};
                graphOut.addEdge(rootOut, pkg);
            }
        }
        return true;
    }

    // 2. Python Pipfile.lock
    if (endsWith(filePath, "Pipfile.lock")) {
        json j = json::parse(content);
        rootOut = "PythonPipfileService";
        defaultEcoOut = "PyPI";
        graphOut.ensureNode(rootOut);

        for (const string& section : {"default", "develop"}) {
            if (j.contains(section) && j[section].is_object()) {
                for (auto it = j[section].begin(); it != j[section].end(); ++it) {
                    string pkg = it.key();
                    string ver;
                    if (it.value().is_object() && it.value().contains("version") && it.value()["version"].is_string()) {
                        ver = cleanVersion(it.value()["version"].get<string>());
                    }
                    specsOut[pkg] = {pkg, ver, "PyPI"};
                    graphOut.addEdge(rootOut, pkg);
                }
            }
        }
        return true;
    }

    // 3. Node.js package.json
    if (endsWith(filePath, "package.json")) {
        json j = json::parse(content);
        rootOut = j.value("name", "NodeService");
        defaultEcoOut = "npm";
        graphOut.ensureNode(rootOut);

        if (j.contains("dependencies") && j["dependencies"].is_object()) {
            for (auto it = j["dependencies"].begin(); it != j["dependencies"].end(); ++it) {
                string pkg = it.key();
                string ver = it.value().is_string() ? cleanVersion(it.value().get<string>()) : "";
                specsOut[pkg] = {pkg, ver, "npm"};
                graphOut.addEdge(rootOut, pkg);
            }
        }
        return true;
    }

    // 4. Python requirements.txt
    rootOut = "PythonService";
    defaultEcoOut = "PyPI";
    graphOut.ensureNode(rootOut);

    istringstream lines(content);
    string line;
    while (getline(lines, line)) {
        size_t hash = line.find('#');
        if (hash != string::npos) line = line.substr(0, hash);
        line = trim(line);
        if (line.empty() || line[0] == '-') continue;

        size_t semi = line.find(';');
        if (semi != string::npos) line = trim(line.substr(0, semi));

        size_t bracket = line.find('[');
        string rawName = (bracket != string::npos) ? line.substr(0, bracket) : line;
        string rawVer;

        for (size_t i = 0; i < line.size(); i++) {
            if (line[i] == '=' || line[i] == '>' || line[i] == '<' || line[i] == '!' || line[i] == '~') {
                if (bracket == string::npos || i < bracket) {
                    rawName = line.substr(0, i);
                    rawVer = cleanVersion(line.substr(i));
                    break;
                }
            }
        }

        string pkg = trim(rawName);
        if (!pkg.empty()) {
            specsOut[pkg] = {pkg, rawVer, "PyPI"};
            graphOut.addEdge(rootOut, pkg);
        }
    }
    return true;
}

} // namespace graph_utils