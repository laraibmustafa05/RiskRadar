#pragma once

// ==========================================================================
//  RiskRadar | Module 1: Dependency Parsing & Graph
//  File  : manifest_parsers.hpp
//
//  Purpose : extra dependency-file formats (pom.xml, Cargo.toml, Cargo.lock,
//            go.mod). Each one fills the same DependencyGraph + PackageSpec
//            map, so the rest of the pipeline runs on them unchanged.
//  Data structures : hash maps for Maven ${property} values and Cargo.lock
//                    packages, hash sets to skip duplicates.
//  Key functions : parseAnyDependencyFile (entry point, dispatches by file
//                  name), parsePomXml, parseCargoToml, parseCargoLock, parseGoMod.
//  Depends on : graph_engine.hpp; fix_engine::compareVersions (Module 2) to
//               keep the lowest (most exposed) version when Cargo.lock
//               lists a crate twice.
// ==========================================================================

// Extra dependency-file formats. Each parser fills the same DependencyGraph +
// PackageSpec map that graph_utils::parseDependencyFile() fills, so the BFS,
// OSV lookup, scoring and merge sort run on them unchanged.
//
//   pom.xml     Maven      (ecosystem "Maven",     names are groupId:artifactId)
//   Cargo.toml  Rust       (ecosystem "crates.io", direct dependencies)
//   Cargo.lock  Rust       (ecosystem "crates.io", full transitive graph)
//   go.mod      Go modules (ecosystem "Go",        direct + // indirect)
//
// Anything else falls through to the original parser (package-lock.json,
// Pipfile.lock, package.json, requirements.txt).

#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <fstream>
#include <sstream>
#include <cctype>
#include "m1_parsing_graph/graph_engine.hpp"
#include "m2_vulnerability_lookup/fix_engine.hpp"

namespace manifest_parsers {

using namespace std;

inline string readFile(const string& path, bool& ok) {
    ifstream in(path, ios::binary);
    ok = in.is_open();
    if (!ok) return "";
    stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

inline string baseName(const string& path) {
    size_t slash = path.find_last_of("/\\");
    return slash == string::npos ? path : path.substr(slash + 1);
}

// ------------------------------------------------------------------ pom.xml

// Replace ${name} with values from <properties> (and project.version etc.).
inline string resolveProps(string v, const unordered_map<string, string>& props) {
    for (int guard = 0; guard < 8; guard++) {
        size_t a = v.find("${");
        if (a == string::npos) break;
        size_t b = v.find('}', a);
        if (b == string::npos) break;
        string key = v.substr(a + 2, b - a - 2);
        auto it = props.find(key);
        v.replace(a, b - a + 1, it != props.end() ? it->second : "");
    }
    return graph_utils::trim(v);
}

// Maven version ranges like [1.2,2.0) -> first bound
inline string cleanMavenVersion(string v) {
    v = graph_utils::trim(v);
    while (!v.empty() && (v[0] == '[' || v[0] == '(')) v.erase(0, 1);
    size_t cut = v.find_first_of(",)]");
    if (cut != string::npos) v = v.substr(0, cut);
    return graph_utils::trim(v);
}

inline bool parsePomXml(const string& content, string& rootOut, string& ecoOut,
                        DependencyGraph& g, unordered_map<string, PackageSpec>& specs) {
    // Strip comments and CDATA-free XML into a stream of tags + text.
    string xml;
    xml.reserve(content.size());
    for (size_t i = 0; i < content.size(); i++) {
        if (content.compare(i, 4, "<!--") == 0) {
            size_t e = content.find("-->", i + 4);
            if (e == string::npos) break;
            i = e + 2;
            continue;
        }
        xml += content[i];
    }

    vector<string> stack;
    string text;
    unordered_map<string, string> props, managed;
    string groupId, artifactId, version, parentGroup, parentVersion;
    struct Dep { string g, a, v, scope; bool optional = false; };
    Dep cur;
    vector<Dep> deps;

    auto pathIs = [&](const vector<string>& want) {
        if (stack.size() != want.size()) return false;
        for (size_t i = 0; i < want.size(); i++) if (stack[i] != want[i]) return false;
        return true;
    };
    auto endsWithPath = [&](const vector<string>& tail) {
        if (stack.size() < tail.size()) return false;
        for (size_t i = 0; i < tail.size(); i++)
            if (stack[stack.size() - tail.size() + i] != tail[i]) return false;
        return true;
    };

    size_t i = 0;
    while (i < xml.size()) {
        if (xml[i] != '<') { text += xml[i++]; continue; }
        size_t e = xml.find('>', i);
        if (e == string::npos) break;
        string tag = xml.substr(i + 1, e - i - 1);
        i = e + 1;
        if (tag.empty() || tag[0] == '?' || tag[0] == '!') continue;

        if (tag[0] == '/') {                                   // closing tag
            string val = graph_utils::trim(text);
            text.clear();
            if (stack.empty()) continue;
            string name = stack.back();

            if (stack.size() == 2 && stack[0] == "project") {
                if (name == "groupId") groupId = val;
                else if (name == "artifactId") artifactId = val;
                else if (name == "version") version = val;
            }
            if (pathIs({"project", "parent", "groupId"})) parentGroup = val;
            if (pathIs({"project", "parent", "version"})) parentVersion = val;
            if (stack.size() == 3 && stack[0] == "project" && stack[1] == "properties") props[name] = val;

            bool inDep = endsWithPath({"dependencies", "dependency", name}) && stack.size() >= 4;
            if (inDep) {
                if (name == "groupId") cur.g = val;
                else if (name == "artifactId") cur.a = val;
                else if (name == "version") cur.v = val;
                else if (name == "scope") cur.scope = val;
                else if (name == "optional") cur.optional = (val == "true");
            }
            if (name == "dependency" && endsWithPath({"dependencies", "dependency"})) {
                bool isManaged = stack.size() >= 3 && stack[stack.size() - 3] == "dependencyManagement";
                bool inPlugin = find(stack.begin(), stack.end(), "plugin") != stack.end();
                if (!cur.g.empty() && !cur.a.empty() && !inPlugin) {
                    if (isManaged) managed[cur.g + ":" + cur.a] = cur.v;
                    else deps.push_back(cur);
                }
                cur = Dep();
            }
            stack.pop_back();
            continue;
        }

        bool selfClosing = tag.back() == '/';
        string name = tag.substr(0, tag.find_first_of(" \t\r\n/"));
        size_t colon = name.find(':');                       // drop namespace prefixes
        if (colon != string::npos) name = name.substr(colon + 1);
        text.clear();
        if (!selfClosing) stack.push_back(name);
    }

    if (groupId.empty()) groupId = parentGroup;
    if (version.empty()) version = parentVersion;
    props["project.groupId"] = props["pom.groupId"] = groupId;
    props["project.artifactId"] = props["pom.artifactId"] = artifactId;
    props["project.version"] = props["pom.version"] = version;
    props["project.parent.version"] = parentVersion;

    rootOut = artifactId.empty() ? "MavenProject" : resolveProps(groupId + ":" + artifactId, props);
    ecoOut = "Maven";
    g.ensureNode(rootOut);
    for (auto& d : deps) {
        string name = resolveProps(d.g, props) + ":" + resolveProps(d.a, props);
        string ver = d.v.empty() ? managed[d.g + ":" + d.a] : d.v;
        ver = cleanMavenVersion(resolveProps(ver, props));
        specs[name] = {name, ver, "Maven"};
        g.addEdge(rootOut, name);
    }
    return true;
}

// ---------------------------------------------------------------- TOML-lite

// Enough TOML for Cargo files: [sections], [[arrays]], key = "string",
// key = { inline = "table" }, and multi-line string arrays.
inline string tomlString(const string& v) {
    string s = graph_utils::trim(v);
    if (s.size() >= 2 && (s[0] == '"' || s[0] == '\'')) {
        char q = s[0];
        size_t end = s.find(q, 1);
        return end == string::npos ? s.substr(1) : s.substr(1, end - 1);
    }
    size_t hash = s.find('#');
    if (hash != string::npos) s = graph_utils::trim(s.substr(0, hash));
    return s;
}

// Find `key = "value"` inside an inline table { ... }
inline string inlineField(const string& table, const string& key) {
    size_t pos = 0;
    while ((pos = table.find(key, pos)) != string::npos) {
        bool startOk = pos == 0 || table[pos - 1] == '{' || table[pos - 1] == ',' || isspace(static_cast<unsigned char>(table[pos - 1]));
        size_t eq = table.find_first_not_of(" \t", pos + key.size());
        if (startOk && eq != string::npos && table[eq] == '=') {
            size_t q = table.find_first_of("\"'", eq);
            if (q == string::npos) return "";
            size_t q2 = table.find(table[q], q + 1);
            return q2 == string::npos ? "" : table.substr(q + 1, q2 - q - 1);
        }
        pos += key.size();
    }
    return "";
}

inline string stripComment(const string& line) {
    bool inStr = false;
    char q = 0;
    for (size_t i = 0; i < line.size(); i++) {
        char c = line[i];
        if (inStr) { if (c == q) inStr = false; }
        else if (c == '"' || c == '\'') { inStr = true; q = c; }
        else if (c == '#') return line.substr(0, i);
    }
    return line;
}

inline bool isCargoDepSection(const string& sec) {
    // dependencies, dev-dependencies, build-dependencies, workspace.dependencies,
    // target.'cfg(...)'.dependencies ...
    for (const string suffix : {"dependencies", "dev-dependencies", "build-dependencies"}) {
        if (sec == suffix) return true;
        if (sec.size() > suffix.size() && sec.compare(sec.size() - suffix.size(), suffix.size(), suffix) == 0
            && sec[sec.size() - suffix.size() - 1] == '.') return true;
    }
    return false;
}

inline bool parseCargoToml(const string& content, string& rootOut, string& ecoOut,
                           DependencyGraph& g, unordered_map<string, PackageSpec>& specs) {
    ecoOut = "crates.io";
    string section, pkgName, tableDep, tableDepVer, tableDepPkg;
    vector<pair<string, string>> deps;   // (crate name, version requirement)

    auto flushTable = [&]() {
        if (!tableDep.empty()) deps.push_back({tableDepPkg.empty() ? tableDep : tableDepPkg, tableDepVer});
        tableDep.clear(); tableDepVer.clear(); tableDepPkg.clear();
    };

    istringstream lines(content);
    string raw;
    while (getline(lines, raw)) {
        string line = graph_utils::trim(stripComment(raw));
        if (line.empty()) continue;
        if (line[0] == '[') {
            flushTable();
            section = graph_utils::trim(line.substr(line.find_first_not_of('['), line.find(']') - line.find_first_not_of('[')));
            // [dependencies.serde] style tables
            for (const string base : {"dependencies.", "dev-dependencies.", "build-dependencies.", "workspace.dependencies."}) {
                size_t at = section.find(base);
                if (at != string::npos && (at == 0 || section[at - 1] == '.')) {
                    tableDep = tomlString(section.substr(at + base.size()));
                    break;
                }
            }
            continue;
        }
        size_t eq = line.find('=');
        if (eq == string::npos) continue;
        string key = graph_utils::trim(line.substr(0, eq));
        string val = graph_utils::trim(line.substr(eq + 1));

        if (section == "package" && key == "name") pkgName = tomlString(val);
        else if (!tableDep.empty()) {
            if (key == "version") tableDepVer = tomlString(val);
            else if (key == "package") tableDepPkg = tomlString(val);
        } else if (isCargoDepSection(section)) {
            string name = tomlString(key);
            size_t dot = name.find('.');                 // serde.workspace = true
            if (dot != string::npos) { deps.push_back({name.substr(0, dot), ""}); continue; }
            if (!val.empty() && val[0] == '{') {
                string real = inlineField(val, "package");
                deps.push_back({real.empty() ? name : real, inlineField(val, "version")});
            } else {
                deps.push_back({name, tomlString(val)});
            }
        }
    }
    flushTable();

    rootOut = pkgName.empty() ? "RustCrate" : pkgName;
    g.ensureNode(rootOut);
    for (auto& d : deps) {
        if (d.first.empty()) continue;
        string ver = graph_utils::cleanVersion(d.second);
        if (specs.find(d.first) == specs.end() || specs[d.first].version.empty()) specs[d.first] = {d.first, ver, "crates.io"};
        g.addEdge(rootOut, d.first);
    }
    return true;
}

inline bool parseCargoLock(const string& content, string& rootOut, string& ecoOut,
                           DependencyGraph& g, unordered_map<string, PackageSpec>& specs) {
    ecoOut = "crates.io";
    struct Pkg { string name, version; bool local = true; vector<string> deps; };
    vector<Pkg> pkgs;
    bool inPkg = false, inDeps = false;

    auto addDepToken = [&](const string& tok) {
        string t = tomlString(tok);
        if (t.empty() || pkgs.empty()) return;
        pkgs.back().deps.push_back(t.substr(0, t.find(' ')));   // "serde 1.0.1 (registry+...)" -> serde
    };
    auto splitArray = [&](const string& body) {
        string cur;
        bool inStr = false;
        for (char c : body) {
            if (c == '"') { inStr = !inStr; cur += c; if (!inStr) { addDepToken(cur); cur.clear(); } }
            else if (inStr) cur += c;
        }
    };

    istringstream lines(content);
    string raw;
    while (getline(lines, raw)) {
        string line = graph_utils::trim(stripComment(raw));
        if (line.empty()) continue;
        if (inDeps) {
            splitArray(line);
            if (line.find(']') != string::npos) inDeps = false;
            continue;
        }
        if (line[0] == '[') {
            inPkg = (line == "[[package]]");
            if (inPkg) pkgs.push_back(Pkg());
            continue;
        }
        if (!inPkg) continue;
        size_t eq = line.find('=');
        if (eq == string::npos) continue;
        string key = graph_utils::trim(line.substr(0, eq));
        string val = graph_utils::trim(line.substr(eq + 1));
        if (key == "name") pkgs.back().name = tomlString(val);
        else if (key == "version") pkgs.back().version = tomlString(val);
        else if (key == "source") pkgs.back().local = false;
        else if (key == "dependencies") {
            splitArray(val);
            inDeps = val.find(']') == string::npos;
        }
    }

    vector<string> locals;
    for (const auto& p : pkgs) if (p.local && !p.name.empty()) locals.push_back(p.name);
    if (locals.size() == 1) rootOut = locals[0];
    else rootOut = "CargoWorkspace";
    g.ensureNode(rootOut);
    for (const auto& l : locals) if (l != rootOut) g.addEdge(rootOut, l);

    for (const auto& p : pkgs) {
        if (p.name.empty()) continue;
        g.ensureNode(p.name);
        if (!p.local) {
            auto it = specs.find(p.name);
            // several versions of one crate collapse to one node; keep the lowest (most exposed)
            if (it == specs.end() || fix_engine::compareVersions(p.version, it->second.version) < 0) specs[p.name] = {p.name, p.version, "crates.io"};
        }
        for (const auto& d : p.deps) g.addEdge(p.name, d);
    }
    return true;
}

// ------------------------------------------------------------------- go.mod

inline string cleanGoVersion(string v) {
    v = graph_utils::trim(v);
    if (!v.empty() && v[0] == 'v') v.erase(0, 1);            // OSV's Go ecosystem uses 1.2.3, not v1.2.3
    size_t inc = v.find("+incompatible");
    if (inc != string::npos) v = v.substr(0, inc);
    return v;
}

inline bool parseGoMod(const string& content, string& rootOut, string& ecoOut,
                       DependencyGraph& g, unordered_map<string, PackageSpec>& specs) {
    ecoOut = "Go";
    rootOut = "GoModule";
    bool inRequire = false;
    vector<pair<string, string>> reqs;

    auto addReq = [&](string line) {
        size_t c = line.find("//");
        if (c != string::npos) line = line.substr(0, c);
        istringstream ls(line);
        string path, ver;
        ls >> path >> ver;
        if (!path.empty() && !ver.empty()) reqs.push_back({path, cleanGoVersion(ver)});
    };

    istringstream lines(content);
    string raw;
    while (getline(lines, raw)) {
        string line = graph_utils::trim(raw);
        if (line.empty() || line.compare(0, 2, "//") == 0) continue;
        if (inRequire) {
            if (line[0] == ')') { inRequire = false; continue; }
            addReq(line);
            continue;
        }
        if (line.compare(0, 7, "module ") == 0) {
            rootOut = graph_utils::trim(line.substr(7));
            if (rootOut.size() >= 2 && rootOut[0] == '"') rootOut = rootOut.substr(1, rootOut.size() - 2);
        } else if (line.compare(0, 7, "require") == 0) {
            string rest = graph_utils::trim(line.substr(7));
            if (!rest.empty() && rest[0] == '(') inRequire = true;
            else addReq(rest);
        }
    }

    g.ensureNode(rootOut);
    for (const auto& r : reqs) {
        specs[r.first] = {r.first, r.second, "Go"};
        g.addEdge(rootOut, r.first);
    }
    return true;
}

// ----------------------------------------------------------------- dispatch

inline bool isExtraFormat(const string& filePath) {
    string b = graph_utils::toLower(baseName(filePath));
    return b == "pom.xml" || graph_utils::endsWith(b, ".pom") || b == "cargo.toml" || b == "cargo.lock" || b == "go.mod";
}

inline string supportedFormats() {
    return "requirements.txt · package.json · package-lock.json · Pipfile.lock · pom.xml · Cargo.toml · Cargo.lock · go.mod";
}

// Same contract as graph_utils::parseDependencyFile(): false if the file can't be opened.
inline bool parseAnyDependencyFile(const string& filePath, string& rootOut, string& ecoOut,
                                   DependencyGraph& g, unordered_map<string, PackageSpec>& specs) {
    if (!isExtraFormat(filePath)) {
        return graph_utils::parseDependencyFile(filePath, rootOut, ecoOut, g, specs);
    }
    bool ok = false;
    string content = readFile(filePath, ok);
    if (!ok) return false;
    g = DependencyGraph();
    specs.clear();

    string b = graph_utils::toLower(baseName(filePath));
    if (b == "cargo.toml") return parseCargoToml(content, rootOut, ecoOut, g, specs);
    if (b == "cargo.lock") return parseCargoLock(content, rootOut, ecoOut, g, specs);
    if (b == "go.mod")     return parseGoMod(content, rootOut, ecoOut, g, specs);
    return parsePomXml(content, rootOut, ecoOut, g, specs);
}

} // namespace manifest_parsers
