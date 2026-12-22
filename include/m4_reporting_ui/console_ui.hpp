#pragma once

// ==========================================================================
//  RiskRadar | Module 4: Reporting, CLI & User Interface
//  File  : console_ui.hpp
//
//  Purpose : terminal styling: ANSI colours, banner, step markers, severity
//            badges and fixed-width table cells. Presentation only.
//  Key functions : init, banner, step, ok, error, section, cell, scoreBar.
// ==========================================================================

// Terminal presentation helpers for Risk Radar: ANSI colours, banner,
// section headers and fixed-width table cells. Presentation only; nothing
// here touches the graph, OSV or risk algorithms.

#include <string>
#include <iostream>
#include <sstream>
#include <iomanip>
#include <cstdio>
#include <cstdlib>
#include <cctype>

#ifdef _WIN32
#include <io.h>
// Declared by hand instead of including <windows.h>, which clashes with
// `using namespace std;` (std::byte) in the other headers.
extern "C" {
__declspec(dllimport) void* __stdcall GetStdHandle(unsigned long nStdHandle);
__declspec(dllimport) int __stdcall GetConsoleMode(void* hConsole, unsigned long* lpMode);
__declspec(dllimport) int __stdcall SetConsoleMode(void* hConsole, unsigned long dwMode);
__declspec(dllimport) int __stdcall SetConsoleOutputCP(unsigned int wCodePageID);
}
#else
#include <unistd.h>
#endif

namespace console_ui {

// ---------------------------------------------------------------- colours

inline bool& colorEnabled() {
    static bool enabled = false;
    return enabled;
}

// Call once at start-up. Turns on UTF-8 + ANSI on Windows consoles and
// disables colour when output is redirected or NO_COLOR is set.
inline void init() {
#ifdef _WIN32
    SetConsoleOutputCP(65001); // UTF-8 so box-drawing characters render
    const unsigned long STD_OUTPUT = static_cast<unsigned long>(-11);
    const unsigned long ENABLE_VT = 0x0004;
    void* h = GetStdHandle(STD_OUTPUT);
    unsigned long mode = 0;
    bool vt = false;
    if (h && GetConsoleMode(h, &mode)) {
        vt = SetConsoleMode(h, mode | ENABLE_VT) != 0;
    }
    bool tty = _isatty(_fileno(stdout)) != 0;
    colorEnabled() = vt && tty;
#else
    colorEnabled() = isatty(fileno(stdout)) != 0;
#endif
    if (std::getenv("NO_COLOR") != nullptr) colorEnabled() = false;
}

inline std::string esc(const char* code) {
    return colorEnabled() ? std::string("\033[") + code + "m" : std::string();
}

inline std::string reset()  { return esc("0"); }
inline std::string bold()   { return esc("1"); }
inline std::string dim()    { return esc("2"); }
inline std::string fg(int r, int g, int b) {
    if (!colorEnabled()) return "";
    return "\033[38;2;" + std::to_string(r) + ";" + std::to_string(g) + ";" + std::to_string(b) + "m";
}
inline std::string bg(int r, int g, int b) {
    if (!colorEnabled()) return "";
    return "\033[48;2;" + std::to_string(r) + ";" + std::to_string(g) + ";" + std::to_string(b) + "m";
}

// Palette (matches the HTML report)
inline std::string cyan()   { return fg(96, 165, 250); }
inline std::string slate()  { return fg(148, 163, 184); }
inline std::string muted()  { return fg(100, 116, 139); }
inline std::string white()  { return fg(241, 245, 249); }
inline std::string green()  { return fg(34, 197, 94); }
inline std::string red()    { return fg(248, 113, 113); }
inline std::string amber()  { return fg(250, 204, 21); }

inline std::string severityColor(const std::string& sev) {
    // Same palette as the HTML report (--crit, --high, --med, --low)
    if (sev == "Critical") return fg(232, 92, 93);
    if (sev == "High")     return fg(245, 134, 46);
    if (sev == "Medium")   return fg(245, 197, 24);
    return fg(59, 158, 234);
}

inline std::string severityBadge(const std::string& sev) {
    // Solid background pill, e.g. " CRITICAL "
    std::string up;
    for (char c : sev) up += static_cast<char>(toupper(static_cast<unsigned char>(c)));
    if (!colorEnabled()) return "[" + up + "]";
    std::string b, ink = fg(11, 16, 28);
    if (sev == "Critical")    { b = bg(220, 60, 61); ink = fg(255, 255, 255); }
    else if (sev == "High")   b = bg(245, 134, 46);
    else if (sev == "Medium") b = bg(245, 197, 24);
    else                      b = bg(59, 158, 234);
    return b + ink + bold() + " " + up + " " + reset();
}

inline std::string scoreColor(double score) {
    if (score >= 80.0) return severityColor("Critical");
    if (score >= 55.0) return severityColor("High");
    if (score >= 30.0) return severityColor("Medium");
    return severityColor("Low");
}

// ------------------------------------------------------- text measurement

// Display width of a UTF-8 string with no escape codes (1 column per code point).
inline size_t displayWidth(const std::string& s) {
    size_t w = 0;
    for (unsigned char c : s) if ((c & 0xC0) != 0x80) w++;
    return w;
}

inline std::string repeat(const std::string& unit, size_t n) {
    std::string out;
    for (size_t i = 0; i < n; i++) out += unit;
    return out;
}

// Truncate to `width` columns (adds an ellipsis) and pad to exactly `width`.
inline std::string cell(const std::string& text, size_t width, bool alignRight = false) {
    std::string t = text;
    if (displayWidth(t) > width) {
        std::string cut;
        size_t w = 0;
        for (size_t i = 0; i < t.size(); i++) {
            unsigned char c = static_cast<unsigned char>(t[i]);
            if ((c & 0xC0) != 0x80) {
                if (w + 1 >= width) break;
                w++;
            }
            cut += t[i];
        }
        t = cut + "…";
    }
    size_t pad = width - displayWidth(t);
    return alignRight ? std::string(pad, ' ') + t : t + std::string(pad, ' ');
}

inline std::string fmt1(double v) {
    std::ostringstream os;
    os << std::fixed << std::setprecision(1) << v;
    return os.str();
}

// ▰▰▰▰▱▱▱▱▱▱ style bar for a 0-100 score
inline std::string scoreBar(double score, size_t width = 10) {
    size_t filled = static_cast<size_t>(score / 100.0 * width + 0.5);
    if (filled > width) filled = width;
    return scoreColor(score) + repeat("█", filled) + muted() + repeat("░", width - filled) + reset();
}

// ------------------------------------------------------------- building blocks

inline void banner() {
    static const char* logo[] = {
        "██████╗ ██╗███████╗██╗  ██╗    ██████╗  █████╗ ██████╗  █████╗ ██████╗ ",
        "██╔══██╗██║██╔════╝██║ ██╔╝    ██╔══██╗██╔══██╗██╔══██╗██╔══██╗██╔══██╗",
        "██████╔╝██║███████╗█████╔╝     ██████╔╝███████║██║  ██║███████║██████╔╝",
        "██╔══██╗██║╚════██║██╔═██╗     ██╔══██╗██╔══██║██║  ██║██╔══██║██╔══██╗",
        "██║  ██║██║███████║██║  ██╗    ██║  ██║██║  ██║██████╔╝██║  ██║██║  ██║",
        "╚═╝  ╚═╝╚═╝╚══════╝╚═╝  ╚═╝    ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝",
    };
    // Vertical gradient sky-blue -> indigo
    const int grad[6][3] = {
        {56, 189, 248}, {59, 167, 246}, {62, 145, 244},
        {79, 124, 240}, {99, 102, 241}, {109, 90, 230},
    };
    std::cout << "\n";
    for (int i = 0; i < 6; i++) {
        std::cout << "  " << fg(grad[i][0], grad[i][1], grad[i][2]) << bold() << logo[i] << reset() << "\n";
    }
    std::cout << "  " << slate() << "Dependency risk prioritization & vulnerability analysis" << reset() << "\n";
    std::cout << "  " << muted() << "BFS dependency graph  ·  live OSV.dev advisories  ·  merge-sort risk ranking" << reset() << "\n";
    std::cout << "  " << muted() << repeat("─", 76) << reset() << "\n\n";
}

// "  ▸ Label  hint\n    › " then the caller reads input.
inline void prompt(const std::string& label, const std::string& hint) {
    std::cout << "  " << cyan() << "▸ " << reset() << bold() << white() << label << reset();
    if (!hint.empty()) std::cout << "  " << muted() << hint << reset();
    std::cout << "\n    " << cyan() << "› " << reset() << std::flush;
}

inline void step(int n, int total, const std::string& text) {
    std::cout << "  " << muted() << "[" << n << "/" << total << "]" << reset() << " "
              << white() << text << reset() << muted() << " …" << reset() << "\n" << std::flush;
}

inline void ok(const std::string& text) {
    std::cout << "        " << green() << "✔ " << reset() << slate() << text << reset() << "\n";
}

inline void error(const std::string& text) {
    std::cerr << "\n  " << red() << bold() << "✖ Error: " << reset() << red() << text << reset() << "\n\n";
}

inline void section(const std::string& title) {
    const size_t total = 112;
    size_t used = 4 + displayWidth(title);
    std::cout << "\n  " << cyan() << bold() << "■ " << title << " " << reset()
              << muted() << repeat("─", used < total ? total - used : 2) << reset() << "\n\n";
}

inline void keyValue(const std::string& key, const std::string& value) {
    std::cout << "    " << slate() << cell(key, 18) << reset() << white() << bold() << value << reset() << "\n";
}

} // namespace console_ui
