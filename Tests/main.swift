// Unit tests for the pure cluster logic in TabPilot.swift.
// Uses synthetic tabs only. Run with Tests/run-tests.sh.
import Foundation
import SwiftUI

var passed = 0
var failed = 0

func check(_ condition: Bool, _ name: String, line: Int = #line) {
    if condition {
        passed += 1
    } else {
        failed += 1
        print("FAIL (line \(line)): \(name)")
    }
}

func tab(_ url: String, _ window: Int = 1, _ index: Int = 1) -> SafariTab {
    SafariTab(id: "\(window)-\(index)", url: url, title: "Title \(url)",
              windowIndex: window, tabIndex: index, firstSeen: Date(timeIntervalSince1970: 0))
}

func cluster(_ id: String, _ urls: [String]) -> TabCluster {
    TabCluster(id: id, name: id, description: "", memberURLs: urls, color: .blue)
}

func resolvedURLs(_ tabs: [SafariTab]) -> [String] { tabs.map { $0.url } }

// MARK: - ClusterParser

let snapshot = [tab("https://a.example/1"), tab("https://b.example/2"), tab("https://c.example/3"), tab("https://d.example/4")]

let plain = #"{"clusters":[{"name":"First","description":"d","tabIndices":[0,2]},{"name":"Second","description":"e","tabIndices":[1,3]}]}"#
let parsed = ClusterParser.parse(plain, snapshot: snapshot)
check(parsed != nil, "parses plain JSON")
check(parsed?[0].memberURLs == ["https://a.example/1", "https://c.example/3"], "indices map to snapshot URLs")
check(parsed?[1].name == "Second", "cluster names preserved")

let wrapped = "Here you go:\n```json\n" + plain + "\n```"
check(ClusterParser.parse(wrapped, snapshot: snapshot)?.count == 2, "parses JSON wrapped in prose/code fence")

let outOfRange = #"{"clusters":[{"name":"X","description":"","tabIndices":[0,99,-1,1]}]}"#
check(ClusterParser.parse(outOfRange, snapshot: snapshot)?[0].memberURLs == ["https://a.example/1", "https://b.example/2"],
      "out-of-range and negative indices are ignored")

let duplicated = #"{"clusters":[{"name":"X","description":"","tabIndices":[0]},{"name":"Y","description":"","tabIndices":[0,1]}]}"#
let dupParsed = ClusterParser.parse(duplicated, snapshot: snapshot)
check(dupParsed?[0].memberURLs == ["https://a.example/1"], "first cluster claims a position")
check(dupParsed?[1].memberURLs == ["https://b.example/2"], "a position is claimed by at most one cluster")

check(ClusterParser.parse("not json at all", snapshot: snapshot) == nil, "invalid response returns nil")
check(ClusterParser.parse(#"{"clusters":"nope"}"#, snapshot: snapshot) == nil, "wrong shape returns nil")

// MARK: - ClusterResolver

// Regression: the original bug. Clusters held positions into the snapshot and were resolved against
// the live list. After tabs were reordered, cluster "First" [0, 2] showed the wrong tabs.
let clustersFromSnapshot = ClusterParser.parse(plain, snapshot: snapshot)!
let reordered = [tab("https://c.example/3", 1, 1), tab("https://a.example/1", 1, 2),
                 tab("https://b.example/2", 1, 3), tab("https://d.example/4", 1, 4)]
let r1 = ClusterResolver.resolve(clusters: clustersFromSnapshot, liveTabs: reordered)
check(Set(resolvedURLs(r1.clusters["cluster-0"] ?? [])) == ["https://a.example/1", "https://c.example/3"],
      "reordered live tabs still resolve to the same URLs (regression)")
check(Set(resolvedURLs(r1.clusters["cluster-1"] ?? [])) == ["https://b.example/2", "https://d.example/4"],
      "second cluster also resolves after reorder")
check(r1.unclustered.isEmpty, "no unclustered tabs when every live tab is claimed")

// Closed tab: its member is dropped, the others still resolve.
let closed = [tab("https://a.example/1"), tab("https://d.example/4")]
let r2 = ClusterResolver.resolve(clusters: clustersFromSnapshot, liveTabs: closed)
check(resolvedURLs(r2.clusters["cluster-0"] ?? []) == ["https://a.example/1"], "closed member is dropped")
check(resolvedURLs(r2.clusters["cluster-1"] ?? []) == ["https://d.example/4"], "other members of the cluster remain")

// Newly opened tab: not in any cluster, so it is unclustered.
let withNew = snapshot + [tab("https://new.example/5", 2, 1)]
let r3 = ClusterResolver.resolve(clusters: clustersFromSnapshot, liveTabs: withNew)
check(resolvedURLs(r3.unclustered) == ["https://new.example/5"], "newly opened tab appears as unclustered")

// Duplicate URLs: two live copies, one clustered member each.
let dupLive = [tab("https://a.example/1", 1, 1), tab("https://a.example/1", 1, 2)]
let dupClusters = [cluster("p", ["https://a.example/1"]), cluster("q", ["https://a.example/1"])]
let r4 = ClusterResolver.resolve(clusters: dupClusters, liveTabs: dupLive)
check(r4.clusters["p"]?.map { $0.id } == ["1-1"] && r4.clusters["q"]?.map { $0.id } == ["1-2"],
      "duplicate URLs are distributed across clusters, each copy once")
check(r4.unclustered.isEmpty, "both duplicate copies are claimed")

// Extra live duplicates beyond what clusters claimed remain unclustered.
let r5 = ClusterResolver.resolve(clusters: [cluster("p", ["https://a.example/1"])],
                                 liveTabs: [tab("https://a.example/1", 1, 1), tab("https://a.example/1", 1, 2)])
check(r5.unclustered.map { $0.id } == ["1-2"], "unclaimed duplicate copy is unclustered")

// Empty inputs.
check(ClusterResolver.resolve(clusters: [], liveTabs: snapshot).unclustered.count == snapshot.count, "no clusters: everything unclustered")
check(ClusterResolver.resolve(clusters: clustersFromSnapshot, liveTabs: []).clusters["cluster-0"]?.isEmpty == true, "no live tabs: clusters empty")

// MARK: - Safari scan (synthetic output; no AppleScript is run)

for n in [500, 1000, 2000] {
    let raw = (0..<n).map { "1\t\($0 + 1)\thttps://site\($0 % 450).example/p\tSynthetic \($0)" }.joined(separator: "\n")
    var history = TabHistory(firstSeen: [:], lastSeen: [:])
    let started = Date()
    let parsed = SafariScanner.parseTabs(raw, now: Date(timeIntervalSince1970: 100), history: &history)
    let elapsed = Date().timeIntervalSince(started)
    check(parsed.count == n && Set(parsed.map { $0.id }).count == n, "scan parse keeps every tab at \(n) tabs")
    check(elapsed < 0.1, "scan parse within 0.1s at \(n) tabs (took \(elapsed)s)")
}

var scanHistory = TabHistory(firstSeen: ["https://old.example/": Date(timeIntervalSince1970: 1)], lastSeen: [:])
let scanned = SafariScanner.parseTabs("1\t1\thttps://old.example/\tOld\n1\t2\thttps://new.example/\t\nbad line",
                                      now: Date(timeIntervalSince1970: 50), history: &scanHistory)
check(scanned.count == 2, "malformed lines are skipped and a tab with an empty title is kept")
check(scanned.first?.firstSeen == Date(timeIntervalSince1970: 1), "first-seen comes from history")
check(scanHistory.lastSeen["https://new.example/"] == Date(timeIntervalSince1970: 50), "last-seen is recorded")
check(scanned.last?.title == "", "empty title is preserved")

let before = [tab("https://a.example/1", 1, 1), tab("https://b.example/2", 1, 2)]
var navigated = before
navigated[1] = tab("https://moved.example/", 1, 2)
check(before == navigated, "SafariTab == compares positions only")
check(!SafariTab.sameContent(before, navigated), "a URL change in the same position counts as a change")
check(SafariTab.sameContent(before, before), "an identical scan is not a change")
var retitled = before
retitled[0] = SafariTab(id: "1-1", url: "https://a.example/1", title: "Renamed", windowIndex: 1, tabIndex: 1,
                        firstSeen: Date(timeIntervalSince1970: 0))
check(!SafariTab.sameContent(before, retitled), "a title change counts as a change")

check(SafariScanner.appleScriptString(#"a"b\c"#) == #""a\"b\\c""#, "AppleScript strings escape quotes and backslashes")
let guarded = SafariScanner.guardedScript(tab(#"https://x.example/?q="1""#, 2, 3), action: "close tab 3 of window 2")
check(guarded.contains(#"is "https://x.example/?q=\"1\"" then"#), "close and switch check the tab's URL first")
check(guarded.contains("(count of tabs of window 2) >= 3"), "close and switch check the position exists")

// Scan outcomes: failures, stale scans, and unreadable output never replace the current list.
check(SafariScanner.decide(output: nil, generation: 1, currentGeneration: 1, parsedCount: 0) == .failed, "a failed script is not published")
check(SafariScanner.decide(output: "1\t1\thttps://a.example/\tA", generation: 1, currentGeneration: 2, parsedCount: 1) == .stale,
      "a scan that started before tabs were closed is discarded")
check(SafariScanner.decide(output: "garbled", generation: 3, currentGeneration: 3, parsedCount: 0) == .unreadable,
      "output with no readable tab is not published as an empty list")
check(SafariScanner.decide(output: "", generation: 3, currentGeneration: 3, parsedCount: 0) == .publish,
      "an empty result from Safari (no windows, or not running) is published")
check(SafariScanner.decide(output: "1\t1\thttps://a.example/\tA", generation: 3, currentGeneration: 3, parsedCount: 1) == .publish,
      "a current scan is published")
check(SafariScanner.scanScript.hasPrefix("if application \"Safari\" is not running then return \"\""),
      "the scan does not launch Safari")

// Quitting writes history even inside the once-a-minute throttle.
do {
    let historyFile = FileManager.default.temporaryDirectory.appendingPathComponent("history-\(UUID().uuidString).json")
    let quiet = SafariScanner(startScanning: false, historyFile: historyFile)
    quiet.history.lastSeen["https://flush.example/"] = Date(timeIntervalSince1970: 42)
    NotificationCenter.default.post(name: NSApplication.willTerminateNotification, object: nil)
    let flushed = (try? Data(contentsOf: historyFile)).flatMap { try? JSONDecoder.iso8601.decode(TabHistory.self, from: $0) }
    check(flushed?.lastSeen["https://flush.example/"] == Date(timeIntervalSince1970: 42), "history is written when the app quits")
    check(quiet.tabs.isEmpty && !quiet.isScanning, "a test scanner never runs AppleScript")
    try? FileManager.default.removeItem(at: historyFile)
}

print("Passed: \(passed), Failed: \(failed)")
exit(failed == 0 ? 0 : 1)
