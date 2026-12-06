// Unit tests for the pure cluster and export logic in TabPilot.swift.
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

/// Export tab with an explicit title. Separate from `tab` so export tests can control titles.
func etab(_ url: String, title: String, window: Int = 1, index: Int = 1) -> SafariTab {
    SafariTab(id: "\(window)-\(index)", url: url, title: title, windowIndex: window, tabIndex: index,
              firstSeen: Date(timeIntervalSince1970: 1_700_000_000))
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

// MARK: - Export: CSV field escaping

check(TabExporter.csvField("plain") == "plain", "plain text is unquoted")
check(TabExporter.csvField("a,b") == "\"a,b\"", "commas force quoting")
check(TabExporter.csvField("say \"hi\"") == "\"say \"\"hi\"\"\"", "quotes are doubled")
check(TabExporter.csvField("line1\nline2") == "\"line1\nline2\"", "newlines force quoting")
check(TabExporter.csvField("=HYPERLINK(\"x\")").contains("'=HYPERLINK"), "formula-leading values are neutralised")
check(TabExporter.csvField("-5 apples") == "'-5 apples", "leading minus is neutralised (spreadsheet safety)")
check(TabExporter.csvField("日本語 🎉") == "日本語 🎉", "unicode passes through unquoted")

// MARK: - Export: HTML and Markdown escaping

check(TabExporter.escapeHTML("<a href=\"x\">'&'</a>") == "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;",
      "HTML special characters are escaped")
check(TabExporter.escapeMarkdownText("[x]*_y_`") == "\\[x\\]\\*\\_y\\_\\`", "markdown text metacharacters are escaped")
check(TabExporter.escapeMarkdownURL("https://e.x/a b(c)") == "https://e.x/a%20b%28c%29", "markdown URL parens and spaces are encoded")

// MARK: - Export: records

let t0 = Date(timeIntervalSince1970: 1_700_000_000)
let history = TabHistory(firstSeen: ["https://dup.example/": t0], lastSeen: ["https://dup.example/": t0.addingTimeInterval(60)])
let exportTabs = [
    etab("https://dup.example/", title: "Dup second", window: 2, index: 1),
    etab("https://dup.example/", title: "Dup first", window: 1, index: 3),
    etab("https://solo.example/", title: "Solo", window: 1, index: 1),
]
let records = TabExporter.records(tabs: exportTabs, clusterLabels: ["https://dup.example/": "Research"], history: history)
check(records.count == 3, "every tab instance is exported, including duplicates")
check(records.map { "\($0.window)-\($0.tab)" } == ["1-1", "1-3", "2-1"], "records are sorted by window then tab position")
check(records.filter { $0.url == "https://dup.example/" }.allSatisfy { $0.duplicate }, "duplicate URLs are flagged")
check(!records[0].duplicate, "unique URLs are not flagged")
check(records[1].cluster == "Research" && records[0].cluster == nil, "cluster labels attach by URL")
check(records[1].firstSeen == t0 && records[1].lastSeen == t0.addingTimeInterval(60), "history timestamps are attached")
check(records[0].firstSeen == nil, "unknown timestamps stay empty")

// MARK: - Export: CSV

let csv = TabExporter.csv(records)
let csvLines = csv.components(separatedBy: "\r\n").filter { !$0.isEmpty }
check(csvLines.first == TabExporter.csvHeader, "CSV starts with the header")
check(csvLines.count == records.count + 1, "CSV has one row per tab instance")
check(csvLines.dropFirst().allSatisfy { $0.components(separatedBy: ",").count >= 8 }, "every CSV row has all columns")

// MARK: - Export: JSON

let json = TabExporter.json(records, exportedAt: t0)
let object = try! JSONSerialization.jsonObject(with: Data(json.utf8)) as! [String: Any]
check(object["schema"] as? String == "tabpilot.tabs" && object["schemaVersion"] as? Int == 1, "JSON carries a schema name and version")
check(object["tabCount"] as? Int == 3, "JSON tabCount matches")
let tabsJSON = object["tabs"] as! [[String: Any]]
let requiredKeys: Set<String> = ["title", "url", "window", "tab", "cluster", "duplicate", "firstSeen", "lastSeen"]
check(tabsJSON.allSatisfy { Set($0.keys) == requiredKeys }, "every JSON record has all fields (nulls included)")
check(tabsJSON[0]["cluster"] is NSNull && tabsJSON[0]["firstSeen"] is NSNull, "unknown values are JSON null")
check(tabsJSON[1]["cluster"] as? String == "Research", "JSON carries the cluster name")

// JSON escaping and Unicode
let uni = [etab("https://u.example/\u{1F389}", title: "Quote \"x\" \\ tab\tnew\nline 日本語 🎉")]
let uniJSON = TabExporter.json(TabExporter.records(tabs: uni, clusterLabels: [:], history: TabHistory(firstSeen: [:], lastSeen: [:])), exportedAt: t0)
let uniObject = try! JSONSerialization.jsonObject(with: Data(uniJSON.utf8)) as! [String: Any]
let uniRecord = (uniObject["tabs"] as! [[String: Any]])[0]
check(uniRecord["title"] as? String == "Quote \"x\" \\ tab\tnew\nline 日本語 🎉", "JSON round-trips quotes, control characters and Unicode")
check(uniRecord["url"] as? String == "https://u.example/\u{1F389}", "JSON round-trips emoji in URLs")

// MARK: - Export: Markdown

let md = TabExporter.markdown(records, exportedAt: t0)
check(md.contains("## Research") && md.contains("## Not clustered"), "markdown groups by cluster")
check(md.components(separatedBy: "](https://dup.example/)").count - 1 == 2, "duplicate copies both appear in markdown")
check(md.contains("duplicate"), "markdown marks duplicates")

// MARK: - Export: Bookmarks HTML

let html = TabExporter.bookmarks(TabExporter.records(tabs: [etab("https://dup.example/", title: "A & <B>"), etab("https://dup.example/", title: "A & <B>", window: 2)],
                                                      clusterLabels: [:], history: history), exportedAt: t0)
check(html.hasPrefix("<!DOCTYPE NETSCAPE-Bookmark-file-1>"), "bookmarks file has the Netscape header")
check(html.components(separatedBy: "HREF=\"https://dup.example/\"").count - 1 == 2, "bookmarks keep duplicate entries")
check(html.contains("A &amp; &lt;B&gt;") && !html.contains("A & <B>"), "bookmark titles are HTML-escaped")
check(html.contains("<H3 ADD_DATE=\"1700000000\">Window 1</H3>"), "bookmark folders use the window when no cluster is set")

// Grouping keeps first-seen order
let grouped = TabExporter.grouped(records)
check(grouped.map { $0.title } == ["Not clustered", "Research"], "groups keep first-seen order")

// Render dispatch returns the same format as the direct calls
check(TabExporter.render(records, format: .csv, exportedAt: t0) == TabExporter.csv(records), "render dispatches to CSV")
check(TabExporter.render(records, format: .json, exportedAt: t0) == TabExporter.json(records, exportedAt: t0), "render dispatches to JSON")

print("Passed: \(passed), Failed: \(failed)")
exit(failed == 0 ? 0 : 1)
