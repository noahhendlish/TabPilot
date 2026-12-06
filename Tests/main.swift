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

func tcluster(_ id: String, _ name: String, _ description: String, _ urls: [String]) -> TabCluster {
    TabCluster(id: id, name: name, description: description, memberURLs: urls, color: .blue)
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

// MARK: - Export: records and per-instance cluster assignment

let t0 = Date(timeIntervalSince1970: 1_700_000_000)
let history = TabHistory(firstSeen: ["https://dup.example/": t0], lastSeen: ["https://dup.example/": t0.addingTimeInterval(60)])
let richDescription = "Papers & <notes>, \"draft\"\nsecond line *bold*"
let research = tcluster("c-research", "Research", richDescription, ["https://dup.example/"])
// Live order is array order. Two copies of dup.example: "2-1" comes first, then "1-3".
let exportTabs = [
    etab("https://dup.example/", title: "Dup second", window: 2, index: 1),
    etab("https://dup.example/", title: "Dup first", window: 1, index: 3),
    etab("https://solo.example/", title: "Solo", window: 1, index: 1),
]
let emptyHistory = TabHistory(firstSeen: [:], lastSeen: [:])

// Records: duplicates preserved and flagged, window order, history timestamps, cluster metadata
let records = TabExporter.records(tabs: exportTabs, allTabs: exportTabs, clusters: [research], history: history)
check(records.count == 3, "every tab instance is exported, including duplicates")
check(records.map { "\($0.window)-\($0.tab)" } == ["1-1", "1-3", "2-1"], "records are sorted by window then tab position")
check(records.filter { $0.url == "https://dup.example/" }.allSatisfy { $0.duplicate }, "duplicate URLs are flagged")
check(!records[0].duplicate, "unique URLs are not flagged")
check(records[2].clusterId == "c-research" && records[2].cluster == "Research", "the claimed copy carries the cluster id and name")
check(records[2].clusterDescription == richDescription, "the cluster description is carried on the record")
check(records[1].clusterId == nil && records[1].cluster == nil && records[1].clusterDescription == nil,
      "the unclaimed copy of the same URL is unclustered")
check(records[2].firstSeen == t0 && records[2].lastSeen == t0.addingTimeInterval(60), "history timestamps are attached")
check(records[0].firstSeen == nil, "unknown timestamps stay empty")

// Per-instance assignment: two copies of one URL in different clusters
let twoClusters = [tcluster("c-a", "Same name", "", ["https://dup.example/"]),
                   tcluster("c-b", "Same name", "", ["https://dup.example/"])]
let perInstance = TabExporter.records(tabs: exportTabs, allTabs: exportTabs, clusters: twoClusters, history: history)
check(perInstance.first { $0.tab == 1 && $0.window == 2 }?.clusterId == "c-a", "first live copy goes to the first cluster")
check(perInstance.first { $0.tab == 3 && $0.window == 1 }?.clusterId == "c-b", "second live copy goes to the second cluster")
check(perInstance.first { $0.url == "https://solo.example/" }?.clusterId == nil, "unrelated tabs stay unclustered")

// Subset export: assignment comes from the full live list, not from the subset alone
let subset = TabExporter.records(tabs: [exportTabs[1]], allTabs: exportTabs, clusters: [research], history: history)
check(subset.count == 1 && subset[0].clusterId == nil, "subset keeps the assignment resolved from the full list")
let subsetClaimed = TabExporter.records(tabs: [exportTabs[0]], allTabs: exportTabs, clusters: [research], history: history)
check(subsetClaimed[0].clusterId == "c-research" && subsetClaimed[0].duplicate, "claimed copy keeps its cluster and duplicate flag when exported alone")

// Grouping by id: two clusters sharing a name stay separate, unclustered goes last
let groupedSameName = TabExporter.grouped(perInstance)
check(groupedSameName.map { $0.title } == ["Same name", "Same name", "Not clustered"], "clusters group by id, not by name")
check(groupedSameName.map { $0.records.count } == [1, 1, 1], "each id keeps its own records")

// CSV: header, one row per record, cluster columns escaped
let csv = TabExporter.csv(records)
let csvLines = csv.components(separatedBy: "\r\n").filter { !$0.isEmpty }
check(csvLines.first == TabExporter.csvHeader, "CSV starts with the header")
check(TabExporter.csvHeader == "title,url,window,tab,cluster_id,cluster,cluster_description,duplicate,first_seen,last_seen",
      "CSV header lists the cluster id and description columns")
check(csvLines.count == records.count + 1, "CSV has one row per tab instance")
check(csv.contains("c-research,Research,\"Papers & <notes>, \"\"draft\"\"\nsecond line *bold*\""),
      "CSV quotes the cluster description with commas, quotes and newlines")

// JSON: schema v2, clusters list in cluster order (only clusters with records), every field present
let jsonClusters = [tcluster("c-empty", "Empty", "nothing here", ["https://nowhere.example/"]), research,
                    tcluster("c-other", "Other", "", ["https://solo.example/"])]
let jsonRecords = TabExporter.records(tabs: exportTabs, allTabs: exportTabs, clusters: jsonClusters, history: history)
let json = TabExporter.json(jsonRecords, clusters: jsonClusters, exportedAt: t0)
let object = try! JSONSerialization.jsonObject(with: Data(json.utf8)) as! [String: Any]
check(object["schema"] as? String == "tabpilot.tabs" && object["schemaVersion"] as? Int == 2, "JSON carries schema name and version 2")
check(object["tabCount"] as? Int == 3, "JSON tabCount matches")
let clusterJSON = object["clusters"] as! [[String: Any]]
check(clusterJSON.map { $0["id"] as? String } == ["c-research", "c-other"], "JSON clusters follow cluster order and skip empty clusters")
check(clusterJSON[0]["name"] as? String == "Research" && clusterJSON[0]["tabCount"] as? Int == 1, "JSON cluster summary has name and tab count")
check(clusterJSON[0]["description"] as? String == richDescription, "JSON cluster summary carries the description")
let tabsJSON = object["tabs"] as! [[String: Any]]
let requiredKeys: Set<String> = ["title", "url", "window", "tab", "clusterId", "cluster", "clusterDescription", "duplicate", "firstSeen", "lastSeen"]
check(tabsJSON.allSatisfy { Set($0.keys) == requiredKeys }, "every JSON record has all fields (nulls included)")
check(tabsJSON[1]["clusterId"] is NSNull && tabsJSON[1]["clusterDescription"] is NSNull, "unclustered record has null cluster id and description")
check(tabsJSON[2]["clusterId"] as? String == "c-research" && tabsJSON[2]["clusterDescription"] as? String == richDescription,
      "clustered record carries id and description")
check(tabsJSON[0]["firstSeen"] is NSNull, "unknown timestamps are JSON null")
let noClusterJSON = try! JSONSerialization.jsonObject(with: Data(TabExporter.json(records, clusters: [], exportedAt: t0).utf8)) as! [String: Any]
check((noClusterJSON["clusters"] as? [Any])?.isEmpty == true, "JSON clusters is empty when no cluster has records")

// JSON escaping and Unicode
let uni = [etab("https://u.example/\u{1F389}", title: "Quote \"x\" \\ tab\tnew\nline 日本語 🎉")]
let uniJSON = TabExporter.json(TabExporter.records(tabs: uni, allTabs: uni, clusters: [], history: emptyHistory), clusters: [], exportedAt: t0)
let uniObject = try! JSONSerialization.jsonObject(with: Data(uniJSON.utf8)) as! [String: Any]
let uniRecord = (uniObject["tabs"] as! [[String: Any]])[0]
check(uniRecord["title"] as? String == "Quote \"x\" \\ tab\tnew\nline 日本語 🎉", "JSON round-trips quotes, control characters and Unicode")
check(uniRecord["url"] as? String == "https://u.example/\u{1F389}", "JSON round-trips emoji in URLs")

// Markdown: grouped by cluster, description as an escaped italic line, every tab present
let md = TabExporter.markdown(records, exportedAt: t0)
check(md.contains("## Research\n\n_Papers & \\<notes\\>, \"draft\" second line \\*bold\\*_\n\n"),
      "markdown puts the escaped description under the cluster heading")
check(md.contains("## Not clustered"), "markdown has a Not clustered group")
check(md.components(separatedBy: "](https://dup.example/)").count - 1 == 2, "duplicate copies both appear in markdown")
check(md.contains("duplicate"), "markdown marks duplicates")
let mdNoDescription = TabExporter.markdown(perInstance, exportedAt: t0)
check(mdNoDescription.contains("## Same name\n\n- [") && !mdNoDescription.contains("_\n\n- [Dup"),
      "markdown adds no description line for an empty description")

// Bookmarks HTML: browser-importable structure, DD description after the folder, escaped titles
let html = TabExporter.bookmarks(records, exportedAt: t0)
check(html.hasPrefix("<!DOCTYPE NETSCAPE-Bookmark-file-1>"), "bookmarks file has the Netscape header")
check(html.contains("<H3 ADD_DATE=\"1700000000\">Research</H3>\n    <DD>Papers &amp; &lt;notes&gt;, &quot;draft&quot; second line *bold*\n"),
      "bookmarks write the escaped description as DD after the folder heading")
let htmlPlain = TabExporter.bookmarks(TabExporter.records(tabs: [etab("https://dup.example/", title: "A & <B>"), etab("https://dup.example/", title: "A & <B>", window: 2)],
                                                          allTabs: [], clusters: [], history: history), exportedAt: t0)
check(htmlPlain.components(separatedBy: "HREF=\"https://dup.example/\"").count - 1 == 2, "bookmarks keep duplicate entries")
check(htmlPlain.contains("A &amp; &lt;B&gt;") && !htmlPlain.contains("A & <B>"), "bookmark titles are HTML-escaped")
check(htmlPlain.contains("<H3 ADD_DATE=\"1700000000\">Window 1</H3>"), "bookmark folders use the window when no cluster is set")

// Render dispatch returns the same format as the direct calls
check(TabExporter.render(records, format: .csv, clusters: [research], exportedAt: t0) == TabExporter.csv(records), "render dispatches to CSV")
check(TabExporter.render(records, format: .json, clusters: [research], exportedAt: t0) == TabExporter.json(records, clusters: [research], exportedAt: t0),
      "render dispatches to JSON")

// A single exported copy of a URL that is open twice is still flagged as a duplicate.
let exportDupLive = [etab("https://two.example/", title: "A", window: 1, index: 1), etab("https://two.example/", title: "B", window: 1, index: 2)]
let oneCopy = TabExporter.records(tabs: [exportDupLive[1]], allTabs: exportDupLive, clusters: [], history: TabHistory(firstSeen: [:], lastSeen: [:]))
check(oneCopy.count == 1 && oneCopy[0].duplicate, "duplicate flag counts copies outside the exported subset")

print("Passed: \(passed), Failed: \(failed)")
exit(failed == 0 ? 0 : 1)
