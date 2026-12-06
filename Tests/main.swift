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

// MARK: - Clustering settings, model discovery, prompt

let models = [
    CodexModel(id: "fast-model", displayName: "Fast", efforts: ["low", "medium"], defaultEffort: "low", isDefault: false),
    CodexModel(id: "big-model", displayName: "Big", efforts: ["low", "medium", "high"], defaultEffort: "medium", isDefault: true),
]

let defaults = ClusterSettings()
check(defaults.model == "" && defaults.effort == "medium" && defaults.countRange == 3...8,
      "defaults match the original behaviour")
let (v0, n0) = defaults.validated(against: models)
check(v0 == defaults && n0 == nil, "defaults pass validation unchanged")

var s1 = ClusterSettings(); s1.model = "fast-model"; s1.effort = "high"
let (v1, n1) = s1.validated(against: models)
check(v1.model == "fast-model" && v1.effort == "low" && n1 != nil,
      "unsupported effort falls back to that model's default, with a note")

var s2 = ClusterSettings(); s2.model = "retired-model"
let (v2, n2) = s2.validated(against: models)
check(v2.model == "" && n2 != nil, "unknown model falls back to the default model, with a note")

let (v3, n3) = s1.validated(against: [])
check(v3 == s1 && n3 == nil, "without discovery, settings are sent as configured")

var s4 = ClusterSettings(); s4.customCounts = true; s4.minClusters = 9; s4.maxClusters = 4
check(s4.countRange == 9...9, "max below min is raised to min")
var s5 = ClusterSettings(); s5.customCounts = true; s5.minClusters = 1; s5.maxClusters = 50
check(s5.countRange == 2...50, "max within 2...100 is kept")
var s5b = ClusterSettings(); s5b.customCounts = true; s5b.minClusters = 1; s5b.maxClusters = 500
check(s5b.countRange == 2...100, "count range is clamped to 2...100")

let modelList: [String: Any] = ["data": [
    ["model": "m1", "displayName": "M1", "hidden": false, "isDefault": true, "defaultReasoningEffort": "medium",
     "supportedReasoningEfforts": [["reasoningEffort": "low", "description": ""], ["reasoningEffort": "medium", "description": ""]]],
    ["model": "hidden-one", "displayName": "H", "hidden": true, "isDefault": false, "defaultReasoningEffort": "low",
     "supportedReasoningEfforts": []],
]]
let parsedModels = CodexModelParser.parse(modelList)
check(parsedModels.map { $0.id } == ["m1"], "hidden models are skipped")
check(parsedModels.first?.efforts == ["low", "medium"] && parsedModels.first?.isDefault == true,
      "reasoning efforts and default flag are parsed")
check(CodexModelParser.parse([:]).isEmpty, "missing data yields no models")

let p0 = ClusterPrompt.build(tabs: snapshot, settings: ClusterSettings())
check(p0.contains("group them into 3-8 semantic clusters"), "default prompt keeps the 3-8 wording")
check(!p0.contains("Additional instructions") && !p0.contains("Preferred cluster names"),
      "default prompt has no extra sections")
check(p0.hasSuffix("Tabs:\n[0] Title https://a.example/1 — https://a.example/1\n[1] Title https://b.example/2 — https://b.example/2\n[2] Title https://c.example/3 — https://c.example/3\n[3] Title https://d.example/4 — https://d.example/4"),
      "tab list is appended in order")

var s6 = ClusterSettings(); s6.customCounts = true; s6.minClusters = 2; s6.maxClusters = 4
s6.instructions = "Group by project"; s6.preferredNames = "Shopping\nWork"
let p6 = ClusterPrompt.build(tabs: snapshot, settings: s6)
check(p6.contains("into 2-4 semantic"), "count range is reflected in the prompt")
check(p6.contains("Group by project") && p6.contains("Shopping\nWork"), "instructions and preferred names are included")

// Stored preferences: defaults when unset, values when set.
let freshDefaults = UserDefaults(suiteName: "tabpilot-test-\(UUID().uuidString)")!
check(ClusterSettings.stored(freshDefaults) == ClusterSettings(), "unset preferences give the original defaults")
freshDefaults.set("gpt-test", forKey: "clusterModel")
freshDefaults.set("low", forKey: "clusterEffort")
freshDefaults.set(true, forKey: "clusterCustomCounts")
freshDefaults.set(2, forKey: "clusterMinCount")
freshDefaults.set(5, forKey: "clusterMaxCount")
let storedSettings = ClusterSettings.stored(freshDefaults)
check(storedSettings.model == "gpt-test" && storedSettings.effort == "low" && storedSettings.countRange == 2...5,
      "stored preferences are read back")

// MARK: - Cluster count cap and response validation

var wide = ClusterSettings(); wide.customCounts = true; wide.minClusters = 3; wide.maxClusters = 100
check(wide.countRange == 3...100, "count range accepts up to 100")
check(ClusterSettings().countRange == 3...8, "default count range stays 3...8")

// Custom cluster counts are experimental and off by default: min and max are ignored until enabled.
var offSettings = ClusterSettings(); offSettings.minClusters = 20; offSettings.maxClusters = 40
check(!offSettings.customCounts && offSettings.countRange == 3...8, "with custom counts off, min and max are ignored")
check(ClusterPrompt.build(tabs: snapshot, settings: offSettings).contains("group them into 3-8 semantic clusters"),
      "with custom counts off, the prompt keeps the original 3-8 guidance")
check(ClusterPrompt.build(tabs: snapshot, settings: offSettings) == ClusterPrompt.build(tabs: snapshot, settings: ClusterSettings()),
      "stored min and max do not change the prompt while custom counts are off")
let offDefaults = UserDefaults(suiteName: "tabpilot-test-\(UUID().uuidString)")!
offDefaults.set(20, forKey: "clusterMinCount"); offDefaults.set(40, forKey: "clusterMaxCount")
check(!ClusterSettings.stored(offDefaults).customCounts && ClusterSettings.stored(offDefaults).countRange == 3...8,
      "stored min and max are kept but inactive when the toggle is off")
offDefaults.set(true, forKey: "clusterCustomCounts")
check(ClusterSettings.stored(offDefaults).countRange == 20...40, "turning the toggle on activates the stored range")
let manyTabs = (0..<100).map { tab("https://many.example/\($0)", 1, $0) }
check(ClusterPrompt.build(tabs: manyTabs, settings: wide).contains("3-100 semantic clusters"), "prompt states the 100-cluster range")
let hundred = "{\"clusters\":[" + (0..<100).map { "{\"name\":\"N\($0)\",\"description\":\"\",\"tabIndices\":[\($0)]}" }.joined(separator: ",") + "]}"
check(ClusterParser.parse(hundred, snapshot: manyTabs)?.count == 100, "parser accepts a 100-cluster response")
let tooMany = "{\"clusters\":[" + (0..<101).map { "{\"name\":\"N\($0)\",\"description\":\"\",\"tabIndices\":[\($0 % 100)]}" }.joined(separator: ",") + "]}"
check(ClusterParser.parse(tooMany, snapshot: manyTabs) == nil, "parser rejects more than 100 clusters")
let emptyCluster = #"{"clusters":[{"name":"Empty","description":"","tabIndices":[]},{"name":"Kept","description":"","tabIndices":[0]}]}"#
check(ClusterParser.parse(emptyCluster, snapshot: manyTabs)?.map { $0.name } == ["Kept"], "parser drops clusters with no valid tabs")
check(ClusterParser.parse(#"{"clusters":[]}"#, snapshot: snapshot) == nil, "no clusters is a failed response")
check(ClusterParser.parse(#"{"clusters":[{"name":"S","tabIndices":["0","1"]}]}"#, snapshot: snapshot) == nil,
      "string indices are not valid; a response with no valid index fails")
let oddIndices = #"{"clusters":[{"name":"B","tabIndices":[true, 1.5, 2.0, 3]}]}"#
check(ClusterParser.parse(oddIndices, snapshot: snapshot)?[0].memberURLs == ["https://c.example/3", "https://d.example/4"],
      "booleans and fractions are ignored; whole-number floats are accepted")
check(ClusterParser.parse(#"{"clusters":[{"name":"  ","tabIndices":[0]}]}"#, snapshot: snapshot)?[0].name == "Cluster 1",
      "a blank name gets a default")

// MARK: - Protocol against a mock app server (no real model)

do {
    let server = try MockCodexServer()
    CodexEndpoint.port = server.port
    server.modelListResult = ["data": [
        ["model": "m1", "displayName": "M1", "isDefault": true, "defaultReasoningEffort": "medium",
         "supportedReasoningEfforts": [["reasoningEffort": "medium"]]],
        ["model": "hidden", "displayName": "H", "hidden": true],
        ["model": "m3", "displayName": "M3", "isDefault": false, "defaultReasoningEffort": "low",
         "supportedReasoningEfforts": [["reasoningEffort": "low"], ["reasoningEffort": "medium"]]],
    ]]

    let discoverer = TabClusterer()
    discoverer.discoverModels()
    check(waitUntil { !discoverer.isDiscoveringModels }, "model discovery finishes")
    check(discoverer.availableModels.map { $0.id } == ["m1", "m3"], "discovery lists visible models")
    check(server.methods("thread/start") == 0 && server.methods("turn/start") == 0,
          "discovery starts no thread or turn, so no inference runs")

    server.failModelList = true
    discoverer.discoverModels()
    check(waitUntil { !discoverer.isDiscoveringModels }, "failed discovery finishes")
    check(discoverer.availableModels.count == 2, "failed discovery keeps the previous list")
    server.failModelList = false

    // A clustering request sends the chosen model and a supported effort, and applies the response.
    var chosen = ClusterSettings(); chosen.model = "m3"; chosen.effort = "high"
    let requester = TabClusterer()
    requester.clusterTabs(snapshot, settings: chosen)
    check(waitUntil { requester.state == .done }, "mock clustering request completes")
    let turnParams = server.log.last { $0.method == "turn/start" }?.params ?? [:]
    check(turnParams["model"] as? String == "m3", "turn/start carries the chosen model")
    check(turnParams["effort"] as? String == "low", "unsupported effort falls back to the model default")
    check(requester.clusters.first?.memberURLs.count == snapshot.count, "mock response is applied")
    server.stop()
} catch {
    check(false, "mock server failed to start: \(error)")
}

print("Passed: \(passed), Failed: \(failed)")
exit(failed == 0 ? 0 : 1)
