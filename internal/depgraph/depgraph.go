// Package depgraph builds dependency graphs from lockfiles (npm, Cargo,
// Composer) so pkgV can answer blast-radius questions: "if this package is
// evil, what else depends on it?" and detect dependency cycles.
package depgraph

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/HalxDocs/pkgV/internal/walker"
)

// Node is one package in the graph.
type Node struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	Ecosystem string `json:"ecosystem"`
}

// Edge is a directed dependency: From depends on To.
type Edge struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// Graph is an adjacency-list dependency graph.
type Graph struct {
	Nodes map[string]*Node
	Edges map[string]map[string]struct{} // from -> set(to)
}

func New() *Graph {
	return &Graph{Nodes: map[string]*Node{}, Edges: map[string]map[string]struct{}{}}
}

func (g *Graph) AddNode(ecosystem, name, version string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	id := ecosystem + ":" + name
	if version != "" {
		id += "@" + version
	}
	if _, ok := g.Nodes[id]; !ok {
		g.Nodes[id] = &Node{ID: id, Name: name, Version: version, Ecosystem: ecosystem}
	}
	return id
}

func (g *Graph) AddEdge(fromID, toID string) {
	if fromID == "" || toID == "" || fromID == toID {
		return
	}
	if g.Edges[fromID] == nil {
		g.Edges[fromID] = map[string]struct{}{}
	}
	g.Edges[fromID][toID] = struct{}{}
}

// SortedNodes returns nodes sorted by ID.
func (g *Graph) SortedNodes() []*Node {
	out := make([]*Node, 0, len(g.Nodes))
	for _, n := range g.Nodes {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// SortedEdges returns edges sorted by (from,to).
func (g *Graph) SortedEdges() []Edge {
	var out []Edge
	for from, tos := range g.Edges {
		for to := range tos {
			out = append(out, Edge{From: from, To: to})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].From != out[j].From {
			return out[i].From < out[j].From
		}
		return out[i].To < out[j].To
	})
	return out
}

// BlastRadius returns every node that (transitively) depends on a package
// named target (exact name match across ecosystems), excluding matches
// themselves. Sorted by ID.
func (g *Graph) BlastRadius(target string) []string {
	// reverse adjacency
	rev := map[string][]string{}
	for from, tos := range g.Edges {
		for to := range tos {
			rev[to] = append(rev[to], from)
		}
	}
	seen := map[string]struct{}{}
	var queue []string
	for id, n := range g.Nodes {
		if n.Name == target {
			seen[id] = struct{}{}
			queue = append(queue, id)
		}
	}
	impacted := map[string]struct{}{}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, parent := range rev[cur] {
			if _, ok := impacted[parent]; ok {
				continue
			}
			impacted[parent] = struct{}{}
			queue = append(queue, parent)
		}
	}
	// Matches themselves are not "impacted" unless reachable from another match.
	var out []string
	for id := range impacted {
		isMatch := g.Nodes[id] != nil && g.Nodes[id].Name == target
		if isMatch {
			// include only if reached via a different match edge
			reachedFromOther := false
			for _, p := range rev[id] {
				if _, inImpacted := impacted[p]; inImpacted {
					reachedFromOther = true
				}
			}
			if !reachedFromOther {
				continue
			}
		}
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Cycles returns dependency cycles (each as a node-id path, capped).
func (g *Graph) Cycles(limit int) [][]string {
	const (
		white = 0
		grey  = 1
		black = 2
	)
	color := map[string]int{}
	var cycles [][]string
	var stack []string
	var dfs func(n string)
	dfs = func(n string) {
		if len(cycles) >= limit {
			return
		}
		color[n] = grey
		stack = append(stack, n)
		for to := range g.Edges[n] {
			switch color[to] {
			case white:
				dfs(to)
			case grey:
				// extract cycle from stack
				idx := -1
				for i, s := range stack {
					if s == to {
						idx = i
						break
					}
				}
				if idx >= 0 {
					cyc := append(append([]string{}, stack[idx:]...), to)
					cycles = append(cycles, cyc)
				}
			}
			if len(cycles) >= limit {
				break
			}
		}
		stack = stack[:len(stack)-1]
		color[n] = black
	}
	for id := range g.Nodes {
		if color[id] == white {
			dfs(id)
		}
		if len(cycles) >= limit {
			break
		}
	}
	return cycles
}

// Build walks roots and parses every supported lockfile it finds.
func Build(ctx context.Context, roots []string) (*Graph, []string, error) {
	g := New()
	var warnings []string
	seen := map[string]struct{}{}
	addFile := func(path string) {
		path = filepath.Clean(path)
		if _, ok := seen[path]; ok {
			return
		}
		seen[path] = struct{}{}
		base := strings.ToLower(filepath.Base(path))
		data, err := os.ReadFile(path)
		if err != nil {
			warnings = append(warnings, path+": "+err.Error())
			return
		}
		if len(data) > 32<<20 {
			return
		}
		switch base {
		case "package-lock.json", "npm-shrinkwrap.json":
			parseNpmLock(g, data)
		case "cargo.lock":
			parseCargoLock(g, data)
		case "composer.lock":
			parseComposerLock(g, data)
		}
	}
	lockNames := map[string]struct{}{
		"package-lock.json": {}, "npm-shrinkwrap.json": {}, "cargo.lock": {}, "composer.lock": {},
	}
	for _, root := range roots {
		info, err := os.Stat(root)
		if err != nil {
			warnings = append(warnings, root+": "+err.Error())
			continue
		}
		if info.Mode().IsRegular() {
			if _, ok := lockNames[strings.ToLower(filepath.Base(root))]; ok {
				addFile(root)
			}
			continue
		}
		_, _ = walker.Walk(ctx, walker.Options{
			Root: root, IncludeHidden: true, RespectGitignore: false, MaxFileSize: 32 << 20,
		}, func(f walker.File) error {
			if _, ok := lockNames[strings.ToLower(filepath.Base(f.Path))]; ok {
				addFile(f.Path)
			}
			return nil
		})
	}
	return g, warnings, nil
}

type npmLock struct {
	Packages map[string]struct {
		Name         string            `json:"name"`
		Version      string            `json:"version"`
		Dependencies map[string]string `json:"dependencies"`
	} `json:"packages"`
}

func parseNpmLock(g *Graph, data []byte) {
	var lock npmLock
	if json.Unmarshal(data, &lock) != nil {
		return
	}
	// node id per lock key (skip root "" handled separately)
	keyNode := map[string]string{}
	for key, pkg := range lock.Packages {
		name := pkg.Name
		if name == "" {
			// derive from key: last node_modules segment
			rest := strings.TrimPrefix(key, "node_modules/")
			parts := strings.Split(rest, "/node_modules/")
			name = parts[len(parts)-1]
		}
		keyNode[key] = g.AddNode("npm", name, pkg.Version)
	}
	// edges: parent chain from nested paths
	for key, id := range keyNode {
		parts := strings.Split(key, "/node_modules/")
		if len(parts) < 2 {
			continue
		}
		// parent key = everything before the last /node_modules/
		parentKey := strings.Join(parts[:len(parts)-1], "/node_modules/")
		if parentID, ok := keyNode[parentKey]; ok {
			g.AddEdge(parentID, id)
		}
	}
	// root -> direct deps
	root := lock.Packages[""]
	if root.Name != "" || root.Version != "" {
		rootID := g.AddNode("npm", root.Name, root.Version)
		for dep := range root.Dependencies {
			target := keyNode["node_modules/"+dep]
			if target == "" {
				target = g.AddNode("npm", dep, "")
			}
			g.AddEdge(rootID, target)
		}
	}
}

var (
	reCargoName = regexp.MustCompile(`(?m)^name\s*=\s*"([^"]+)"`)
	reCargoVer  = regexp.MustCompile(`(?m)^version\s*=\s*"([^"]+)"`)
	reCargoDeps = regexp.MustCompile(`(?s)dependencies\s*=\s*\[(.*?)\]`)
)

func parseCargoLock(g *Graph, data []byte) {
	text := string(data)
	blocks := strings.Split(text, "[[package]]")
	// create nodes first so edges can resolve versions
	type cargoPkg struct {
		id   string
		name string
		ver  string
		deps []string
	}
	var pkgs []cargoPkg
	byNameVer := map[string]string{} // name@ver and name -> id (first wins)
	byName := map[string]string{}
	for _, block := range blocks[1:] {
		nm := reCargoName.FindStringSubmatch(block)
		if nm == nil {
			continue
		}
		ver := ""
		if vm := reCargoVer.FindStringSubmatch(block); vm != nil {
			ver = vm[1]
		}
		id := g.AddNode("crates.io", nm[1], ver)
		pkgs = append(pkgs, cargoPkg{id: id, name: nm[1], ver: ver})
		byNameVer[nm[1]+"@"+ver] = id
		if _, ok := byName[nm[1]]; !ok {
			byName[nm[1]] = id
		}
		// dependencies for this block
		if dm := reCargoDeps.FindStringSubmatch(block); dm != nil {
			for _, line := range strings.Split(dm[1], ",") {
				line = strings.TrimSpace(strings.Trim(strings.TrimSpace(line), `"`))
				fields := strings.Fields(line)
				if len(fields) > 0 {
					pkgs[len(pkgs)-1].deps = append(pkgs[len(pkgs)-1].deps, fields[0])
					_ = fields
				}
			}
		}
	}
	for _, p := range pkgs {
		for _, depName := range p.deps {
			if target, ok := byName[depName]; ok {
				g.AddEdge(p.id, target)
			}
		}
	}
	_ = byNameVer
}

type composerLockGraph struct {
	Packages []struct {
		Name    string            `json:"name"`
		Version string            `json:"version"`
		Require map[string]string `json:"require"`
	} `json:"packages"`
	PackagesDev []struct {
		Name    string            `json:"name"`
		Version string            `json:"version"`
		Require map[string]string `json:"require"`
	} `json:"packages-dev"`
}

func parseComposerLock(g *Graph, data []byte) {
	var lock composerLockGraph
	if json.Unmarshal(data, &lock) != nil {
		return
	}
	byName := map[string]string{}
	type entry struct {
		id      string
		require map[string]string
	}
	var entries []entry
	add := func(name, ver string, req map[string]string) {
		id := g.AddNode("Packagist", name, ver)
		byName[strings.ToLower(name)] = id
		entries = append(entries, entry{id, req})
	}
	for _, p := range lock.Packages {
		add(p.Name, p.Version, p.Require)
	}
	for _, p := range lock.PackagesDev {
		add(p.Name, p.Version, p.Require)
	}
	for _, e := range entries {
		for req := range e.require {
			if target, ok := byName[strings.ToLower(req)]; ok {
				g.AddEdge(e.id, target)
			}
		}
	}
}

// RenderDOT renders Graphviz DOT.
func (g *Graph) RenderDOT() string {
	var b strings.Builder
	b.WriteString("digraph pkgv {\n  rankdir=LR;\n  node [shape=box];\n")
	for _, n := range g.SortedNodes() {
		label := n.Name
		if n.Version != "" {
			label += "@" + n.Version
		}
		b.WriteString("  \"" + dotEscape(n.ID) + "\" [label=\"" + dotEscape(label) + "\"];\n")
	}
	for _, e := range g.SortedEdges() {
		b.WriteString("  \"" + dotEscape(e.From) + "\" -> \"" + dotEscape(e.To) + "\";\n")
	}
	b.WriteString("}\n")
	return b.String()
}

// RenderMermaid renders a Mermaid flowchart.
func (g *Graph) RenderMermaid() string {
	var b strings.Builder
	b.WriteString("graph TD\n")
	idOf := map[string]string{}
	for i, n := range g.SortedNodes() {
		safe := "n" + strconv.Itoa(i)
		idOf[n.ID] = safe
		label := n.Name
		if n.Version != "" {
			label += "@" + n.Version
		}
		b.WriteString("  " + safe + "[\"" + mermaidEscape(label) + "\"]\n")
	}
	for _, e := range g.SortedEdges() {
		if a, ok1 := idOf[e.From]; ok1 {
			if bb, ok2 := idOf[e.To]; ok2 {
				b.WriteString("  " + a + " --> " + bb + "\n")
			}
		}
	}
	return b.String()
}

// RenderJSON renders nodes+edges JSON.
func (g *Graph) RenderJSON() ([]byte, error) {
	payload := map[string]any{
		"nodes": g.SortedNodes(),
		"edges": g.SortedEdges(),
	}
	if payload["nodes"] == nil {
		payload["nodes"] = []*Node{}
	}
	if payload["edges"] == nil {
		payload["edges"] = []Edge{}
	}
	return json.MarshalIndent(payload, "", "  ")
}

func dotEscape(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	return strings.ReplaceAll(s, "\"", "\\\"")
}

func mermaidEscape(s string) string {
	return strings.ReplaceAll(s, "\"", "'")
}
