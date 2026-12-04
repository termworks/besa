package cmd

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/termworks/besa/src/pkg/ui"
)

type treeEntry struct {
	Path   string
	Suffix string
}

type treeNode struct {
	name     string
	suffix   string
	isLeaf   bool
	children map[string]*treeNode
}

func newTreeNode(name string) *treeNode {
	return &treeNode{
		name:     name,
		children: map[string]*treeNode{},
	}
}

func (n *treeNode) insert(segments []string, suffix string) {
	if len(segments) == 0 {
		n.isLeaf = true
		n.suffix = suffix
		return
	}
	seg := segments[0]
	child, ok := n.children[seg]
	if !ok {
		child = newTreeNode(seg)
		n.children[seg] = child
	}
	child.insert(segments[1:], suffix)
}

func writeTree(w io.Writer, entries []treeEntry) {
	root := newTreeNode("")
	for _, e := range entries {
		clean := strings.Trim(e.Path, "/")
		if clean == "" {
			continue
		}
		root.insert(strings.Split(clean, "/"), e.Suffix)
	}
	writeTreeChildren(w, root, "")
}

type renderedChild struct {
	label  string
	suffix string
	node   *treeNode
	isDir  bool
}

func writeTreeChildren(w io.Writer, parent *treeNode, prefix string) {
	names := make([]string, 0, len(parent.children))
	for name := range parent.children {
		names = append(names, name)
	}
	sort.Strings(names)

	var items []renderedChild
	for _, name := range names {
		child := parent.children[name]
		if child.isLeaf {
			items = append(items, renderedChild{
				label:  ui.SanitizeTerminalText(child.name),
				suffix: ui.SanitizeTerminalText(child.suffix),
				node:   child,
				isDir:  false,
			})
		}
		if len(child.children) > 0 {
			items = append(items, renderedChild{
				label: ui.SanitizeTerminalText(child.name) + "/",
				node:  child,
				isDir: true,
			})
		}
	}

	for i, item := range items {
		last := i == len(items)-1
		connector := "├── "
		nextPrefix := prefix + "│   "
		if last {
			connector = "└── "
			nextPrefix = prefix + "    "
		}
		if item.suffix != "" {
			fmt.Fprintf(w, "%s%s%s %s\n", prefix, connector, item.label, item.suffix)
		} else {
			fmt.Fprintf(w, "%s%s%s\n", prefix, connector, item.label)
		}
		if item.isDir {
			writeTreeChildren(w, item.node, nextPrefix)
		}
	}
}
