package profile

import "sort"

// Node is a node of the merged call tree. Under one parent, frames with the same Name/Kind/Role merge
// into one node.
type Node struct {
	Frame    Frame
	Total    uint64 // self plus all descendants
	Self     uint64 // weight of the samples whose leaf is this node
	Children []*Node

	index map[Frame]*Node
}

// BuildTree merges the samples into a tree under a virtual "all" root, children sorted by name,
// as flamegraph.pl lays them out (alphabetical, not chronological).
func BuildTree(p *Profile) *Node {
	root := &Node{Frame: Frame{Name: "all", Kind: KindProcess}}
	for _, s := range p.Samples {
		if s.Value == 0 {
			continue
		}
		n := root
		n.Total += s.Value
		for _, f := range s.Stack {
			n = n.child(f)
			n.Total += s.Value
		}
		n.Self += s.Value
	}
	root.finalize()
	return root
}

func (n *Node) child(f Frame) *Node {
	if n.index == nil {
		n.index = make(map[Frame]*Node)
	}
	c, ok := n.index[f]
	if !ok {
		c = &Node{Frame: f}
		n.index[f] = c
		n.Children = append(n.Children, c)
	}
	return c
}

func (n *Node) finalize() {
	n.index = nil
	sort.Slice(n.Children, func(i, j int) bool {
		a, b := n.Children[i].Frame, n.Children[j].Frame
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Role != b.Role {
			return a.Role < b.Role
		}
		return a.Kind < b.Kind
	})
	for _, c := range n.Children {
		c.finalize()
	}
}

// Depth returns the maximum depth of the tree (the root is 0).
func (n *Node) Depth() int {
	d := 0
	for _, c := range n.Children {
		if cd := c.Depth() + 1; cd > d {
			d = cd
		}
	}
	return d
}
