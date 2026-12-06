package profile

import "sort"

// Node 是合并后的调用树节点。同一父节点下，Name/Kind/Role 均相同的帧合并为一个节点。
type Node struct {
	Frame    Frame
	Total    uint64 // 自身 + 所有子孙
	Self     uint64 // 以本节点为叶子的样本权重
	Children []*Node

	index map[Frame]*Node
}

// BuildTree 把样本合并为一棵以虚拟 "all" 节点为根的树，子节点按名称排序，
// 与 flamegraph.pl 的布局一致（字母序而非时间序）。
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

// Depth 返回树的最大深度（根为 0）。
func (n *Node) Depth() int {
	d := 0
	for _, c := range n.Children {
		if cd := c.Depth() + 1; cd > d {
			d = cd
		}
	}
	return d
}
