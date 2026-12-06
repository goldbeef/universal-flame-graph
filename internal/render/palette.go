package render

import (
	"fmt"
	"hash/fnv"

	"ufg/internal/profile"
)

// 颜色由「帧名哈希 → 色系内偏移」决定：同一函数在多次运行、多张图中颜色一致，便于对比。
//
// 色系（见 DESIGN.md §5.4）：
//
//	hot     on-cpu     用户态红→黄，内核橙，JIT 绿
//	io      off-cpu    蓝
//	wakeup  wakeup     青
//	offwake off-wake   主体蓝、唤醒者青
//	mem     pagefault  绿

// Palettes 列出可用的配色名。
var Palettes = []string{"hot", "io", "wakeup", "offwake", "mem"}

// ValidPalette 报告 name 是否为已知配色。
func ValidPalette(name string) bool {
	for _, p := range Palettes {
		if p == name {
			return true
		}
	}
	return false
}

// hash3 把名字映射为 [0,1) 区间内的三个伪随机数。
func hash3(name string) (a, b, c float64) {
	h := fnv.New64a()
	h.Write([]byte(name))
	v := h.Sum64()
	const mask = 1<<21 - 1
	a = float64(v&mask) / mask
	b = float64((v>>21)&mask) / mask
	c = float64((v>>42)&mask) / mask
	return
}

func rgb(r, g, b float64) string {
	return fmt.Sprintf("rgb(%d,%d,%d)", int(r), int(g), int(b))
}

// Color 返回帧在指定配色下的填充色。
func Color(palette string, f profile.Frame) string {
	a, b, c := hash3(f.Name)
	switch f.Kind {
	case profile.KindProcess:
		return rgb(185+30*a, 185+30*a, 185+30*a)
	case profile.KindSeparator:
		return "rgb(150,150,150)"
	case profile.KindUnknown:
		return rgb(215+20*a, 215+20*a, 215+20*a)
	}

	if palette == "offwake" {
		if f.Role == profile.RoleWaker {
			palette = "wakeup"
		} else {
			palette = "io"
		}
	}
	kernel := f.Kind == profile.KindKernel

	switch palette {
	case "io":
		if kernel {
			return rgb(60+40*a, 100+50*a, 200+55*b)
		}
		return rgb(90+60*a, 120+60*a, 210+45*b)
	case "wakeup":
		if kernel {
			return rgb(40+40*a, 170+50*b, 180+50*b)
		}
		return rgb(60+60*a, 200+55*b, 200+55*b)
	case "mem":
		if kernel {
			return rgb(60+40*a, 160+50*b, 60+40*a)
		}
		return rgb(80+60*a, 190+60*b, 80+50*a)
	default: // hot
		switch {
		case kernel:
			return rgb(230+25*c, 110+60*a, 20*b)
		case f.Kind == profile.KindJIT:
			return rgb(50+60*a, 200+55*b, 50+60*a)
		default:
			return rgb(205+50*c, 230*a, 55*b)
		}
	}
}
