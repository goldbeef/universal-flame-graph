package render

import (
	"fmt"
	"hash/fnv"

	"ufg/internal/profile"
)

// Colors come from a hash of the frame name, mapped into the palette's range: a function keeps its color
// across runs and graphs, which makes comparing them easier.
//
// Palettes (see DESIGN.md §5.4):
//
//	hot     on-cpu     user red→yellow, kernel orange, JIT green
//	io      off-cpu    blue
//	wakeup  wakeup     aqua
//	offwake off-wake   blue for the subject, aqua for the waker
//	mem     pagefault  green

// Palettes lists the palette names.
var Palettes = []string{"hot", "io", "wakeup", "offwake", "mem"}

// ValidPalette reports whether name is a known palette.
func ValidPalette(name string) bool {
	for _, p := range Palettes {
		if p == name {
			return true
		}
	}
	return false
}

// hash3 maps a name to three pseudo-random numbers in [0,1).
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

// Color returns the fill color of a frame in the given palette.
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
