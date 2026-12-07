package profile

import (
	"compress/gzip"
	"io"
	"sort"
	"time"
)

// WritePprof writes the profile in pprof's profile.proto format (gzipped), which go tool pprof,
// Pyroscope, Grafana and others can open. The protobuf encoding is written by hand: only a few
// messages of profile.proto are needed, not worth a dependency.
//
// Each distinct frame (same name, kind and role) gets one Function and one Location, named as in
// folded files (kernel frames with _[k] and so on). The process / thread names at the root of the
// stacks are kept as frames, so the profile can be split by process.
// Sample types:
//
//	sample counts (oncpu etc.): samples/count; with a known frequency, also cpu/nanoseconds
//	                            (the pprof convention), plus period_type and period
//	durations:                  <type>/nanoseconds (e.g. offcpu/nanoseconds)
//	other units:                <type>/<unit> (e.g. pagefault/faults, probe/bytes)
func WritePprof(w io.Writer, p *Profile) error {
	e := newPprofEncoder()
	var out pbuf

	hz := p.Frequency()
	typ := p.Type
	if typ == "" {
		typ = "value"
	}
	switch {
	case p.Unit == UnitSamples:
		out.message(1, e.valueType("samples", "count"))
		if hz > 0 {
			out.message(1, e.valueType("cpu", "nanoseconds"))
		}
	case p.Unit == UnitNanoseconds:
		out.message(1, e.valueType(typ, "nanoseconds"))
	default:
		out.message(1, e.valueType(typ, string(p.Unit)))
	}

	// samples: identical stacks merged; location_id runs from the leaf to the root
	agg := map[string]*pprofSample{}
	var order []string
	for _, s := range p.Samples {
		if s.Value == 0 {
			continue
		}
		ids := make([]uint64, len(s.Stack))
		for i, f := range s.Stack {
			ids[len(s.Stack)-1-i] = e.location(f)
		}
		k := encodeStack(s.Stack)
		if a, ok := agg[k]; ok {
			a.value += s.Value
			continue
		}
		agg[k] = &pprofSample{ids: ids, value: s.Value}
		order = append(order, k)
	}
	sort.Strings(order)
	for _, k := range order {
		a := agg[k]
		var sm pbuf
		sm.packed(1, a.ids)
		vals := []uint64{a.value}
		if p.Unit == UnitSamples && hz > 0 {
			vals = append(vals, a.value*uint64(time.Second)/hz)
		}
		sm.packed(2, vals)
		out.message(2, sm)
	}

	for _, l := range e.locs {
		var lb, line pbuf
		line.uint(1, l.fn) // Line.function_id
		lb.uint(1, l.id)   // Location.id
		lb.message(4, line)
		out.message(4, lb)
	}
	for _, f := range e.funcs {
		var fb pbuf
		fb.uint(1, f.id)
		fb.uint(2, f.name)
		fb.uint(3, f.name) // system_name
		out.message(5, fb)
	}
	if d, err := time.ParseDuration(p.Meta["duration"]); err == nil {
		out.uint(10, uint64(d.Nanoseconds()))
	}
	if p.Unit == UnitSamples && hz > 0 {
		out.message(11, e.valueType("cpu", "nanoseconds"))
		out.uint(12, uint64(time.Second)/hz)
	}
	if t, ok := Types[p.Type]; ok {
		out.uint(13, e.str(t.Title)) // comment
	} else if title := p.Meta["title"]; title != "" {
		out.uint(13, e.str(title))
	}
	// string_table goes last: the fields before it only refer to indexes
	for _, s := range e.strings {
		out.bytes(6, []byte(s))
	}

	zw := gzip.NewWriter(w)
	if _, err := zw.Write(out.b); err != nil {
		return err
	}
	return zw.Close()
}

type pprofSample struct {
	ids   []uint64
	value uint64
}

type pprofLoc struct{ id, fn uint64 }
type pprofFunc struct{ id, name uint64 }

type pprofEncoder struct {
	strings []string
	strIdx  map[string]uint64
	locIdx  map[Frame]uint64
	locs    []pprofLoc
	funcs   []pprofFunc
}

func newPprofEncoder() *pprofEncoder {
	return &pprofEncoder{strings: []string{""}, strIdx: map[string]uint64{"": 0}, locIdx: map[Frame]uint64{}}
}

func (e *pprofEncoder) str(s string) uint64 {
	if i, ok := e.strIdx[s]; ok {
		return i
	}
	i := uint64(len(e.strings))
	e.strings = append(e.strings, s)
	e.strIdx[s] = i
	return i
}

func (e *pprofEncoder) valueType(typ, unit string) pbuf {
	var b pbuf
	b.uint(1, e.str(typ))
	b.uint(2, e.str(unit))
	return b
}

// location returns the Location id of a frame (from 1), creating its Function the first time.
func (e *pprofEncoder) location(f Frame) uint64 {
	if id, ok := e.locIdx[f]; ok {
		return id
	}
	id := uint64(len(e.locs) + 1)
	e.funcs = append(e.funcs, pprofFunc{id: id, name: e.str(encodeStack([]Frame{f}))})
	e.locs = append(e.locs, pprofLoc{id: id, fn: id})
	e.locIdx[f] = id
	return id
}

// pbuf is a protobuf-encoded message.
type pbuf struct{ b []byte }

func (p *pbuf) varint(v uint64) {
	for v >= 0x80 {
		p.b = append(p.b, byte(v)|0x80)
		v >>= 7
	}
	p.b = append(p.b, byte(v))
}

func (p *pbuf) tag(field, wire int) { p.varint(uint64(field)<<3 | uint64(wire)) }

// uint writes a varint field (int64 / uint64 are both encoded this way; 0 is omitted, as in proto3).
func (p *pbuf) uint(field int, v uint64) {
	if v == 0 {
		return
	}
	p.tag(field, 0)
	p.varint(v)
}

func (p *pbuf) bytes(field int, b []byte) {
	p.tag(field, 2)
	p.varint(uint64(len(b)))
	p.b = append(p.b, b...)
}

func (p *pbuf) message(field int, m pbuf) { p.bytes(field, m.b) }

func (p *pbuf) packed(field int, vs []uint64) {
	var q pbuf
	for _, v := range vs {
		q.varint(v)
	}
	p.bytes(field, q.b)
}
