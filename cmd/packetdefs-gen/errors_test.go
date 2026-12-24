package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/cilium/ebpf/btf"
)

func TestManifestErrors(t *testing.T) {
	valid := func() map[string]any {
		var v map[string]any
		raw, err := json.Marshal(fixtureManifest())
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	typ := func(v map[string]any) map[string]any { return v["types"].([]any)[0].(map[string]any) }
	fields := func(v map[string]any) []any { return typ(v)["fields"].([]any) }
	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
		want   string
	}{
		{"package keyword", func(v map[string]any) { v["package"] = "_" }, "incomplete manifest"},
		{"package invalid", func(v map[string]any) { v["package"] = "1x" }, "incomplete manifest"},
		{"no header", func(v map[string]any) { v["header"] = "" }, "incomplete manifest"},
		{"no output", func(v map[string]any) { v["output"] = "" }, "incomplete manifest"},
		{"no types", func(v map[string]any) { v["types"] = []any{} }, "incomplete manifest"},
		{"bad C type", func(v map[string]any) { typ(v)["c"] = "9hdr" }, `invalid C type "9hdr"`},
		{"empty C type", func(v map[string]any) { typ(v)["c"] = "" }, `invalid C type ""`},
		{"kind", func(v map[string]any) { typ(v)["kind"] = "" }, "hdr: explicit wire/internal kind required"},
		{"wire endian", func(v map[string]any) { typ(v)["endian"] = "middle" }, "hdr: invalid endian policy"},
		{"internal endian", func(v map[string]any) { typ(v)["kind"] = "internal" }, "hdr: invalid endian policy"},
		{"type name", func(v map[string]any) { typ(v)["go"] = "header" }, `invalid or duplicate Go name "header"`},
		{"type size clash", func(v map[string]any) { v["constants"].([]any)[0].(map[string]any)["go"] = "HeaderAlign" }, `invalid or duplicate Go name "HeaderAlign"`},
		{"bad C field", func(v map[string]any) { fields(v)[1].(map[string]any)["c"] = "b-" }, "hdr.b-: invalid or duplicate field"},
		{"duplicate C field", func(v map[string]any) { fields(v)[1].(map[string]any)["c"] = "a" }, "hdr.a: invalid or duplicate field"},
		{"duplicate Go field", func(v map[string]any) { fields(v)[1].(map[string]any)["go"] = "A" }, "hdr.b: invalid or duplicate field"},
		{"unexported field", func(v map[string]any) { fields(v)[1].(map[string]any)["go"] = "b" }, "hdr.b: invalid or duplicate field"},
		{"reserved field", func(v map[string]any) { fields(v)[2].(map[string]any)["go"] = "UnmarshalFrom" }, "hdr.c: invalid or duplicate field"},
		{"type field clash", func(v map[string]any) {
			v["types"] = append(v["types"].([]any), map[string]any{"c": "hdr2", "go": "HeaderB", "kind": "internal", "fields": []any{}})
		}, `invalid or duplicate Go name "HeaderBSize"`},
		{"bad C constant", func(v map[string]any) { v["constants"].([]any)[0].(map[string]any)["c"] = "1+1" }, `invalid C constant "1+1"`},
		{"constant name", func(v map[string]any) { v["constants"].([]any)[0].(map[string]any)["go"] = "HeaderCSize" }, `invalid or duplicate Go name "HeaderCSize"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := valid()
			tc.mutate(v)
			raw, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := readManifest(raw); err == nil || err.Error() != tc.want {
				t.Fatalf("got %v, want %s", err, tc.want)
			}
		})
	}
	raw, err := json.Marshal(valid())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readManifest(append(raw, []byte(" {}")...)); err == nil || err.Error() != "manifest has trailing data" {
		t.Fatalf("trailing data: %v", err)
	}
	if _, err := readManifest(bytes.Replace(raw, []byte(`"package"`), []byte(`"pkg"`), 1)); err == nil || !strings.Contains(err.Error(), `unknown field "pkg"`) {
		t.Fatalf("unknown field: %v", err)
	}
	m, err := readManifest(raw)
	if err != nil || !reflect.DeepEqual(m, fixtureManifest()) {
		t.Fatalf("valid manifest: %v %+v", err, m)
	}
}

var (
	u8  = &btf.Int{Name: "unsigned char", Size: 1, Encoding: btf.Unsigned}
	u16 = &btf.Int{Name: "unsigned short", Size: 2, Encoding: btf.Unsigned}
	u32 = &btf.Int{Name: "unsigned int", Size: 4, Encoding: btf.Unsigned}
	s16 = &btf.Int{Name: "short", Size: 2, Encoding: btf.Signed}
)

func bridge(values ...btf.EnumValue) *btf.Enum {
	return &btf.Enum{Name: "xd_constants", Size: 4, Values: values}
}
func hdr(size uint32, members ...btf.Member) *btf.Struct {
	return &btf.Struct{Name: "hdr", Size: size, Members: members}
}
func loadTypes(t *testing.T, types ...btf.Type) *btf.Spec {
	t.Helper()
	b, err := btf.NewBuilder(types)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := b.Marshal(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := btf.LoadSpecFromReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

func TestExtractErrors(t *testing.T) {
	consts := []btf.EnumValue{{Name: "xd_c0", Value: 1}, {Name: "xd_a0", Value: 1}}
	abc := []btf.Member{{Name: "a", Type: u8}, {Name: "b", Type: u8, Offset: 8}, {Name: "c", Type: u8, Offset: 16}}
	with := func(i int, m btf.Member) []btf.Member {
		out := append([]btf.Member(nil), abc...)
		out[i] = m
		return out
	}
	for _, tc := range []struct {
		name  string
		types []btf.Type
		want  string
	}{
		{"enum width", []btf.Type{&btf.Enum{Name: "xd_constants", Size: 8, Values: consts}, hdr(3, abc...)}, "bridge enum width 8"},
		{"missing constant", []btf.Type{bridge(consts[1]), hdr(3, abc...)}, "missing constant VALUE"},
		{"missing alignment", []btf.Type{bridge(consts[0]), hdr(3, abc...)}, "hdr: missing alignment"},
		{"zero alignment", []btf.Type{bridge(consts[0], btf.EnumValue{Name: "xd_a0"}), hdr(3, abc...)}, "hdr: missing alignment"},
		{"field count", []btf.Type{bridge(consts...), hdr(2, abc[:2]...)}, "hdr: manifest must name all 2 fields"},
		{"field order", []btf.Type{bridge(consts...), hdr(3, abc[0], abc[2], abc[1])}, "hdr.c: field order/name differs from manifest"},
		{"anonymous field", []btf.Type{bridge(consts...), hdr(3, with(1, btf.Member{Type: u8, Offset: 8})...)}, "hdr.: field order/name differs from manifest"},
		{"bitfield", []btf.Type{bridge(consts...), hdr(3, with(1, btf.Member{Name: "b", Type: u8, Offset: 8, BitfieldSize: 3})...)}, "hdr.b: bitfield unsupported"},
		{"unaligned", []btf.Type{bridge(consts...), hdr(3, with(1, btf.Member{Name: "b", Type: u8, Offset: 9})...)}, "hdr.b: bitfield unsupported"},
		{"flexible", []btf.Type{bridge(consts...), hdr(2, with(2, btf.Member{Name: "c", Type: &btf.Array{Index: u32, Type: u8}, Offset: 16})...)}, "hdr.c: flexible array unsupported"},
		{"pointer", []btf.Type{bridge(consts...), hdr(3, with(1, btf.Member{Name: "b", Type: &btf.Pointer{Target: u8}, Offset: 8})...)}, "hdr.b: unsupported type *btf.Pointer"},
		{"size_t", []btf.Type{bridge(consts...), hdr(3, with(1, btf.Member{Name: "b", Type: &btf.Typedef{Name: "size_t", Type: u8}, Offset: 8})...)}, "hdr.b: ABI-dependent typedef size_t"},
		{"long", []btf.Type{bridge(consts...), hdr(3, with(1, btf.Member{Name: "b", Type: &btf.Int{Name: "long", Size: 8, Encoding: btf.Signed}, Offset: 8})...)}, "hdr.b: ABI-dependent integer long"},
		{"width", []btf.Type{bridge(consts...), hdr(3, with(1, btf.Member{Name: "b", Type: &btf.Int{Name: "__int128", Size: 16, Encoding: btf.Signed}, Offset: 8})...)}, "hdr.b: unsupported integer width 16"},
		{"encoding", []btf.Type{bridge(consts...), hdr(3, with(1, btf.Member{Name: "b", Type: &btf.Int{Name: "_Bool", Size: 1, Encoding: btf.Bool}, Offset: 8})...)}, "hdr.b: unsupported integer encoding bool"},
		{"too large", []btf.Type{bridge(consts...), hdr(3, with(2, btf.Member{Name: "c", Type: u32, Offset: 16})...)}, "hdr.c: invalid bounds"},
		{"past end", []btf.Type{bridge(consts...), hdr(3, with(2, btf.Member{Name: "c", Type: u8, Offset: 24})...)}, "hdr.c: invalid bounds"},
		{"overlap", []btf.Type{bridge(consts...), hdr(3, with(2, btf.Member{Name: "c", Type: u8, Offset: 8})...)}, "hdr.c: invalid bounds"},
		{"padding", []btf.Type{bridge(consts...), hdr(4, with(2, btf.Member{Name: "c", Type: u8, Offset: 24})...)}, "hdr.c: implicit wire padding"},
		{"tail padding", []btf.Type{bridge(consts...), hdr(4, abc...)}, "hdr: implicit wire tail padding"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := extract(loadTypes(t, tc.types...), fixtureManifest()); err == nil || err.Error() != tc.want {
				t.Fatalf("got %v, want %s", err, tc.want)
			}
		})
	}
	if _, err := extract(loadTypes(t, hdr(3, abc...)), fixtureManifest()); err == nil || !errors.Is(err, btf.ErrNotFound) || !strings.HasPrefix(err.Error(), "constant retention: ") {
		t.Fatalf("constant retention: %v", err)
	}
	if _, err := extract(loadTypes(t, bridge(consts...)), fixtureManifest()); err == nil || !errors.Is(err, btf.ErrNotFound) || !strings.HasPrefix(err.Error(), "hdr retention: ") {
		t.Fatalf("hdr retention: %v", err)
	}
}

func TestExtractSchema(t *testing.T) {
	spec := loadTypes(t,
		bridge(btf.EnumValue{Name: "xd_c0", Value: 0xffffffff}, btf.EnumValue{Name: "xd_a0", Value: 2}),
		hdr(8,
			btf.Member{Name: "a", Type: &btf.Const{Type: u8}},
			btf.Member{Name: "b", Type: &btf.Typedef{Name: "u16", Type: &btf.Volatile{Type: u16}}, Offset: 16},
			btf.Member{Name: "c", Type: &btf.Array{Index: u32, Type: s16, Nelems: 2}, Offset: 32},
		))
	want := schema{
		Records: []record{{C: "hdr", Go: "Header", Kind: "internal", Size: 8, Align: 2, Fields: []field{
			{C: "a", Go: "A", Offset: 0, Size: 1, Width: 1},
			{C: "b", Go: "B", Offset: 2, Size: 2, Width: 2},
			{C: "c", Go: "C", Offset: 4, Size: 4, Width: 2, Count: 2, Signed: true},
		}}},
		Constants: []constant{{Name: "Value", Value: -1}},
	}
	m := fixtureManifest()
	m.Types[0].Kind, m.Types[0].Endian = "internal", ""
	got, err := extract(spec, m)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v %v, want %+v", got, err, want)
	}
	m.Types[0].Kind, m.Types[0].Endian = "wire", "big"
	if _, err := extract(spec, m); err == nil || err.Error() != "hdr.b: implicit wire padding" {
		t.Fatalf("wire padding: %v", err)
	}
}

func TestEmitImports(t *testing.T) {
	m := manifest{Package: "fixture"}
	bytesOnly := record{C: "hdr", Go: "Header", Kind: "wire", Endian: "big", Size: 2, Align: 1, Fields: []field{
		{C: "a", Go: "A", Size: 1, Width: 1},
		{C: "b", Go: "B", Offset: 1, Size: 1, Width: 1, Signed: true},
	}}
	internal := record{C: "key", Go: "Key", Kind: "internal", Size: 8, Align: 4, Fields: []field{
		{C: "x", Go: "X", Size: 4, Width: 4},
		{C: "y", Go: "Y", Offset: 4, Size: 4, Width: 2, Count: 2},
	}}
	for _, tc := range []struct {
		name          string
		records       []record
		want, without []string
	}{
		{"internal only", []record{internal}, []string{"type Key struct", "KeyYOffset = 4", "Y [2]uint16"}, []string{"import", "func"}},
		{"single bytes", []record{bytesOnly, internal}, []string{`"fmt"`, "buf[1] = byte(v.B)", "v.B = int8(buf[1])"}, []string{"encoding/binary", "func (v Key)"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := emit(schema{Records: tc.records, Constants: []constant{{"Value", -3}}}, m)
			if err != nil {
				t.Fatal(err)
			}
			all := string(out["types_gen.go"]) + string(out["codec_gen.go"])
			if !strings.Contains(all, "const Value = -3") {
				t.Fatalf("constant missing:\n%s", all)
			}
			for _, s := range tc.want {
				if !strings.Contains(all, s) {
					t.Fatalf("missing %q:\n%s", s, all)
				}
			}
			for _, s := range tc.without {
				if strings.Contains(string(out["codec_gen.go"]), s) {
					t.Fatalf("unexpected %q:\n%s", s, out["codec_gen.go"])
				}
			}
		})
	}
	if _, err := emit(schema{Records: []record{{Go: "1Bad", Kind: "internal"}}}, m); err == nil || !strings.HasPrefix(err.Error(), "format types_gen.go: ") {
		t.Fatalf("format error: %v", err)
	}
}
