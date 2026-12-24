package check

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// frame is 8 bytes: a 2-byte flow key, 2 bytes the device rewrites, 4 bytes of payload.
func frame(key byte, rewritten string) []byte {
	return append([]byte{0, key}, append([]byte(rewritten), 1, 2, 3, 4)...)
}

func frames(n int, f []byte) [][]byte {
	out := make([][]byte, n)
	for i := range out {
		out[i] = f
	}
	return out
}

const twoFlows = `{
  "key": {"offset": 0, "length": 2},
  "flows": [
    {"name": "a", "key": "0001", "at": ["x"], "count": 3,
     "bytes": [{"name": "tag", "offset": 2, "hex": "58 58"}]},
    {"name": "b", "key": "0002", "at": ["y"], "count": 3,
     "bytes": [{"name": "tag", "offset": 6, "from": "end", "hex": "5959"}]}
  ]
}`

func check(t *testing.T, expectation string, captures ...Capture) *ArrivalReport {
	t.Helper()
	e, err := ParseExpectation([]byte(expectation))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := CheckArrival(e, captures)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestCheckArrival(t *testing.T) {
	a, b := frame(1, "XX"), frame(2, "YY")
	for _, tc := range []struct {
		name                  string
		x, y                  [][]byte
		total, counts, arrive string
	}{
		{"clean", frames(3, a), frames(3, b), ResultOK, ResultOK, ResultOK},
		// The destinations are exchanged: every count still matches.
		{"swapped", frames(3, b), frames(3, a), ResultOK, ResultOK, ResultFail},
		// The right place, but the device wrote something else.
		{"wrong bytes", frames(3, frame(1, "ZZ")), frames(3, b), ResultOK, ResultOK, ResultFail},
		// One flow lost a frame and the other gained one.
		{"shifted counts", frames(2, a), append(frames(3, b), b), ResultOK, ResultFail, ResultOK},
		{"lost", frames(3, a), frames(2, b), ResultFail, ResultFail, ResultOK},
	} {
		rep := check(t, twoFlows, Capture{"x", tc.x}, Capture{"y", tc.y})
		if rep.Total.Result != tc.total || rep.FlowCounts.Result != tc.counts || rep.Arrival.Result != tc.arrive {
			t.Errorf("%s: total=%s flow_counts=%s arrival=%s, want %s %s %s\n%s", tc.name,
				rep.Total.Result, rep.FlowCounts.Result, rep.Arrival.Result, tc.total, tc.counts, tc.arrive, rep.Text())
		}
		if want := result(tc.name == "clean"); rep.Result != want {
			t.Errorf("%s: result %s, want %s", tc.name, rep.Result, want)
		}
	}

	rep := check(t, twoFlows, Capture{"x", frames(3, b)}, Capture{"y", frames(3, a)})
	if rep.Arrival.WrongPlace != 2 || rep.Flows[0].Misplaced != 3 || rep.Flows[0].Arrived["y"] != 3 {
		t.Errorf("swapped: %+v", rep)
	}
	if text := rep.Text(); !strings.Contains(text, "a: 3 frames (expected 3) at [y=3], expected at [x]") {
		t.Errorf("swapped: %s", text)
	}

	rep = check(t, twoFlows, Capture{"x", frames(3, frame(1, "ZZ"))}, Capture{"y", frames(3, b)})
	if bf := rep.Flows[0].ByteFailures; len(bf) != 1 || bf[0] != (ByteFailure{Name: "tag", Frames: 3, Want: "5858", Got: "5a5a"}) {
		t.Errorf("wrong bytes: %+v", bf)
	}

	// Frames of no flow are counted apart, and a short frame fails its bytes.
	rep = check(t, twoFlows, Capture{"x", append(frames(3, a), frame(9, "XX"), []byte{0})}, Capture{"y", append(frames(2, b), []byte{0, 2, 'Y'})})
	if rep.UnknownFrames["x"] != 2 || rep.Total.Got != 6 || rep.Flows[1].ByteFailures[0].Got != "" {
		t.Errorf("unknown and short frames: %+v", rep)
	}
}

func TestCheckArrivalWithoutCounts(t *testing.T) {
	const e = `{"key": {"offset": 0, "length": 2}, "flows": [
		{"name": "a", "key": "0001", "at": ["x", "y"]}, {"name": "b", "key": "0002", "at": ["y"]}]}`
	rep := check(t, e, Capture{"x", frames(5, frame(1, "XX"))}, Capture{"y", frames(1, frame(2, "YY"))})
	if rep.Result != ResultOK || rep.Total.Result != ResultSkipped {
		t.Errorf("any count, either place: %s", rep.Text())
	}
	rep = check(t, e, Capture{"x", frames(5, frame(1, "XX"))}, Capture{"y", nil})
	if rep.Result != ResultFail || rep.FlowCounts.Mismatched != 1 {
		t.Errorf("a flow that never arrived: %s", rep.Text())
	}
}

func TestCheckArrivalCommonBytes(t *testing.T) {
	const e = `{"key": {"offset": 0, "length": 2},
		"bytes": [{"name": "payload", "offset": 4, "from": "end", "hex": "01020304"}],
		"flows": [{"name": "a", "key": "0001", "at": ["x"], "bytes": [{"name": "tag", "offset": 2, "hex": "5858"}]},
			{"name": "b", "key": "0002", "at": ["x"]}]}`
	rep := check(t, e, Capture{"x", [][]byte{frame(1, "XX"), frame(2, "YY")}})
	if rep.Result != ResultOK {
		t.Errorf("intended: %s", rep.Text())
	}
	broken := append(frame(2, "YY")[:7:7], 9)
	rep = check(t, e, Capture{"x", [][]byte{frame(1, "ZZ"), broken}})
	a, b := rep.Flows[0].ByteFailures, rep.Flows[1].ByteFailures
	if len(a) != 1 || a[0].Name != "tag" || len(b) != 1 || b[0].Name != "payload" || b[0].Got != "01020309" {
		t.Errorf("common and own bytes: %+v %+v", a, b)
	}
}

func TestParseExpectationErrors(t *testing.T) {
	for name, s := range map[string]string{
		"unknown field": `{"key": {"offset": 0, "length": 2}, "flows": [{"name": "a", "key": "0001", "at": ["x"], "port": 1}]}`,
		"key length":    `{"key": {"offset": 0, "length": 2}, "flows": [{"name": "a", "key": "01", "at": ["x"]}]}`,
		"same key":      `{"key": {"offset": 0, "length": 1}, "flows": [{"name": "a", "key": "01", "at": ["x"]}, {"name": "b", "key": "01", "at": ["x"]}]}`,
		"no place":      `{"key": {"offset": 0, "length": 1}, "flows": [{"name": "a", "key": "01"}]}`,
		"from":          `{"key": {"offset": 0, "length": 1, "from": "tail"}, "flows": [{"name": "a", "key": "01", "at": ["x"]}]}`,
		"end offset 0":  `{"key": {"offset": 0, "length": 1, "from": "end"}, "flows": [{"name": "a", "key": "01", "at": ["x"]}]}`,
		"bad common":    `{"key": {"offset": 0, "length": 1}, "bytes": [{"name": "t", "offset": 1, "hex": ""}], "flows": [{"name": "a", "key": "01", "at": ["x"]}]}`,
		"bad hex":       `{"key": {"offset": 0, "length": 1}, "flows": [{"name": "a", "key": "01", "at": ["x"], "bytes": [{"name": "t", "offset": 1, "hex": "zz"}]}]}`,
		"no flows":      `{"key": {"offset": 0, "length": 1}, "flows": []}`,
	} {
		if _, err := ParseExpectation([]byte(s)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	e, err := ParseExpectation([]byte(`{"key": {"offset": 0, "length": 1}, "flows": [{"name": "a", "key": "01", "at": ["x"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CheckArrival(e, []Capture{{Name: "y"}}); err == nil {
		t.Error("a flow may arrive at a capture that was not given")
	}
	if _, err := CheckArrival(e, []Capture{{Name: "x"}, {Name: "x"}}); err == nil {
		t.Error("two captures have the same name")
	}
}

func TestReadCapture(t *testing.T) {
	dir := t.TempDir()
	data := frame(1, "XX")
	write := func(name string, ng bool, caplen int) string {
		path := filepath.Join(dir, name)
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		ci := gopacket.CaptureInfo{Timestamp: time.Unix(1, 0), CaptureLength: caplen, Length: len(data)}
		if ng {
			w, err := pcapgo.NewNgWriter(f, layers.LinkTypeEthernet)
			if err != nil {
				t.Fatal(err)
			}
			if err := w.WritePacket(ci, data[:caplen]); err != nil {
				t.Fatal(err)
			}
			if err := w.Flush(); err != nil {
				t.Fatal(err)
			}
		} else {
			w := pcapgo.NewWriter(f)
			if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
				t.Fatal(err)
			}
			if err := w.WritePacket(ci, data[:caplen]); err != nil {
				t.Fatal(err)
			}
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, ng := range []bool{false, true} {
		c, err := ReadCapture("x", write("whole", ng, len(data)))
		if err != nil || c.Name != "x" || len(c.Frames) != 1 || string(c.Frames[0]) != string(data) {
			t.Errorf("pcapng=%v: %+v, %v", ng, c, err)
		}
		if _, err := ReadCapture("x", write("cut", ng, 4)); err == nil || !strings.Contains(err.Error(), "cut to 4") {
			t.Errorf("pcapng=%v: a cut frame was accepted: %v", ng, err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "text"), []byte("not a capture, just text\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCapture("x", filepath.Join(dir, "text")); err == nil {
		t.Error("a text file was accepted")
	}
}
