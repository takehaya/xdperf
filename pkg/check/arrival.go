package check

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcapgo"
)

// Position is a byte offset in a received frame. From "start" (the default)
// counts from the first byte. From "end" counts back from the end: offset 12
// is the 12th byte from the end. Use it for fields behind a header whose
// length the device under test changes.
type Position struct {
	Offset int    `json:"offset"`
	From   string `json:"from,omitempty"`
}

func (p Position) validate() error {
	if p.From != "" && p.From != "start" && p.From != "end" {
		return fmt.Errorf(`from must be "start" or "end", got %q`, p.From)
	}
	if p.Offset < 0 || (p.From == "end" && p.Offset == 0) {
		return fmt.Errorf("offset %d is outside the frame", p.Offset)
	}
	return nil
}

// slice returns n bytes of frame at p, or nil when the frame is too short.
func (p Position) slice(frame []byte, n int) []byte {
	at := p.Offset
	if p.From == "end" {
		at = len(frame) - p.Offset
	}
	if at < 0 || at+n > len(frame) {
		return nil
	}
	return frame[at : at+n]
}

// KeySpec says where a frame carries the bytes that identify its flow. The
// device under test must not rewrite them.
type KeySpec struct {
	Position
	Length int `json:"length"`
}

// ByteCheck says which bytes a frame of a flow must carry at a position.
type ByteCheck struct {
	Name string `json:"name"`
	Position
	Hex string `json:"hex"`

	want []byte
}

// ExpectedFlow is one flow of an Expectation.
type ExpectedFlow struct {
	Name  string      `json:"name"`
	Key   string      `json:"key"`             // hex, KeySpec.Length bytes
	At    []string    `json:"at"`              // names of the captures it may arrive at
	Count *uint64     `json:"count,omitempty"` // frames expected; omitted means at least one
	Bytes []ByteCheck `json:"bytes,omitempty"`
}

// Expectation says, for every flow, where its frames may arrive and what they
// must look like. Write it from the specification and the intended routing,
// not from the code that generates or forwards the traffic.
type Expectation struct {
	Key   KeySpec        `json:"key"`
	Bytes []ByteCheck    `json:"bytes,omitempty"` // for the frames of every flow
	Flows []ExpectedFlow `json:"flows"`
}

// unhex decodes hex that may contain spaces, to keep long values readable.
func unhex(s string) ([]byte, error) {
	return hex.DecodeString(strings.Join(strings.Fields(s), ""))
}

// ParseExpectation reads and validates an Expectation.
func ParseExpectation(data []byte) (*Expectation, error) {
	var e Expectation
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return nil, err
	}
	if err := e.Key.validate(); err != nil {
		return nil, fmt.Errorf("key: %w", err)
	}
	if e.Key.Length <= 0 {
		return nil, fmt.Errorf("key: length %d must be positive", e.Key.Length)
	}
	if len(e.Flows) == 0 {
		return nil, errors.New("no flows")
	}
	names, keys := map[string]bool{}, map[string]bool{}
	for i := range e.Flows {
		f := &e.Flows[i]
		if f.Name == "" {
			return nil, fmt.Errorf("flow %d has no name", i)
		}
		key, err := unhex(f.Key)
		if err != nil || len(key) != e.Key.Length {
			return nil, fmt.Errorf("flow %s: key %q is not %d bytes of hex", f.Name, f.Key, e.Key.Length)
		}
		f.Key = hex.EncodeToString(key)
		if names[f.Name] || keys[f.Key] {
			return nil, fmt.Errorf("flow %s: name or key is used twice", f.Name)
		}
		names[f.Name], keys[f.Key] = true, true
		if len(f.At) == 0 {
			return nil, fmt.Errorf("flow %s: at names no capture", f.Name)
		}
		// Every flow checks the common bytes first, then its own.
		f.Bytes = append(slices.Clone(e.Bytes), f.Bytes...)
		for j := range f.Bytes {
			b := &f.Bytes[j]
			if err := b.validate(); err != nil {
				return nil, fmt.Errorf("flow %s, bytes %q: %w", f.Name, b.Name, err)
			}
			if b.want, err = unhex(b.Hex); err != nil || len(b.want) == 0 {
				return nil, fmt.Errorf("flow %s, bytes %q: %q is not hex", f.Name, b.Name, b.Hex)
			}
		}
	}
	return &e, nil
}

// Capture is the frames that one receiving port saw.
type Capture struct {
	Name   string
	Frames [][]byte
}

// ReadCapture reads every frame of a pcap or pcapng file. Offsets count from
// the first captured byte, so all captures must have the same link type.
func ReadCapture(name, path string) (_ Capture, err error) {
	f, err := os.Open(path)
	if err != nil {
		return Capture{}, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	type reader interface {
		ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
	}
	var r reader
	if pr, perr := pcapgo.NewReader(f); perr == nil {
		r = pr
	} else {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return Capture{}, err
		}
		nr, nerr := pcapgo.NewNgReader(f, pcapgo.DefaultNgReaderOptions)
		if nerr != nil {
			return Capture{}, fmt.Errorf("%s is neither pcap (%v) nor pcapng (%v)", path, perr, nerr)
		}
		r = nr
	}
	c := Capture{Name: name}
	for {
		data, ci, err := r.ReadPacketData()
		if errors.Is(err, io.EOF) {
			return c, nil
		}
		if err != nil {
			return Capture{}, fmt.Errorf("%s: %w", path, err)
		}
		if ci.CaptureLength < ci.Length {
			return Capture{}, fmt.Errorf("%s: a frame of %d bytes was cut to %d; capture whole frames (tcpdump -s 0)", path, ci.Length, ci.CaptureLength)
		}
		c.Frames = append(c.Frames, data)
	}
}

// Results of one level of the comparison.
const (
	ResultOK      = "ok"
	ResultFail    = "fail"
	ResultSkipped = "skipped" // some flow has no count
)

// ByteFailure reports the frames of a flow that failed one ByteCheck.
type ByteFailure struct {
	Name   string `json:"name"`
	Frames uint64 `json:"frames"`
	Want   string `json:"want"`
	Got    string `json:"got"` // of the first failing frame; empty if it was too short
}

// FlowResult is what was seen of one flow.
type FlowResult struct {
	Name          string            `json:"name"`
	ExpectedAt    []string          `json:"expected_at"`
	ExpectedCount *uint64           `json:"expected_count,omitempty"`
	Arrived       map[string]uint64 `json:"arrived"` // frames per capture
	Got           uint64            `json:"got"`
	Misplaced     uint64            `json:"misplaced"` // frames at a capture not in ExpectedAt
	ByteFailures  []ByteFailure     `json:"byte_failures,omitempty"`
}

func (f *FlowResult) countOK() bool {
	if f.ExpectedCount == nil {
		return f.Got > 0
	}
	return f.Got == *f.ExpectedCount
}

// ArrivalReport compares the same captures at three levels, each stricter than
// the one before: the total number of frames, the number of frames per flow,
// and where each frame arrived with which bytes.
type ArrivalReport struct {
	Result string `json:"result"`
	Total  struct {
		Result   string `json:"result"`
		Expected uint64 `json:"expected"`
		Got      uint64 `json:"got"`
	} `json:"total"`
	FlowCounts struct {
		Result     string `json:"result"`
		Flows      int    `json:"flows"`
		Mismatched int    `json:"mismatched"`
	} `json:"flow_counts"`
	Arrival struct {
		Result     string `json:"result"`
		WrongPlace int    `json:"wrong_place"` // flows with a frame at the wrong capture
		WrongBytes int    `json:"wrong_bytes"` // flows with a frame that failed a ByteCheck
	} `json:"arrival"`
	// UnknownFrames counts, per capture, the frames whose key belongs to no
	// flow. They do not fail the check: filter the capture to leave them out.
	UnknownFrames map[string]uint64 `json:"unknown_frames"`
	Flows         []FlowResult      `json:"flows"`
}

func result(ok bool) string {
	if ok {
		return ResultOK
	}
	return ResultFail
}

// CheckArrival compares captures with e.
func CheckArrival(e *Expectation, captures []Capture) (*ArrivalReport, error) {
	rep, byKey, err := newArrivalReport(e, captures)
	if err != nil {
		return nil, err
	}
	failures := make([]map[int]*ByteFailure, len(e.Flows))
	for _, c := range captures {
		for _, frame := range c.Frames {
			i, ok := byKey[hex.EncodeToString(e.Key.slice(frame, e.Key.Length))]
			if !ok {
				rep.UnknownFrames[c.Name]++
				continue
			}
			f, r := &e.Flows[i], &rep.Flows[i]
			r.Arrived[c.Name]++
			r.Got++
			if !slices.Contains(f.At, c.Name) {
				r.Misplaced++
			}
			failures[i] = checkBytes(f, frame, failures[i])
		}
	}
	rep.summarize(e, failures)
	return rep, nil
}

// newArrivalReport returns the report with nothing counted yet and the index
// of the flows by key. It fails when two captures have the same name or a
// flow may arrive at a capture that was not given.
func newArrivalReport(e *Expectation, captures []Capture) (*ArrivalReport, map[string]int, error) {
	rep := &ArrivalReport{UnknownFrames: map[string]uint64{}, Flows: make([]FlowResult, len(e.Flows))}
	byKey := map[string]int{}
	known := map[string]bool{}
	for _, c := range captures {
		if known[c.Name] {
			return nil, nil, fmt.Errorf("capture %s is given twice", c.Name)
		}
		known[c.Name] = true
		rep.UnknownFrames[c.Name] = 0
	}
	for i, f := range e.Flows {
		for _, at := range f.At {
			if !known[at] {
				return nil, nil, fmt.Errorf("flow %s may arrive at %q, but there is no capture of that name", f.Name, at)
			}
		}
		byKey[f.Key] = i
		rep.Flows[i] = FlowResult{Name: f.Name, ExpectedAt: f.At, ExpectedCount: f.Count, Arrived: map[string]uint64{}}
	}
	return rep, byKey, nil
}

// checkBytes counts the frame in failures, by index in f.Bytes, for every
// ByteCheck of f that it fails. A nil failures is made at the first failure,
// so use the returned map.
func checkBytes(f *ExpectedFlow, frame []byte, failures map[int]*ByteFailure) map[int]*ByteFailure {
	for j, b := range f.Bytes {
		got := b.slice(frame, len(b.want))
		if bytes.Equal(got, b.want) {
			continue
		}
		if failures == nil {
			failures = map[int]*ByteFailure{}
		}
		if failures[j] == nil {
			failures[j] = &ByteFailure{Name: b.Name, Want: hex.EncodeToString(b.want), Got: hex.EncodeToString(got)}
		}
		failures[j].Frames++
	}
	return failures
}

// summarize adds the byte failures to every flow, in the order of its
// ByteChecks, and sets the results of the three levels.
func (rep *ArrivalReport) summarize(e *Expectation, failures []map[int]*ByteFailure) {
	counted := true
	for i := range rep.Flows {
		r := &rep.Flows[i]
		for j := range e.Flows[i].Bytes {
			if bf := failures[i][j]; bf != nil {
				r.ByteFailures = append(r.ByteFailures, *bf)
			}
		}
		rep.Total.Got += r.Got
		if r.ExpectedCount == nil {
			counted = false
		} else {
			rep.Total.Expected += *r.ExpectedCount
		}
		if !r.countOK() {
			rep.FlowCounts.Mismatched++
		}
		if r.Misplaced > 0 {
			rep.Arrival.WrongPlace++
		}
		if len(r.ByteFailures) > 0 {
			rep.Arrival.WrongBytes++
		}
	}
	rep.Total.Result = ResultSkipped
	if counted {
		rep.Total.Result = result(rep.Total.Got == rep.Total.Expected)
	}
	rep.FlowCounts.Flows = len(rep.Flows)
	rep.FlowCounts.Result = result(rep.FlowCounts.Mismatched == 0)
	rep.Arrival.Result = result(rep.Arrival.WrongPlace == 0 && rep.Arrival.WrongBytes == 0)
	rep.Result = result(rep.Total.Result != ResultFail && rep.FlowCounts.Result == ResultOK && rep.Arrival.Result == ResultOK)
}

// maxListed bounds the flows that Text lists; the JSON report has all of them.
const maxListed = 10

// Text renders the report for a terminal.
func (rep *ArrivalReport) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "total:       %-7s %d frames, expected %d\n", rep.Total.Result, rep.Total.Got, rep.Total.Expected)
	fmt.Fprintf(&b, "flow counts: %-7s %d of %d flows differ\n", rep.FlowCounts.Result, rep.FlowCounts.Mismatched, rep.FlowCounts.Flows)
	fmt.Fprintf(&b, "arrival:     %-7s %d flows at the wrong place, %d with wrong bytes\n", rep.Arrival.Result, rep.Arrival.WrongPlace, rep.Arrival.WrongBytes)
	listed, more := 0, 0
	for i := range rep.Flows {
		r := &rep.Flows[i]
		if r.countOK() && r.Misplaced == 0 && len(r.ByteFailures) == 0 {
			continue
		}
		if listed == maxListed {
			more++
			continue
		}
		listed++
		want := "at least 1"
		if r.ExpectedCount != nil {
			want = fmt.Sprint(*r.ExpectedCount)
		}
		var places []string
		for name, n := range r.Arrived {
			places = append(places, fmt.Sprintf("%s=%d", name, n))
		}
		slices.Sort(places)
		fmt.Fprintf(&b, "  %s: %d frames (expected %s) at [%s], expected at [%s]\n", r.Name, r.Got, want,
			strings.Join(places, " "), strings.Join(r.ExpectedAt, " "))
		for _, bf := range r.ByteFailures {
			fmt.Fprintf(&b, "    %s: %d frames have %s, expected %s\n", bf.Name, bf.Frames, bf.Got, bf.Want)
		}
	}
	if more > 0 {
		fmt.Fprintf(&b, "  ... and %d more flows (see --json)\n", more)
	}
	names := make([]string, 0, len(rep.UnknownFrames))
	for name := range rep.UnknownFrames {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if n := rep.UnknownFrames[name]; n > 0 {
			fmt.Fprintf(&b, "note: %d frames at %s belong to no flow\n", n, name)
		}
	}
	return b.String()
}
