package check

import "testing"

func TestParseSchedule(t *testing.T) {
	if s, err := parseSchedule(""); s != nil || err != nil {
		t.Fatalf("empty = %v, %v", s, err)
	}
	if s, err := parseSchedule(`{"pattern":"gaps","gaps_ns":[0,1000]}`); err != nil || len(s.GapsNS) != 2 {
		t.Fatalf("gaps = %+v, %v", s, err)
	}
	// row divides by the gaps, so a schedule without any must be rejected.
	for _, in := range []string{
		`{"pattern":"gaps","gaps":[1000]}`, // gaps_ns misspelt
		`{"pattern":"constant","gap_ns":0}`,
		`{"pattern":"constant","gap":1000}`,
		`{"pattern":"constant"`,
	} {
		if _, err := parseSchedule(in); err == nil {
			t.Errorf("%s: no error", in)
		}
	}
}
