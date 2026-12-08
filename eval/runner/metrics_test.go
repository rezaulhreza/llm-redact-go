package main

import (
	"strings"
	"testing"
	"time"

	redact "github.com/rezaulhreza/llm-redact-go"
)

func TestScoreRecord(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		gold  []span
		found []span
		mode  matchMode
		want  map[redact.Kind]tally
	}{
		{
			name:  "exact span matches",
			gold:  []span{{start: 0, end: 5, kind: redact.Email}},
			found: []span{{start: 0, end: 5, kind: redact.Email}},
			mode:  matchExact,
			want:  map[redact.Kind]tally{redact.Email: {tp: 1}},
		},
		{
			name:  "overlap matches a longer finding",
			gold:  []span{{start: 0, end: 5, kind: redact.Email}},
			found: []span{{start: 3, end: 8, kind: redact.Email}},
			mode:  matchOverlap,
			want:  map[redact.Kind]tally{redact.Email: {tp: 1}},
		},
		{
			name:  "a shifted span misses in exact mode",
			gold:  []span{{start: 0, end: 5, kind: redact.Email}},
			found: []span{{start: 3, end: 8, kind: redact.Email}},
			mode:  matchExact,
			want:  map[redact.Kind]tally{redact.Email: {fp: 1, fn: 1}},
		},
		{
			name:  "a different kind does not match",
			gold:  []span{{start: 0, end: 5, kind: redact.Email}},
			found: []span{{start: 0, end: 5, kind: redact.Phone}},
			mode:  matchOverlap,
			want: map[redact.Kind]tally{
				redact.Email: {fn: 1},
				redact.Phone: {fp: 1},
			},
		},
		{
			name:  "two findings cannot claim one gold span",
			gold:  []span{{start: 0, end: 5, kind: redact.Email}},
			found: []span{{start: 0, end: 5, kind: redact.Email}, {start: 0, end: 5, kind: redact.Email}},
			mode:  matchExact,
			want:  map[redact.Kind]tally{redact.Email: {tp: 1, fp: 1}},
		},
		{
			name: "one finding cannot claim two gold spans",
			gold: []span{
				{start: 0, end: 5, kind: redact.Email},
				{start: 6, end: 10, kind: redact.Email},
			},
			found: []span{{start: 0, end: 10, kind: redact.Email}},
			mode:  matchOverlap,
			want:  map[redact.Kind]tally{redact.Email: {tp: 1, fn: 1}},
		},
		{
			name:  "touching spans do not overlap",
			gold:  []span{{start: 0, end: 5, kind: redact.Email}},
			found: []span{{start: 5, end: 10, kind: redact.Email}},
			mode:  matchOverlap,
			want:  map[redact.Kind]tally{redact.Email: {fp: 1, fn: 1}},
		},
		{
			name:  "an empty finding list is all false negatives",
			gold:  []span{{start: 0, end: 5, kind: redact.Phone}},
			found: []span{},
			mode:  matchExact,
			want:  map[redact.Kind]tally{redact.Phone: {fn: 1}},
		},
		{
			name:  "an empty gold list is all false positives",
			gold:  []span{},
			found: []span{{start: 0, end: 5, kind: redact.Phone}},
			mode:  matchExact,
			want:  map[redact.Kind]tally{redact.Phone: {fp: 1}},
		},
		{
			name: "the result does not depend on input order",
			gold: []span{
				{start: 20, end: 25, kind: redact.Email},
				{start: 0, end: 5, kind: redact.Email},
			},
			found: []span{
				{start: 20, end: 25, kind: redact.Email},
				{start: 0, end: 5, kind: redact.Email},
			},
			mode: matchExact,
			want: map[redact.Kind]tally{redact.Email: {tp: 2}},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got := scoreRecord(test.gold, test.found, test.mode)
			if !equalTallies(got, test.want) {
				t.Errorf("scoreRecord() = %v, want %v", got, test.want)
			}
		})
	}
}

// equalTallies compares two tallies by value, including absent kinds.
func equalTallies(got, want map[redact.Kind]tally) bool {
	if len(got) != len(want) {
		return false
	}

	for kind, count := range want {
		if got[kind] != count {
			return false
		}
	}

	return true
}

func TestTallyScores(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		count     tally
		precision float64
		recall    float64
		f1        float64
		f2        float64
	}{
		{
			name:      "perfect",
			count:     tally{tp: 4},
			precision: 1,
			recall:    1,
			f1:        1,
			f2:        1,
		},
		{
			name:      "half the findings are wrong",
			count:     tally{tp: 1, fp: 1, fn: 1},
			precision: 0.5,
			recall:    0.5,
			f1:        0.5,
			f2:        0.5,
		},
		{
			name:      "no false positives",
			count:     tally{tp: 1, fn: 1},
			precision: 1,
			recall:    0.5,
			f1:        2.0 / 3.0,
			f2:        5.0 / 9.0,
		},
		{
			name:      "no findings",
			count:     tally{fn: 3},
			precision: 0,
			recall:    0,
			f1:        0,
			f2:        0,
		},
		{
			name:      "no gold",
			count:     tally{fp: 3},
			precision: 0,
			recall:    0,
			f1:        0,
			f2:        0,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			checkClose(t, "precision", test.count.precision(), test.precision)
			checkClose(t, "recall", test.count.recall(), test.recall)
			checkClose(t, "f1", test.count.f1(), test.f1)
			checkClose(t, "f2", test.count.f2(), test.f2)
		})
	}
}

// checkClose compares two scores with a small tolerance for floating point
// rounding.
func checkClose(t *testing.T, name string, got, want float64) {
	t.Helper()

	const tolerance = 1e-9
	if got-want > tolerance || want-got > tolerance {
		t.Errorf("%s = %f, want %f", name, got, want)
	}
}

func TestTrimSpans(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		text  string
		value string
		lead  int
		trail int
	}{
		{
			name:  "a trailing space",
			text:  "call 00128-62850 now",
			value: "00128-62850",
			trail: 1,
		},
		{
			name:  "a full width space and a CJK suffix",
			text:  "電話　+81 90 1234 5678 です",
			value: "+81 90 1234 5678",
			lead:  3,
			trail: 1,
		},
		{
			name:  "an emoji and an accented name",
			text:  "😀 José 415-555-0132 ✨",
			value: "415-555-0132",
			lead:  1,
			trail: 1,
		},
		{
			name:  "a tab and a newline",
			text:  "\t415-555-0132\n",
			value: "415-555-0132",
			lead:  1,
			trail: 1,
		},
		{
			name:  "no whitespace",
			text:  "415-555-0132",
			value: "415-555-0132",
		},
		{
			name:  "a CJK value that is not whitespace",
			text:  "東京都",
			value: "東京都",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			at := strings.Index(test.text, test.value)
			if at < 0 {
				t.Fatalf("%q does not hold %q", test.text, test.value)
			}

			spans := []span{{start: at - test.lead, end: at + len(test.value) + test.trail, kind: redact.Phone}}
			trimmed := trimSpans(test.text, spans)

			wantStart, wantEnd := at, at+len(test.value)
			if trimmed[0].start != wantStart || trimmed[0].end != wantEnd {
				t.Errorf("trimSpans() = %d..%d, want %d..%d", trimmed[0].start, trimmed[0].end, wantStart, wantEnd)
			}

			if got := test.text[trimmed[0].start:trimmed[0].end]; got != test.value {
				t.Errorf("trimmed value = %q, want %q", got, test.value)
			}

			if trimmed[0].kind != redact.Phone {
				t.Errorf("kind = %s, want %s", trimmed[0].kind, redact.Phone)
			}
		})
	}

	allSpace := trimSpans("   ", []span{{start: 0, end: 3, kind: redact.Email}})
	if allSpace[0].start != allSpace[0].end {
		t.Errorf("an all whitespace span kept %d bytes, want 0", allSpace[0].end-allSpace[0].start)
	}
}

func TestPercentile(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		values  []int
		percent int
		want    int
	}{
		{name: "empty", values: nil, percent: 50, want: 0},
		{name: "one value", values: []int{7}, percent: 50, want: 7},
		{name: "p50 of four", values: []int{40, 10, 30, 20}, percent: 50, want: 20},
		{name: "p95 of ten", values: []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, percent: 95, want: 10},
		{name: "p50 of ten", values: []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, percent: 50, want: 5},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			values := make([]time.Duration, len(test.values))
			for index, value := range test.values {
				values[index] = time.Duration(value)
			}

			if got := int(percentile(values, test.percent)); got != test.want {
				t.Errorf("percentile(%v, %d) = %d, want %d", test.values, test.percent, got, test.want)
			}
		})
	}
}
