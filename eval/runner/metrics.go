package main

import (
	"slices"
	"unicode"
	"unicode/utf8"

	redact "github.com/rezaulhreza/llm-redact-go"
)

// matchMode selects how a finding is matched to a gold span.
type matchMode int

const (
	// matchExact counts a match only when the start and end agree.
	matchExact matchMode = iota
	// matchOverlap counts a match when the spans share at least one byte.
	matchOverlap
)

// String returns the mode as text, such as "exact".
func (mode matchMode) String() string {
	if mode == matchOverlap {
		return "overlap"
	}

	return "exact"
}

// span is one finding or one gold annotation, in byte offsets.
type span struct {
	start int
	end   int
	kind  redact.Kind
}

// tally counts the outcomes for one kind.
type tally struct {
	tp int
	fp int
	fn int
}

// add returns the sum of two tallies.
func (count tally) add(other tally) tally {
	return tally{tp: count.tp + other.tp, fp: count.fp + other.fp, fn: count.fn + other.fn}
}

// precision returns the share of findings that match a gold span.
func (count tally) precision() float64 {
	if count.tp+count.fp == 0 {
		return 0
	}

	return float64(count.tp) / float64(count.tp+count.fp)
}

// recall returns the share of gold spans that a finding matched.
func (count tally) recall() float64 {
	if count.tp+count.fn == 0 {
		return 0
	}

	return float64(count.tp) / float64(count.tp+count.fn)
}

// f1 returns the harmonic mean of precision and recall.
func (count tally) f1() float64 {
	return fbeta(count, 1)
}

// f2 returns the F2 score, which weights recall twice as heavily as precision.
func (count tally) f2() float64 {
	return fbeta(count, 2)
}

// fbeta returns the F-beta score. A zero denominator gives zero, which keeps
// a kind with neither gold nor findings out of the average rather than
// scoring it as perfect.
func fbeta(count tally, beta float64) float64 {
	precision, recall := count.precision(), count.recall()
	if precision+recall == 0 {
		return 0
	}

	square := beta * beta

	return (1 + square) * precision * recall / (square*precision + recall)
}

// scoreRecord matches the findings of one record to its gold spans and
// returns a tally for every kind that either side mentions.
//
// Matching is one to one. A finding takes the first unmatched gold span of
// the same kind that the mode accepts, so one finding cannot claim two gold
// spans and one gold span cannot be claimed twice.
func scoreRecord(gold, found []span, mode matchMode) map[redact.Kind]tally {
	golds := slices.Clone(gold)
	founds := slices.Clone(found)

	sortSpans(golds)
	sortSpans(founds)

	used := make([]bool, len(golds))
	result := map[redact.Kind]tally{}

	for _, finding := range founds {
		matched := -1

		for index, each := range golds {
			if used[index] || each.kind != finding.kind || !agrees(each, finding, mode) {
				continue
			}

			matched = index

			break
		}

		count := result[finding.kind]

		if matched >= 0 {
			used[matched] = true
			count.tp++
		} else {
			count.fp++
		}

		result[finding.kind] = count
	}

	for index, each := range golds {
		if used[index] {
			continue
		}

		count := result[each.kind]
		count.fn++
		result[each.kind] = count
	}

	return result
}

// agrees reports whether a finding matches a gold span under the mode.
func agrees(gold, found span, mode matchMode) bool {
	if mode == matchExact {
		return gold.start == found.start && gold.end == found.end
	}

	return gold.start < found.end && found.start < gold.end
}

// sortSpans orders spans by start, then end, so matching does not depend on
// the order a detector or a dataset happened to emit.
func sortSpans(spans []span) {
	slices.SortStableFunc(spans, func(a, b span) int {
		if a.start != b.start {
			return a.start - b.start
		}

		if a.end != b.end {
			return a.end - b.end
		}

		return 0
	})
}

// trimSpans returns copies with leading and trailing whitespace removed. Some
// gold spans include a space at one end, and exact matching should not treat
// that space as part of the value. Offsets stay byte offsets, and only whole
// UTF-8 characters are removed, so a CJK character or an accent is never cut
// in half.
func trimSpans(text string, spans []span) []span {
	trimmed := make([]span, len(spans))

	for index, each := range spans {
		start, end := each.start, each.end
		if start < 0 {
			start = 0
		}

		if end > len(text) {
			end = len(text)
		}

		for start < end {
			character, size := utf8.DecodeRuneInString(text[start:end])
			if !unicode.IsSpace(character) {
				break
			}

			start += size
		}

		for end > start {
			character, size := utf8.DecodeLastRuneInString(text[start:end])
			if !unicode.IsSpace(character) {
				break
			}

			end -= size
		}

		trimmed[index] = span{start: start, end: end, kind: each.kind}
	}

	return trimmed
}
