package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	redact "github.com/rezaulhreza/llm-redact-go"
)

// mappingFile is one eval/mapping/<dataset>.json file.
type mappingFile struct {
	Dataset   string              `json:"dataset"`
	Licence   string              `json:"licence"`
	SourceURL string              `json:"source_url"`
	Labels    map[string][]string `json:"labels"`
	Related   map[string][]string `json:"related"`
	Notes     []string            `json:"notes"`
}

// mapping holds the label translation of one dataset.
type mapping struct {
	file    mappingFile
	byLabel map[string]redact.Kind
}

// loadMapping reads a mapping file and checks it against the kinds that the
// package knows. A label that is mapped twice is an error, because the
// mapping would then depend on map order.
func loadMapping(path string) (*mapping, error) {
	file, err := os.Open(path) //nolint:gosec // the path is a command line argument, not untrusted input
	if err != nil {
		return nil, err
	}
	defer file.Close() //nolint:errcheck // a read-only file has nothing to flush

	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()

	var parsed mappingFile
	if err := decoder.Decode(&parsed); err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}

	known := map[redact.Kind]bool{}
	for _, kind := range redact.Kinds() {
		known[kind] = true
	}

	result := &mapping{file: parsed, byLabel: map[string]redact.Kind{}}
	for name, labels := range parsed.Labels {
		kind := redact.Kind(name)
		if !known[kind] {
			return nil, fmt.Errorf("mapping %s names an unknown kind %q", path, name)
		}

		for _, label := range labels {
			if other, seen := result.byLabel[label]; seen {
				return nil, fmt.Errorf("mapping %s maps label %q to %s and %s", path, label, other, kind)
			}

			result.byLabel[label] = kind
		}
	}

	for name := range parsed.Related {
		if !known[redact.Kind(name)] {
			return nil, fmt.Errorf("mapping %s relates an unknown kind %q", path, name)
		}
	}

	return result, nil
}

// rawSpan is one span as it is written in a JSONL file.
type rawSpan struct {
	Start int    `json:"start"`
	End   int    `json:"end"`
	Label string `json:"label"`
}

// record is one gold record.
type record struct {
	ID    string    `json:"id"`
	Text  string    `json:"text"`
	Spans []rawSpan `json:"spans"`
}

// readRecords reads a JSONL file of gold records and counts the labels in it.
// The caller gets one entry per line, in file order, so the same id appears
// once.
//
// Offsets in the file are byte offsets, the same as redact.Finding.
func readRecords(path string) ([]record, map[string]int, error) {
	file, err := os.Open(path) //nolint:gosec // the path is a command line argument, not untrusted input
	if err != nil {
		return nil, nil, err
	}
	defer file.Close() //nolint:errcheck // a read-only file has nothing to flush

	decoder := json.NewDecoder(file)
	records := []record{}
	labels := map[string]int{}

	for {
		var each record

		err := decoder.Decode(&each)
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			return nil, nil, fmt.Errorf("reading %s: %w", path, err)
		}

		if err := checkSpans(each); err != nil {
			return nil, nil, fmt.Errorf("record %s in %s: %w", each.ID, path, err)
		}

		for _, span := range each.Spans {
			labels[span.Label]++
		}

		records = append(records, each)
	}

	return records, labels, nil
}

// checkSpans reports a span that does not fit its text.
func checkSpans(each record) error {
	for _, span := range each.Spans {
		if span.Start < 0 || span.End > len(each.Text) || span.Start >= span.End {
			return fmt.Errorf("span %d..%d does not fit text of %d bytes", span.Start, span.End, len(each.Text))
		}
	}

	return nil
}

// predictions is the finding list of one record, written by a detector other
// than this package. Labels are package kinds.
type predictions struct {
	ID    string    `json:"id"`
	Spans []rawSpan `json:"spans"`
}

// readPredictions reads a JSONL file of predicted spans and returns them by
// record id. A span that does not fit its record is dropped, because a
// detector may report an offset past the text, and one bad span should not
// stop a whole run.
func readPredictions(path string, records []record) (map[string][]span, int, error) {
	file, err := os.Open(path) //nolint:gosec // the path is a command line argument, not untrusted input
	if err != nil {
		return nil, 0, err
	}
	defer file.Close() //nolint:errcheck // a read-only file has nothing to flush

	texts := make(map[string]string, len(records))
	for _, each := range records {
		texts[each.ID] = each.Text
	}

	decoder := json.NewDecoder(file)
	found := map[string][]span{}
	dropped := 0

	for {
		var each predictions

		err := decoder.Decode(&each)
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			return nil, 0, fmt.Errorf("reading %s: %w", path, err)
		}

		text, known := texts[each.ID]
		if !known {
			return nil, 0, fmt.Errorf("prediction for unknown record %q", each.ID)
		}

		for _, raw := range each.Spans {
			if raw.Start < 0 || raw.End > len(text) || raw.Start >= raw.End {
				dropped++
				continue
			}

			found[each.ID] = append(found[each.ID], span{
				start: raw.Start,
				end:   raw.End,
				kind:  redact.Kind(strings.TrimSpace(raw.Label)),
			})
		}
	}

	return found, dropped, nil
}
