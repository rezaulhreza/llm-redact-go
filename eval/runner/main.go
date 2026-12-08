// Command eval-runner scores one dataset against llm-redact or against a
// predictions file, and writes a table of precision, recall, F1 and F2.
package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	redact "github.com/rezaulhreza/llm-redact-go"
)

// options holds the command line of one run.
type options struct {
	gold        string
	mappingPath string
	predictions string
	out         string
	dump        string
	scope       string
	tool        string
	workers     int
	extra       extraLabels
}

// extraLabels maps a pseudo kind to dataset labels, as in
// "person=GIVENNAME,SURNAME". It is used to score a detector on entities that
// this package does not claim, such as names, without teaching the package a
// new kind.
type extraLabels map[string][]string

// String returns the flag value.
func (labels extraLabels) String() string {
	names := make([]string, 0, len(labels))
	for name, values := range labels {
		names = append(names, name+"="+strings.Join(values, ","))
	}

	slices.Sort(names)

	return strings.Join(names, ";")
}

// Set parses one -extra flag.
func (labels extraLabels) Set(value string) error {
	name, rest, found := strings.Cut(value, "=")
	if !found || name == "" || rest == "" {
		return errors.New("want name=LABEL,LABEL")
	}

	labels[name] = strings.Split(rest, ",")

	return nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run parses the flags, scores one dataset, and returns the process exit code.
func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("eval-runner", flag.ContinueOnError)
	flags.SetOutput(stderr)

	var opts options
	flags.StringVar(&opts.gold, "gold", "", "JSONL file of gold records")
	flags.StringVar(&opts.mappingPath, "mapping", "", "JSON file that maps dataset labels to kinds")
	flags.StringVar(&opts.predictions, "predictions", "", "JSONL file of predicted spans, instead of scanning")
	flags.StringVar(&opts.out, "out", "", "CSV file for the metrics")
	flags.StringVar(&opts.dump, "dump", "", "write the scanned findings as JSONL, for inspection")
	flags.StringVar(&opts.scope, "scope", "raw", "score raw gold spans or the in-scope view")
	flags.StringVar(&opts.tool, "tool", "llm-redact", "name printed in the table")
	flags.IntVar(&opts.workers, "workers", runtime.NumCPU(), "number of records scored at once")
	opts.extra = extraLabels{}
	flags.Var(opts.extra, "extra", "pseudo kind and dataset labels, as in person=GIVENNAME,SURNAME")

	if err := flags.Parse(args); err != nil {
		return 2
	}

	if opts.gold == "" || opts.mappingPath == "" {
		_, _ = fmt.Fprintln(stderr, "eval-runner needs -gold and -mapping")

		flags.Usage()

		return 2
	}

	if opts.workers < 1 {
		opts.workers = 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := evaluate(ctx, opts, stdout); err != nil {
		_, _ = fmt.Fprintf(stderr, "eval-runner: %v\n", err)

		if ctx.Err() != nil {
			return 130
		}

		return 1
	}

	return 0
}

// recordResult is the work done for one record. The slice has one entry per
// record, so the merge can run in file order.
type recordResult struct {
	findings []span
	elapsed  time.Duration
}

// evaluate loads the inputs, scores every record, and writes the report.
func evaluate(ctx context.Context, opts options, stdout io.Writer) error {
	labels, err := loadMapping(opts.mappingPath)
	if err != nil {
		return err
	}

	scope, err := parseScope(opts.scope)
	if err != nil {
		return err
	}

	records, native, err := readRecords(opts.gold)
	if err != nil {
		return err
	}

	score := newScorer(labels, native, opts.extra, scope)

	var (
		results  []recordResult
		wall     time.Duration
		dropped  int
		measured = opts.predictions == ""
	)

	if measured {
		results, wall, err = scanRecords(ctx, records, opts.workers)
	} else {
		var found map[string][]span

		found, dropped, err = readPredictions(opts.predictions, records)
		if err == nil {
			results = make([]recordResult, len(records))
			for index, each := range records {
				results[index] = recordResult{findings: found[each.ID]}
			}
		}
	}

	if err != nil {
		return err
	}

	if ctx.Err() != nil {
		return ctx.Err()
	}

	if opts.dump != "" {
		if err := writeDump(opts.dump, records, results); err != nil {
			return err
		}
	}

	summary := summarise(records, results, score)
	summary.notClaimed = unknownLabels(native, score)
	summary.records = len(records)
	summary.measured = measured
	summary.wall = wall
	summary.dropped = dropped
	summary.scope = scope

	printReport(stdout, labels.file, opts.tool, summary)

	if opts.out != "" {
		if err := writeCSV(opts.out, labels.file.Dataset, summary); err != nil {
			return err
		}
	}

	return nil
}

// scanRecords runs Scan over every record and returns the findings in file
// order.
//
// Records are independent, so this is the right place to use every CPU. The
// work inside one text cannot be split, because each detector builds on the
// masked text that the detectors before it left, so the parallelism belongs
// here rather than in the package.
func scanRecords(ctx context.Context, records []record, workers int) ([]recordResult, time.Duration, error) {
	results := make([]recordResult, len(records))
	jobs := make(chan int)

	var group sync.WaitGroup
	for range workers {
		group.Go(func() {
			for index := range jobs {
				start := time.Now()
				findings := redact.Scan(records[index].Text)

				converted := make([]span, len(findings))
				for at, finding := range findings {
					converted[at] = span{start: finding.Start, end: finding.End, kind: finding.Kind}
				}

				results[index] = recordResult{findings: converted, elapsed: time.Since(start)}
			}
		})
	}

	started := time.Now()

	go func() {
		defer close(jobs)

		for index := range records {
			select {
			case jobs <- index:
			case <-ctx.Done():
				return
			}
		}
	}()

	group.Wait()

	wall := time.Since(started)

	if err := ctx.Err(); err != nil {
		return nil, wall, err
	}

	return results, wall, nil
}

// dumpRecord mirrors the predictions format, so a dump can be scored again
// against the same gold file.
type dumpRecord struct {
	ID    string    `json:"id"`
	Spans []rawSpan `json:"spans"`
}

// writeDump writes the findings of a scan run as predictions JSONL.
func writeDump(path string, records []record, results []recordResult) error {
	file, err := os.Create(path) //nolint:gosec // the path is a command line argument, not untrusted input
	if err != nil {
		return err
	}
	defer file.Close() //nolint:errcheck // a write-only file flushes on close, and the encoder already returned any write error

	encoder := json.NewEncoder(file)

	for index, each := range records {
		spans := make([]rawSpan, len(results[index].findings))
		for at, finding := range results[index].findings {
			spans[at] = rawSpan{Start: finding.start, End: finding.end, Label: string(finding.kind)}
		}

		if err := encoder.Encode(dumpRecord{ID: each.ID, Spans: spans}); err != nil {
			return err
		}
	}

	return nil
}

// scorer decides which findings can be scored against a dataset.
type scorer struct {
	// byLabel translates a dataset label to a package kind.
	byLabel map[string]redact.Kind
	// mapped holds the kinds that this dataset labels.
	mapped map[redact.Kind]bool
	// extras holds pseudo kinds that are scored but are not claimed by the
	// package, such as names.
	extras map[redact.Kind]bool
	// related holds the kinds without a mapping that the dataset labels as
	// the same sort of thing, such as a national ID for a US SSN.
	related map[redact.Kind]bool
	// scope decides whether a gold span whose value fails a format rule is
	// kept.
	scope scopeMode
}

// newScorer builds the lookup tables for one dataset and one set of extra
// kinds. A finding of a kind that the dataset does not label at all is
// unscored, because the dataset cannot say whether it is right.
func newScorer(labels *mapping, native map[string]int, extra extraLabels, scope scopeMode) *scorer {
	result := &scorer{
		byLabel: map[string]redact.Kind{},
		mapped:  map[redact.Kind]bool{},
		extras:  map[redact.Kind]bool{},
		related: map[redact.Kind]bool{},
		scope:   scope,
	}

	for label, kind := range labels.byLabel {
		result.byLabel[label] = kind
		result.mapped[kind] = true
	}

	for name, values := range extra {
		kind := redact.Kind(name)
		result.extras[kind] = true

		for _, label := range values {
			result.byLabel[label] = kind
		}
	}

	for name, values := range labels.file.Related {
		for _, label := range values {
			if native[label] > 0 {
				result.related[redact.Kind(name)] = true
			}
		}
	}

	return result
}

// gold converts the spans of one record to package kinds. A label that the
// dataset does not map is left out, and its count is reported as not claimed.
//
// In the in-scope view, a gold span whose value fails the format rule is
// returned as excluded instead. The caller removes it from the gold set and
// uses it to keep a finding on that span out of the false positives.
func (s *scorer) gold(spans []rawSpan, text string) (kept, excluded []span, dropped map[string]int) {
	kept = make([]span, 0, len(spans))
	dropped = map[string]int{}

	for _, each := range spans {
		kind, found := s.byLabel[each.Label]
		if !found {
			continue
		}

		value := text[each.Start:each.End]
		if s.scope == scopeInScope {
			if reason := outOfScope(kind, value); reason != "" {
				excluded = append(excluded, span{start: each.Start, end: each.End, kind: kind})
				dropped[reason]++

				continue
			}
		}

		kept = append(kept, span{start: each.Start, end: each.End, kind: kind})
	}

	return kept, excluded, dropped
}

// split separates findings that can be scored from those that cannot. A
// finding of a related kind is scored, so it becomes a false positive. A
// finding that overlaps a gold span outside the in-scope view is neither,
// because the gold span itself was removed from the comparison.
func (s *scorer) split(found, excluded []span) (scored []span, unscored map[redact.Kind]int) {
	scored = make([]span, 0, len(found))
	unscored = map[redact.Kind]int{}

	for _, each := range found {
		if overlapsAny(excluded, each) {
			unscored[each.kind]++

			continue
		}

		switch {
		case s.mapped[each.kind] || s.extras[each.kind], s.related[each.kind]:
			scored = append(scored, each)
		default:
			unscored[each.kind]++
		}
	}

	return scored, unscored
}

// overlapsAny reports whether a finding shares a byte with any span in the
// list.
func overlapsAny(spans []span, finding span) bool {
	for _, each := range spans {
		if each.start < finding.end && finding.start < each.end {
			return true
		}
	}

	return false
}

// summary holds the totals of one run.
type summary struct {
	records    int
	measured   bool
	wall       time.Duration
	dropped    int
	scope      scopeMode
	kinds      []redact.Kind
	claimed    map[redact.Kind]bool
	exact      map[redact.Kind]tally
	overlap    map[redact.Kind]tally
	gold       map[redact.Kind]int
	unscored   map[redact.Kind]int
	notClaimed map[string]int
	excluded   map[string]int
	durations  []time.Duration
}

// summarise scores every record in both modes and adds the results.
func summarise(records []record, results []recordResult, score *scorer) summary {
	result := summary{
		claimed:    score.mapped,
		exact:      map[redact.Kind]tally{},
		overlap:    map[redact.Kind]tally{},
		gold:       map[redact.Kind]int{},
		unscored:   map[redact.Kind]int{},
		notClaimed: map[string]int{},
		excluded:   map[string]int{},
	}

	for index, each := range records {
		gold, excluded, dropped := score.gold(each.Spans, each.Text)
		found, unscored := score.split(results[index].findings, excluded)

		for reason, count := range dropped {
			result.excluded[reason] += count
		}

		for kind, count := range unscored {
			result.unscored[kind] += count
		}

		for _, span := range gold {
			result.gold[span.kind]++
		}

		addTallies(result.exact, scoreRecord(trimSpans(each.Text, gold), trimSpans(each.Text, found), matchExact))
		addTallies(result.overlap, scoreRecord(gold, found, matchOverlap))

		if results[index].elapsed > 0 {
			result.durations = append(result.durations, results[index].elapsed)
		}
	}

	result.kinds = kindOrder(score, result)

	return result
}

// addTallies adds one record's counts to the run totals.
func addTallies(into map[redact.Kind]tally, from map[redact.Kind]tally) {
	for kind, count := range from {
		into[kind] = into[kind].add(count)
	}
}

// kindOrder returns every kind that the report should show, in package order
// with the extras after the package kinds.
func kindOrder(score *scorer, result summary) []redact.Kind {
	seen := map[redact.Kind]bool{}
	for kind := range result.exact {
		seen[kind] = true
	}

	for kind := range result.overlap {
		seen[kind] = true
	}

	for kind := range score.mapped {
		seen[kind] = true
	}

	for kind := range score.extras {
		seen[kind] = true
	}

	kinds := make([]redact.Kind, 0, len(seen))
	for kind := range seen {
		kinds = append(kinds, kind)
	}

	order := redact.Kinds()

	slices.SortFunc(kinds, func(a, b redact.Kind) int {
		left, right := slices.Index(order, a), slices.Index(order, b)
		switch {
		case left >= 0 && right >= 0:
			return left - right
		case left >= 0:
			return -1
		case right >= 0:
			return 1
		}

		return strings.Compare(string(a), string(b))
	})

	return kinds
}

// unknownLabels returns the dataset labels that no kind maps, which the
// package never claims to find.
func unknownLabels(native map[string]int, score *scorer) map[string]int {
	result := map[string]int{}

	for label, count := range native {
		if _, mapped := score.byLabel[label]; !mapped {
			result[label] = count
		}
	}

	return result
}

// overall sums the tallies of the kinds that the dataset maps. The extras are
// left out, because they are not claims of this package.
func overall(from map[redact.Kind]tally, claimed map[redact.Kind]bool) tally {
	var total tally

	for kind, count := range from {
		if claimed[kind] {
			total = total.add(count)
		}
	}

	return total
}

// writef writes to out and drops the error. A report stream that fails after
// the run has finished cannot be retried here.
func writef(out io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(out, format, args...)
}

// writeln writes a line to out and drops the error.
func writeln(out io.Writer, args ...any) {
	_, _ = fmt.Fprintln(out, args...)
}

// printReport writes the markdown table and the run notes.
func printReport(out io.Writer, file mappingFile, tool string, result summary) {
	writef(out, "## %s (%s)\n\n", file.Dataset, tool)

	if result.measured {
		writef(
			out,
			"%d records in %.2f s, %.0f records/s, p50 %.2f ms, p95 %.2f ms\n\n",
			result.records,
			result.wall.Seconds(),
			float64(result.records)/result.wall.Seconds(),
			percentile(result.durations, 50).Seconds()*1000,
			percentile(result.durations, 95).Seconds()*1000,
		)
	} else {
		writef(out, "%d records scored from predictions\n\n", result.records)
	}

	if result.dropped > 0 {
		writef(out, "%d predicted spans fell outside their text and were dropped\n\n", result.dropped)
	}

	if result.scope == scopeInScope {
		writef(out, "view in scope, %d gold spans removed\n\n", excludedTotal(result.excluded))

		if len(result.excluded) > 0 {
			writef(out, "out of scope, not claimed in this view: ")
			printCounts(out, result.excluded)
		}
	}

	writeln(out, "| kind | gold | exact P | exact R | exact F1 | overlap P | overlap R | overlap F1 |")
	writeln(out, "|---|---:|---:|---:|---:|---:|---:|---:|")

	exactOverall := overall(result.exact, result.claimed)
	overlapOverall := overall(result.overlap, result.claimed)
	writef(
		out,
		"| overall | %d | %.1f%% | %.1f%% | %.1f%% | %.1f%% | %.1f%% | %.1f%% |\n",
		claimedGold(result),
		exactOverall.precision()*100,
		exactOverall.recall()*100,
		exactOverall.f1()*100,
		overlapOverall.precision()*100,
		overlapOverall.recall()*100,
		overlapOverall.f1()*100,
	)

	for _, kind := range result.kinds {
		if kind == "" {
			continue
		}

		printRow(out, string(kind), result.exact[kind], result.overlap[kind], result)
	}

	if len(result.unscored) > 0 {
		writef(out, "%s", "\nunscored findings, the dataset labels nothing of this kind: ")

		kinds := make([]redact.Kind, 0, len(result.unscored))
		for kind := range result.unscored {
			kinds = append(kinds, kind)
		}

		slices.SortFunc(kinds, func(a, b redact.Kind) int { return strings.Compare(string(a), string(b)) })

		for index, kind := range kinds {
			if index > 0 {
				writef(out, "%s", ", ")
			}

			writef(out, "%s %d", kind, result.unscored[kind])
		}

		writeln(out)
	}

	if len(result.notClaimed) > 0 {
		writef(out, "\nnot claimed by %s, %d dataset labels: ", tool, len(result.notClaimed))
		printCounts(out, result.notClaimed)
	}

	writeln(out)
}

// excludedTotal returns the number of gold spans that the in-scope view
// removed.
func excludedTotal(counts map[string]int) int {
	total := 0
	for _, count := range counts {
		total += count
	}

	return total
}

// claimedGold returns the number of gold spans of the kinds that the dataset
// maps, which is the denominator behind the overall recall.
func claimedGold(result summary) int {
	total := 0

	for kind, count := range result.gold {
		if result.claimed[kind] {
			total += count
		}
	}

	return total
}

// printRow writes one markdown row for a kind.
func printRow(out io.Writer, name string, exact, overlap tally, result summary) {
	kind := redact.Kind(name)

	writef(
		out,
		"| %s | %d | %.1f%% | %.1f%% | %.1f%% | %.1f%% | %.1f%% | %.1f%% |\n",
		name,
		result.gold[kind],
		exact.precision()*100,
		exact.recall()*100,
		exact.f1()*100,
		overlap.precision()*100,
		overlap.recall()*100,
		overlap.f1()*100,
	)
}

// printCounts writes label counts in descending order.
func printCounts(out io.Writer, counts map[string]int) {
	type entry struct {
		label string
		count int
	}

	entries := make([]entry, 0, len(counts))
	for label, count := range counts {
		entries = append(entries, entry{label: label, count: count})
	}

	slices.SortFunc(entries, func(a, b entry) int {
		if a.count != b.count {
			return b.count - a.count
		}

		return strings.Compare(a.label, b.label)
	})

	for index, each := range entries {
		if index > 0 {
			writef(out, "%s", ", ")
		}

		writef(out, "%s %d", each.label, each.count)
	}

	writeln(out)
}

// percentile returns the nearest-rank percentile of a sorted copy. Durations
// are short and few, so a full sort is cheaper than a selection.
func percentile(values []time.Duration, percent int) time.Duration {
	if len(values) == 0 {
		return 0
	}

	sorted := slices.Clone(values)
	slices.Sort(sorted)

	rank := max((percent*len(sorted)+99)/100, 1)

	return sorted[rank-1]
}

// writeCSV writes one row per kind and mode, plus the overall row.
func writeCSV(path, dataset string, result summary) error {
	file, err := os.Create(path) //nolint:gosec // the path is a command line argument, not untrusted input
	if err != nil {
		return err
	}
	defer file.Close() //nolint:errcheck // the CSV writer reports its own error through writer.Error

	writer := csv.NewWriter(file)
	defer writer.Flush()

	if err := writer.Write([]string{
		"dataset", "mode", "kind", "tp", "fp", "fn",
		"precision", "recall", "f1", "f2",
	}); err != nil {
		return err
	}

	for _, mode := range []matchMode{matchExact, matchOverlap} {
		from := result.exact
		if mode == matchOverlap {
			from = result.overlap
		}

		if err := writeCSVRow(writer, dataset, mode, "overall", overall(from, result.claimed)); err != nil {
			return err
		}

		for _, kind := range result.kinds {
			if err := writeCSVRow(writer, dataset, mode, string(kind), from[kind]); err != nil {
				return err
			}
		}
	}

	writer.Flush()

	return writer.Error()
}

// writeCSVRow writes one metric row.
func writeCSVRow(writer *csv.Writer, dataset string, mode matchMode, kind string, count tally) error {
	return writer.Write([]string{
		dataset,
		mode.String(),
		kind,
		strconv.Itoa(count.tp),
		strconv.Itoa(count.fp),
		strconv.Itoa(count.fn),
		formatMetric(count.precision()),
		formatMetric(count.recall()),
		formatMetric(count.f1()),
		formatMetric(count.f2()),
	})
}

// formatMetric writes a metric with four decimals, so the CSV keeps the
// precision that the table rounds away.
func formatMetric(value float64) string {
	return strconv.FormatFloat(value, 'f', 4, 64)
}
