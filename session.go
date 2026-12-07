package redact

import (
	"bytes"
	"maps"
	"slices"
	"strings"
	"sync"
)

// Session redacts one conversation and remembers the labels it writes.
//
// Use one Session per conversation. The same value always gets the same label
// within a session, and two different values of one kind never share a label.
// A Session holds the original values of its own conversation in memory, so
// never share one between users. A shared session would give one person's
// values to another person through Restore.
//
// A Session is safe for concurrent use, so a gateway can redact and restore at
// the same time.
type Session struct {
	mu        sync.Mutex
	policy    *Policy
	labels    map[Kind]map[string]int
	originals map[string]string
	findings  []Finding
}

// newSession returns a session that uses the policy given to it.
func newSession(policy *Policy) *Session {
	return &Session{
		policy:    policy,
		labels:    map[Kind]map[string]int{},
		originals: map[string]string{},
	}
}

// Text redacts one piece of text and returns the result.
//
// It returns a *BlockedError when the policy blocks a kind that the text
// holds. The text is then empty, and the session is not changed.
func (session *Session) Text(text string) (string, error) {
	turns, err := session.Turns([]string{text})
	if err != nil {
		return "", err
	}

	return turns[0], nil
}

// Turns redacts the turns of a conversation, in order, and returns them.
//
// Pass the whole conversation in one call. A gateway sends the full history
// with each request, and the turns are read together, so a card number spoken
// over several turns gives one label, and an answer in one turn is redacted
// when the turn before it asked for the value.
//
// Calling Turns again with the same turns appends their findings a second
// time. That is harmless for the text, which does not change on a second pass,
// but the finding list grows, so pass the history once and keep the result.
//
// It returns a *BlockedError when the policy blocks a kind that the turns
// hold. The turns are then nil, and the session is not changed.
func (session *Session) Turns(turns []string) ([]string, error) {
	session.mu.Lock()
	defer session.mu.Unlock()

	// A zero Session uses the default policy, which masks every kind.
	if session.policy == nil {
		session.policy = NewPolicy()
	}

	st := newScan(session.policy, turns, copyLabels(session.labels), maps.Clone(session.originals))
	st.run()

	if len(st.blocked) > 0 {
		return nil, &BlockedError{Kinds: slices.Clone(st.blocked)}
	}

	outputs := st.render()
	session.labels = st.labels
	session.originals = st.originals
	session.findings = append(session.findings, st.ordered()...)

	return outputs, nil
}

// Findings returns every value found so far. Findings are in the order of the
// calls, and in text order within a call. The caller owns the slice.
//
// A blocked call records nothing, because it changes nothing.
func (session *Session) Findings() []Finding {
	session.mu.Lock()
	defer session.mu.Unlock()

	return slices.Clone(session.findings)
}

// Text masks every kind in text and returns the result.
//
// Use it for text that is only logged or scanned once, when no reply will
// refer to a label. For a conversation, use a Session.
func Text(text string) string {
	st := newScan(NewPolicy(), []string{text}, nil, nil)
	st.run()

	return st.render()[0]
}

// Scan reports every value that Text would mask, and changes nothing.
//
// The offsets in each Finding refer to text.
func Scan(text string) []Finding {
	st := newScan(NewPolicy(), []string{text}, nil, nil)
	st.run()

	return st.ordered()
}

// Contains reports whether text holds a value of any of the kinds.
//
// Use it for a last check before text leaves the process. It costs one full
// scan, so it is not meant for text that has just been through a Session.
// With no kinds it returns false.
func Contains(text string, kinds ...Kind) bool {
	if len(kinds) == 0 {
		return false
	}

	for _, finding := range Scan(text) {
		if slices.Contains(kinds, finding.Kind) {
			return true
		}
	}

	return false
}

// run applies every detector, in the order that prevents one kind from
// hiding or imitating another.
//
// Secrets go first, because a token can hold digits that look like a phone
// number. Email addresses and IBANs go before the number detectors, because
// they hold digits that a later step could take for something else. Card
// numbers and the national identifiers go before the asked-for values, so a
// card number in a reply is not taken for a security code. Phone numbers and
// postcodes go last, because their formats are the loosest.
func (st *scan) run() {
	// Each detector starts a new stage, which lets the turns rebuild their
	// masked text once for the stage rather than once for each value.
	st.beginStage()
	st.secrets()
	st.beginStage()
	st.emails()
	st.beginStage()
	st.ibans()
	st.beginStage()
	st.cardNumbers()
	st.beginStage()
	st.nationalIDs()
	st.beginStage()
	st.travelDocuments()
	st.beginStage()
	st.askedFor()
	st.beginStage()
	st.phones()
	st.beginStage()
	st.postcodes()
}

// scan is the working state of one call.
//
// It holds copies of the label maps, so a call that is blocked leaves the
// session unchanged. The text of each turn is never changed. work is a copy
// where every claimed value is replaced by a '#', which stops a later
// detector from finding the same text again. Both strings have the same
// length, so an offset in work is an offset in the turn.
type scan struct {
	policy    *Policy
	turns     []scanTurn
	labels    map[Kind]map[string]int
	originals map[string]string
	findings  []turnFinding
	blocked   []Kind
	// stage counts the detectors that have run. A turn keeps a copy of its
	// masked text for the whole of one stage, so a detector converts the
	// bytes to a string once instead of once per value it finds.
	stage int
}

// scanTurn is one turn of the conversation.
type scanTurn struct {
	text          string
	work          []byte
	replacements  []replacement
	snapshot      string
	snapshotStage int
	runs          []run
	runsReady     bool
	mixed         []word
	mixedReady    bool
	mixedStale    bool
	facts         *analysis
}

// replacement is one label written over one span of a turn.
type replacement struct {
	start, end int
	label      string
}

// turnFinding is a finding with the turn it came from, which is used to sort
// the findings of one call into text order.
type turnFinding struct {
	turn    int
	finding Finding
}

// newScan prepares a call. It copies the label maps it is given, so it can
// change them without touching the session.
func newScan(policy *Policy, turns []string, labels map[Kind]map[string]int, originals map[string]string) *scan {
	st := &scan{
		policy:    policy,
		turns:     make([]scanTurn, len(turns)),
		labels:    make(map[Kind]map[string]int, len(labels)),
		originals: make(map[string]string, len(originals)),
	}
	for kind, values := range labels {
		st.labels[kind] = maps.Clone(values)
	}

	maps.Copy(st.originals, originals)

	for index, text := range turns {
		st.turns[index] = scanTurn{text: text, work: []byte(text)}
	}

	return st
}

// beginStage starts a detector. Each turn keeps one copy of its masked text
// for the stage, because a detector reads the text many times and a copy per
// read costs more than the match itself.
func (st *scan) beginStage() {
	st.stage++
}

// mixedWordsOf returns the words of a turn that hold a letter and a digit,
// built once and rebuilt after a value is masked.
func (st *scan) mixedWordsOf(turn int) []word {
	t := &st.turns[turn]
	if !t.mixedReady || t.mixedStale {
		t.mixed = mixedWords(st.masked(turn))
		t.mixedReady, t.mixedStale = true, false
	}

	return t.mixed
}

// masked returns a turn with every claimed value replaced by a '#'. A '#'
// ends a run of numbers and does not match a letter, so it separates a
// claimed value from the text around it.
func (st *scan) masked(turn int) string {
	t := &st.turns[turn]
	if t.snapshotStage != st.stage {
		t.snapshot = string(t.work)
		t.snapshotStage = st.stage
	}

	return t.snapshot
}

// runsOf returns the number runs of a turn. The runs are shared by the card,
// national and phone detectors, and are built again only after a value is
// masked.
func (st *scan) runsOf(turn int) []run {
	t := &st.turns[turn]
	if !t.runsReady {
		t.runs = runsIn(t.text)
		t.runsReady = true
	}

	return t.runs
}

// factsOf returns the words and flags of a turn, which one scan collects for
// every detector.
func (st *scan) factsOf(turn int) *analysis {
	t := &st.turns[turn]
	if t.facts == nil {
		t.facts = analyse(t.text)
	}

	return t.facts
}

// hasNumbers reports whether a turn can hold a number at all, either as
// digits or as words. A text without numbers skips the number detectors.
func (st *scan) hasNumbers(turn int) bool {
	facts := st.factsOf(turn)
	return facts.hasDigit || facts.has(keywordNumberWord)
}

// mask marks [start,end) of a turn as spoken for. The word and run lists of
// the turn are rebuilt when a detector next asks for them, because a value
// that is masked ends the run it was part of.
func (st *scan) mask(turn, start, end int) {
	turnState := &st.turns[turn]
	turnState.mixedStale = true

	for index := start; index < end; index++ {
		st.turns[turn].work[index] = '#'
	}
}

// label returns the label for a value, giving a new value the next number for
// its kind.
func (st *scan) label(kind Kind, value string) string {
	values := st.labels[kind]
	if values == nil {
		values = map[string]int{}
		st.labels[kind] = values
	}

	number, seen := values[value]
	if !seen {
		number = len(values) + 1
		values[value] = number
	}

	return kind.label(number)
}

// plan returns the action for a kind, and the label for a value when the
// action is Mask.
func (st *scan) plan(kind Kind, value string) (Action, string) {
	action := st.policy.ActionFor(kind)
	if action != Mask {
		return action, ""
	}

	return Mask, st.label(kind, value)
}

// claim records one value at [start,end) of a turn. A span that a detector
// earlier in the same stage already wrote is skipped, because the detector
// read the text as it was when the stage began.
func (st *scan) claim(turn, start, end int, kind Kind, value string) {
	if st.claimed(turn, start, end) {
		return
	}

	action, label := st.plan(kind, value)
	st.place(turn, start, end, kind, action, label)

	if action == Mask {
		st.remember(label, st.turns[turn].text[start:end])
	}
}

// place records one span of a value. A value that spans several turns gives
// one call per turn.
func (st *scan) place(turn, start, end int, kind Kind, action Action, label string) {
	if st.claimed(turn, start, end) {
		return
	}

	st.mask(turn, start, end)

	if action == Allow {
		return
	}

	finding := Finding{Kind: kind, Label: label, Action: action, Start: start, End: end}

	st.findings = append(st.findings, turnFinding{turn: turn, finding: finding})
	if action == Mask {
		st.turns[turn].replacements = append(
			st.turns[turn].replacements,
			replacement{start: start, end: end, label: label},
		)
	}

	if action == Block && !slices.Contains(st.blocked, kind) {
		st.blocked = append(st.blocked, kind)
	}
}

// wroteLabelIn reports whether text holds a label of this kind that this
// session wrote. A label the user typed does not count, because the session
// does not know which value it stands for.
func (st *scan) wroteLabelIn(kind Kind, text string) bool {
	wanted := kind.String()

	for index := 0; index < len(text); {
		at := strings.IndexByte(text[index:], '[')
		if at < 0 {
			return false
		}

		at += index

		length := labelLength(text[at:])
		if length > 0 {
			label := text[at : at+length]
			if labelKind(label) == wanted {
				if _, known := st.originals[label]; known {
					return true
				}
			}

			index = at + length

			continue
		}

		index = at + 1
	}

	return false
}

// claimed reports whether any byte of a span already carries a mask, which
// means another detector found the same text in this stage.
func (st *scan) claimed(turn, start, end int) bool {
	return bytes.IndexByte(st.turns[turn].work[start:end], '#') >= 0
}

// remember keeps the text that Restore puts back for a label.
func (st *scan) remember(label, value string) {
	if _, seen := st.originals[label]; !seen {
		st.originals[label] = value
	}
}

// render returns the redacted turns.
func (st *scan) render() []string {
	outputs := make([]string, len(st.turns))
	for index, turn := range st.turns {
		outputs[index] = apply(turn.text, turn.replacements)
	}

	return outputs
}

// ordered returns the findings of the call in text order.
func (st *scan) ordered() []Finding {
	slices.SortStableFunc(st.findings, func(a, b turnFinding) int {
		if a.turn != b.turn {
			return a.turn - b.turn
		}

		return a.finding.Start - b.finding.Start
	})

	findings := make([]Finding, len(st.findings))
	for index, each := range st.findings {
		findings[index] = each.finding
	}

	return findings
}

// copyLabels returns a deep copy of the label numbers of a session.
func copyLabels(labels map[Kind]map[string]int) map[Kind]map[string]int {
	copied := make(map[Kind]map[string]int, len(labels))
	for kind, values := range labels {
		copied[kind] = maps.Clone(values)
	}

	return copied
}

// apply writes the labels over the text in one pass. A replacement that
// overlaps an earlier one is skipped, which keeps a value inside another
// value from corrupting the output.
func apply(text string, replacements []replacement) string {
	if len(replacements) == 0 {
		return text
	}

	slices.SortStableFunc(replacements, func(a, b replacement) int { return a.start - b.start })

	var builder strings.Builder
	builder.Grow(len(text))

	done := 0
	for _, each := range replacements {
		if each.start < done {
			continue
		}

		builder.WriteString(text[done:each.start])
		builder.WriteString(each.label)
		done = each.end
	}

	builder.WriteString(text[done:])

	return builder.String()
}
