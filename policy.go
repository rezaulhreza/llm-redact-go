package redact

import (
	"maps"
	"strconv"
)

// Action says what a Policy does with one kind of value.
type Action int

// The actions a Policy can take. The zero value is Mask, so an unconfigured
// policy redacts rather than passes text through.
const (
	// Mask replaces values of the kind with a label.
	Mask Action = iota
	// Allow leaves values of the kind in the text and reports nothing.
	Allow
	// Block stops the call with a *BlockedError.
	Block
	// Audit reports values of the kind and leaves the text unchanged.
	Audit
)

// String returns the action as text, such as "mask".
func (action Action) String() string {
	switch action {
	case Allow:
		return "allow"
	case Mask:
		return "mask"
	case Block:
		return "block"
	case Audit:
		return "audit"
	}

	return "action(" + strconv.Itoa(int(action)) + ")"
}

// Policy decides what happens to each kind of value. A new Policy masks every
// kind except the ones it is told about.
//
// Configure a Policy once, then create Sessions from it. The methods change
// the policy and return it, so calls can be chained. A Policy is not safe for
// concurrent use while it is being configured; a Session copies the policy
// when it is created, so later changes to a Policy do not affect existing
// sessions.
type Policy struct {
	actions map[Kind]Action
}

// NewPolicy returns a policy that masks every kind.
func NewPolicy() *Policy {
	return &Policy{}
}

// Mask replaces values of the kinds with labels. It is the default.
func (policy *Policy) Mask(kinds ...Kind) *Policy {
	return policy.set(Mask, kinds)
}

// Block makes a session stop with a *BlockedError when it finds a value of
// one of the kinds.
func (policy *Policy) Block(kinds ...Kind) *Policy {
	return policy.set(Block, kinds)
}

// Allow leaves values of the kinds in the text and reports nothing.
func (policy *Policy) Allow(kinds ...Kind) *Policy {
	return policy.set(Allow, kinds)
}

// Audit reports values of the kinds and leaves the text unchanged.
func (policy *Policy) Audit(kinds ...Kind) *Policy {
	return policy.set(Audit, kinds)
}

// ActionFor returns the action for one kind.
func (policy *Policy) ActionFor(kind Kind) Action {
	if action, set := policy.actions[kind]; set {
		return action
	}

	return Mask
}

// Session starts a session with a copy of the policy. Use one session per
// conversation, so labels are numbered per conversation.
func (policy *Policy) Session() *Session {
	return newSession(policy.copy())
}

// set records one action for each kind. The map is created on the first
// change, so a zero Policy is ready to use.
func (policy *Policy) set(action Action, kinds []Kind) *Policy {
	if policy.actions == nil {
		policy.actions = map[Kind]Action{}
	}

	for _, kind := range kinds {
		policy.actions[kind] = action
	}

	return policy
}

// copy returns a policy with its own map, so a session keeps the settings it
// started with.
func (policy *Policy) copy() *Policy {
	actions := make(map[Kind]Action, len(policy.actions))
	maps.Copy(actions, policy.actions)

	return &Policy{actions: actions}
}
