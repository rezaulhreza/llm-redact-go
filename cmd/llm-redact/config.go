package main

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	redact "github.com/rezaulhreza/llm-redact-go"
	"go.yaml.in/yaml/v3"
)

// The two values that the block-or-allow settings take.
const (
	settingBlock = "block"
	settingAllow = "allow"
)

// config is the YAML file that serve and check read.
type config struct {
	Listen        string            `yaml:"listen"`
	Upstreams     map[string]string `yaml:"upstreams"`
	Policy        policyConfig      `yaml:"policy"`
	Uninspectable string            `yaml:"uninspectable"`
	Attachments   string            `yaml:"attachments"`
}

// policyConfig names one action for a default and for groups of kinds.
type policyConfig struct {
	Default string   `yaml:"default"`
	Block   []string `yaml:"block"`
	Allow   []string `yaml:"allow"`
	Audit   []string `yaml:"audit"`
}

// defaultConfig is used when no file is given, and for every field that a
// file leaves out. A local address is the default, never all interfaces.
func defaultConfig() config {
	return config{
		Listen: "127.0.0.1:8787",
		Upstreams: map[string]string{
			"anthropic": "https://api.anthropic.com",
			"openai":    "https://api.openai.com",
		},
		Policy: policyConfig{
			Default: "mask",
			Block:   []string{"secrets"},
		},
		Uninspectable: settingBlock,
		Attachments:   settingBlock,
	}
}

// loadConfig reads a YAML file over the defaults and validates the result.
// An empty path returns the defaults.
func loadConfig(path string) (config, error) {
	cfg, err := readConfig(path)
	if err != nil {
		return config{}, err
	}

	if err := cfg.validate(); err != nil {
		if path == "" {
			return config{}, err
		}

		return config{}, fmt.Errorf("config %s: %w", path, err)
	}

	return cfg, nil
}

// readConfig reads and merges a YAML file without validating it, so serve can
// apply the -listen override and validate once.
func readConfig(path string) (config, error) {
	cfg := defaultConfig()

	if path == "" {
		return cfg, nil
	}

	data, err := os.ReadFile(path) //nolint:gosec // the user names the config file
	if err != nil {
		return config{}, fmt.Errorf("config %s: %w", path, err)
	}

	var raw config

	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)

	if err := decoder.Decode(&raw); err != nil {
		return config{}, fmt.Errorf("config %s: %w", path, err)
	}

	// A field that the file leaves out keeps its default. An explicit empty
	// list clears a default list.
	if raw.Listen != "" {
		cfg.Listen = raw.Listen
	}

	if raw.Upstreams != nil {
		cfg.Upstreams = raw.Upstreams
	}

	if raw.Uninspectable != "" {
		cfg.Uninspectable = raw.Uninspectable
	}

	if raw.Attachments != "" {
		cfg.Attachments = raw.Attachments
	}

	if raw.Policy.Default != "" {
		cfg.Policy.Default = raw.Policy.Default
	}

	if raw.Policy.Block != nil {
		cfg.Policy.Block = raw.Policy.Block
	}

	if raw.Policy.Allow != nil {
		cfg.Policy.Allow = raw.Policy.Allow
	}

	if raw.Policy.Audit != nil {
		cfg.Policy.Audit = raw.Policy.Audit
	}

	return cfg, nil
}

// validate checks the listen address and every policy name.
func (cfg config) validate() error {
	host, port, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen %q is not host:port", cfg.Listen)
	}

	if port == "" {
		return fmt.Errorf("listen %q has no port", cfg.Listen)
	}

	switch host {
	case "127.0.0.1", "::1", "localhost":
	default:
		return fmt.Errorf("listen %q must use 127.0.0.1, ::1 or localhost", cfg.Listen)
	}

	if len(cfg.Upstreams) == 0 {
		return errors.New("upstreams must name at least one route")
	}

	if cfg.Uninspectable != settingBlock && cfg.Uninspectable != settingAllow {
		return fmt.Errorf("uninspectable %q must be block or allow", cfg.Uninspectable)
	}

	if cfg.Attachments != settingBlock && cfg.Attachments != settingAllow {
		return fmt.Errorf("attachments %q must be block or allow", cfg.Attachments)
	}

	if _, err := parseAction(cfg.Policy.Default); err != nil {
		return fmt.Errorf("policy.default: %w", err)
	}

	for _, group := range []struct {
		name  string
		names []string
	}{
		{name: "policy.block", names: cfg.Policy.Block},
		{name: "policy.allow", names: cfg.Policy.Allow},
		{name: "policy.audit", names: cfg.Policy.Audit},
	} {
		if err := checkKindNames(group.names); err != nil {
			return fmt.Errorf("%s: %w", group.name, err)
		}
	}

	return nil
}

// policy builds the redaction policy from the names in the config.
func (cfg config) policy() (*redact.Policy, error) {
	defaultAction, err := parseAction(cfg.Policy.Default)
	if err != nil {
		return nil, fmt.Errorf("policy.default: %w", err)
	}

	policy := redact.NewPolicy()
	setDefault(policy, defaultAction)

	if err := applyNames(policy, redact.Block, cfg.Policy.Block); err != nil {
		return nil, fmt.Errorf("policy.block: %w", err)
	}

	if err := applyNames(policy, redact.Allow, cfg.Policy.Allow); err != nil {
		return nil, fmt.Errorf("policy.allow: %w", err)
	}

	if err := applyNames(policy, redact.Audit, cfg.Policy.Audit); err != nil {
		return nil, fmt.Errorf("policy.audit: %w", err)
	}

	return policy, nil
}

// setDefault applies one action to every kind.
func setDefault(policy *redact.Policy, action redact.Action) {
	switch action {
	case redact.Mask:
		policy.Mask(redact.Kinds()...)
	case redact.Block:
		policy.Block(redact.Kinds()...)
	case redact.Allow:
		policy.Allow(redact.Kinds()...)
	case redact.Audit:
		policy.Audit(redact.Kinds()...)
	}
}

// parseAction reads an action name.
func parseAction(name string) (redact.Action, error) {
	switch name {
	case "mask":
		return redact.Mask, nil
	case settingBlock:
		return redact.Block, nil
	case settingAllow:
		return redact.Allow, nil
	case "audit":
		return redact.Audit, nil
	}

	return redact.Mask, fmt.Errorf("unknown action %q, want mask, block, allow or audit", name)
}

// applyNames applies one action to every kind named in names.
func applyNames(policy *redact.Policy, action redact.Action, names []string) error {
	kinds, err := kindsFor(names)
	if err != nil {
		return err
	}

	switch action {
	case redact.Mask:
		policy.Mask(kinds...)
	case redact.Block:
		policy.Block(kinds...)
	case redact.Allow:
		policy.Allow(kinds...)
	case redact.Audit:
		policy.Audit(kinds...)
	}

	return nil
}

// kindsFor returns the kinds named by a list of kind names and group names.
func kindsFor(names []string) ([]redact.Kind, error) {
	groups := kindGroups()

	kinds := make([]redact.Kind, 0, len(names))

	for _, name := range names {
		group, found := groups[name]
		if !found {
			return nil, fmt.Errorf("unknown kind %q", name)
		}

		kinds = append(kinds, group...)
	}

	return kinds, nil
}

// checkKindNames reports the first name that is not a kind or a group.
func checkKindNames(names []string) error {
	groups := kindGroups()

	for _, name := range names {
		if _, found := groups[name]; !found {
			return fmt.Errorf("unknown kind %q, want one of %s", name, strings.Join(groupNames(groups), ", "))
		}
	}

	return nil
}

// kindGroups maps every kind name and group name to the kinds it stands for.
func kindGroups() map[string][]redact.Kind {
	groups := map[string][]redact.Kind{
		"secrets":          redact.Secrets(),
		"personal_data":    redact.PersonalData(),
		"national_ids":     redact.NationalIDs(),
		"travel_documents": redact.TravelDocuments(),
	}

	for _, kind := range redact.Kinds() {
		groups[kind.String()] = []redact.Kind{kind}
	}

	return groups
}

// groupNames returns the group names in a stable order.
func groupNames(groups map[string][]redact.Kind) []string {
	names := make([]string, 0, 4)

	for _, name := range []string{"secrets", "personal_data", "national_ids", "travel_documents"} {
		if _, found := groups[name]; found {
			names = append(names, name)
		}
	}

	return names
}
