package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	redact "github.com/rezaulhreza/llm-redact-go"
)

func TestDefaultConfig(t *testing.T) {
	t.Parallel()

	cfg, err := loadConfig("")
	if err != nil {
		t.Fatalf("loadConfig() error = %v", err)
	}

	if cfg.Listen != "127.0.0.1:8787" {
		t.Errorf("listen = %q, want 127.0.0.1:8787", cfg.Listen)
	}

	if cfg.Upstreams["anthropic"] != "https://api.anthropic.com" {
		t.Errorf("anthropic upstream = %q", cfg.Upstreams["anthropic"])
	}

	if len(cfg.Policy.Block) != 1 || cfg.Policy.Block[0] != "secrets" {
		t.Errorf("block = %v, want [secrets]", cfg.Policy.Block)
	}

	if cfg.Uninspectable != "block" {
		t.Errorf("uninspectable = %q, want block", cfg.Uninspectable)
	}

	if cfg.Attachments != "block" {
		t.Errorf("attachments = %q, want block", cfg.Attachments)
	}

	policy, err := cfg.policy()
	if err != nil {
		t.Fatalf("policy() error = %v", err)
	}

	if got := policy.ActionFor(redact.GitHubToken); got != redact.Block {
		t.Errorf("GitHub token action = %v, want block", got)
	}

	if got := policy.ActionFor(redact.Email); got != redact.Mask {
		t.Errorf("email action = %v, want mask", got)
	}
}

func TestLoadFixture(t *testing.T) {
	t.Parallel()

	cfg, err := loadConfig(filepath.Join("..", "..", "testdata", "config.yaml"))
	if err != nil {
		t.Fatalf("loadConfig() error = %v", err)
	}

	if got := cfg.Upstreams["openrouter"]; got != "https://openrouter.ai/api" {
		t.Errorf("openrouter upstream = %q, want the API prefix", got)
	}

	if got := cfg.Upstreams["ollama"]; got != "http://localhost:11434" {
		t.Errorf("ollama upstream = %q, want the local address", got)
	}

	if got := cfg.Upstreams["opencode"]; got != "https://opencode.ai/inference/go/openai" {
		t.Errorf("opencode upstream = %q, want the OpenAI-compatible prefix", got)
	}

	policy, err := cfg.policy()
	if err != nil {
		t.Fatalf("policy() error = %v", err)
	}

	for _, kind := range redact.Secrets() {
		if got := policy.ActionFor(kind); got != redact.Block {
			t.Errorf("%s action = %v, want block", kind, got)
		}
	}

	if got := policy.ActionFor(redact.Email); got != redact.Mask {
		t.Errorf("email action = %v, want mask", got)
	}
}

func TestConfigOverrides(t *testing.T) {
	t.Parallel()

	path := writeConfig(t, `
listen: 127.0.0.1:9999
uninspectable: allow
attachments: allow
upstreams:
  local: http://localhost:11434
policy:
  default: audit
  block: []
  allow: [email, personal_data]
`)

	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatalf("loadConfig() error = %v", err)
	}

	if cfg.Uninspectable != "allow" {
		t.Errorf("uninspectable = %q, want allow", cfg.Uninspectable)
	}

	if cfg.Attachments != "allow" {
		t.Errorf("attachments = %q, want allow", cfg.Attachments)
	}

	if cfg.Listen != "127.0.0.1:9999" {
		t.Errorf("listen = %q, want 127.0.0.1:9999", cfg.Listen)
	}

	if len(cfg.Upstreams) != 1 || cfg.Upstreams["local"] == "" {
		t.Errorf("upstreams = %v, want only the local route", cfg.Upstreams)
	}

	policy, err := cfg.policy()
	if err != nil {
		t.Fatalf("policy() error = %v", err)
	}

	if got := policy.ActionFor(redact.GitHubToken); got != redact.Audit {
		t.Errorf("token action = %v, want audit", got)
	}

	if got := policy.ActionFor(redact.Email); got != redact.Allow {
		t.Errorf("email action = %v, want allow", got)
	}
}

func TestConfigErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		body string
		want string
	}{
		{
			name: "unknown key",
			body: "listen: 127.0.0.1:8787\nmystery: true\n",
			want: "mystery",
		},
		{
			name: "unknown policy key",
			body: "policy:\n  mystery: true\n",
			want: "mystery",
		},
		{
			name: "unknown attachments",
			body: "attachments: maybe\n",
			want: "maybe",
		},
		{
			name: "unknown uninspectable",
			body: "uninspectable: maybe\n",
			want: "maybe",
		},
		{
			name: "unknown kind",
			body: "policy:\n  block: [not_a_kind]\n",
			want: "not_a_kind",
		},
		{
			name: "unknown action",
			body: "policy:\n  default: maskk\n",
			want: "maskk",
		},
		{
			name: "no upstreams",
			body: "upstreams: {}\n",
			want: "upstreams",
		},
		{
			name: "all interfaces",
			body: "listen: 0.0.0.0:8787\n",
			want: "0.0.0.0",
		},
		{
			name: "empty host",
			body: "listen: :8787\n",
			want: "127.0.0.1",
		},
		{
			name: "no port",
			body: "listen: 127.0.0.1\n",
			want: "host:port",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			_, err := loadConfig(writeConfig(t, test.body))
			if err == nil {
				t.Fatal("loadConfig() error = nil, want an error")
			}

			if !strings.Contains(err.Error(), test.want) {
				t.Errorf("loadConfig() error = %q, want it to name %q", err, test.want)
			}
		})
	}
}

func TestConfigMissingFile(t *testing.T) {
	t.Parallel()

	if _, err := loadConfig(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("loadConfig() error = nil, want an error")
	}
}

// writeConfig writes one YAML body to a temporary file.
func writeConfig(t *testing.T, body string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	return path
}

func TestConfigListenHosts(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		listen  string
		wantErr bool
	}{
		{name: "ipv4 loopback", listen: "127.0.0.1:8787"},
		{name: "ipv6 loopback", listen: "\"[::1]:8787\""},
		{name: "localhost", listen: "localhost:8787"},
		{name: "lan address", listen: "192.168.1.5:8787", wantErr: true},
		{name: "all interfaces", listen: "0.0.0.0:8787", wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			_, err := loadConfig(writeConfig(t, "listen: "+test.listen+"\n"))

			if test.wantErr {
				if err == nil {
					t.Fatal("loadConfig() error = nil, want an error")
				}

				for _, allowed := range []string{"127.0.0.1", "::1", "localhost"} {
					if !strings.Contains(err.Error(), allowed) {
						t.Errorf("error = %q, want it to name %s", err, allowed)
					}
				}

				return
			}

			if err != nil {
				t.Errorf("loadConfig() error = %v, want the address accepted", err)
			}
		})
	}
}

func TestReadConfigSkipsListenValidation(t *testing.T) {
	t.Parallel()

	cfg, err := readConfig(writeConfig(t, "listen: 0.0.0.0:8787\n"))
	if err != nil {
		t.Fatalf("readConfig() error = %v", err)
	}

	cfg.Listen = "127.0.0.1:8787"

	if err := cfg.validate(); err != nil {
		t.Errorf("validate() error = %v, want the overridden address accepted", err)
	}
}
