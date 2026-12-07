package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/rezaulhreza/llm-redact-go/gateway"
)

// runServe runs the proxy until a signal arrives.
func runServe(args []string, stderr io.Writer) int {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	flags.SetOutput(stderr)

	configPath := flags.String("config", "", "YAML config file")
	listen := flags.String("listen", "", "listen address, for example 127.0.0.1:8787")

	flags.Usage = func() {
		_, _ = fmt.Fprintln(stderr, "Usage: llm-redact serve [-config file] [-listen addr]")

		flags.PrintDefaults()
	}

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}

		return 2
	}

	if flags.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "llm-redact serve: take no arguments after the flags")

		return 2
	}

	cfg, err := readConfig(*configPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "llm-redact serve: %v\n", err)

		return 2
	}

	if *listen != "" {
		cfg.Listen = *listen
	}

	// Validate once, after the override, so a file with a bad address is
	// still usable with a good -listen flag.
	if err := cfg.validate(); err != nil {
		message := err.Error()
		if *configPath != "" {
			message = "config " + *configPath + ": " + message
		}

		_, _ = fmt.Fprintf(stderr, "llm-redact serve: %s\n", message)

		return 2
	}

	policy, err := cfg.policy()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "llm-redact serve: %v\n", err)

		return 2
	}

	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	proxy, err := gateway.New(gateway.Config{
		Upstreams:          cfg.Upstreams,
		Policy:             policy,
		Logger:             logger,
		AllowUninspectable: cfg.Uninspectable == settingAllow,
		AllowAttachments:   cfg.Attachments == settingAllow,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "llm-redact serve: %v\n", err)

		return 2
	}

	server := &http.Server{
		Addr:    cfg.Listen,
		Handler: proxy,
		// A slow client must not hold a connection open before it sends
		// headers. There is no write timeout, because a stream can stay open
		// for a long answer.
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	serveErr := make(chan error, 1)

	go func() {
		serveErr <- server.ListenAndServe()
	}()

	_, _ = fmt.Fprintf(stderr, "llm-redact: listening on %s\n", cfg.Listen)

	select {
	case err := <-serveErr:
		if errors.Is(err, http.ErrServerClosed) {
			return 0
		}

		_, _ = fmt.Fprintf(stderr, "llm-redact serve: %v\n", err)

		return 1
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		if err := server.Shutdown(shutdown); err != nil {
			_, _ = fmt.Fprintf(stderr, "llm-redact serve: %v\n", err)

			return 1
		}

		return 0
	}
}
