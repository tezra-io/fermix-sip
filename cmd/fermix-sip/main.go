// Command fermix-sip is the telephone on a phone call the Fermix daemon
// places: it places one call through the carrier connection the daemon
// names and carries that call's audio and keys, speaking the daemon's NDJSON
// protocol (protocol/PROTOCOL.md) on stdin and stdout.
//
// With no arguments it serves the protocol. --version prints one line.
// Any other argument exits 2. stderr is not part of the channel.
//
// Exit status: 0 after failed or ended, 1 after error (or when stdout
// fails, with nowhere to report it), 2 for a usage error.
package main

import (
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/tezra-io/fermix-sip/internal/session"
	"github.com/tezra-io/fermix-sip/internal/sipcall"
	"github.com/tezra-io/fermix-sip/internal/version"
)

// exitUsage is the status for arguments the daemon never passes.
const exitUsage = 2

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	switch {
	case len(args) == 0:
		return serve()
	case len(args) == 1 && args[0] == "--version":
		fmt.Printf("fermix-sip %s\n", version.Helper)
		return 0
	}
	fmt.Fprintf(os.Stderr, "fermix-sip: unexpected arguments: %s\n", strings.Join(args, " "))
	fmt.Fprintln(os.Stderr, "usage: fermix-sip [--version]  (speaks NDJSON on stdin/stdout)")
	return exitUsage
}

func serve() int {
	slog.SetDefault(slog.New(slog.DiscardHandler))
	sipcall.Quiet()
	// A write to a closed stdout fails with EPIPE instead of killing the
	// process, so the call is still ended when the daemon is gone.
	signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	return session.Run(session.Config{
		In:      os.Stdin,
		Out:     os.Stdout,
		Start:   sipcall.Start,
		Signals: stop,
	})
}
