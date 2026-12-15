package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/dnoe/joinlint/pkg/barrier"
	"github.com/dnoe/joinlint/pkg/ir"
	"github.com/dnoe/joinlint/pkg/spec"
)

const Version = "0.1.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	switch args[0] {
	case "validate":
		return runValidate(args[1:], stdout, stderr)
	case "key-test":
		return runKeyTest(args[1:], stdout, stderr)
	case "sim":
		return runSim(args[1:], stdout, stderr)
	case "mcp":
		if err := serveMCP(stdin, stdout); err != nil {
			fmt.Fprintf(stderr, "joinlint mcp error: %v\n", err)
			return 1
		}
		return 0
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "joinlint v%s\n", Version)
		return 0
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `joinlint v%s — Zero-Float Cross-Protocol Webhook Barrier Validator, Timeline Simulator & MCP Server

Usage:
  joinlint validate [--require-target-url] <barrier.yaml|json> [...]
  joinlint key-test [--expect-equal] [--json] <barrier.yaml|json> <key1> [key2...]
  joinlint sim      [--barrier <barrier.yaml>] [--json] <suite.yaml|json>
  joinlint mcp
  joinlint version
`, Version)
}

func runValidate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	requireTarget := fs.Bool("require-target-url", false, "require emit.target_url on every barrier")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(stderr, "usage: joinlint validate [--require-target-url] <barrier.yaml|json> [...]")
		return 2
	}
	lim := barrier.UnlimitedLimits(*requireTarget)
	var results []map[string]any
	for _, p := range fs.Args() {
		raw, err := os.ReadFile(p)
		if err != nil {
			fmt.Fprintf(stderr, "read %s: %v\n", p, err)
			return 1
		}
		cb, err := barrier.Compile(raw, lim)
		if err != nil {
			fmt.Fprintf(stderr, "INVALID (%s): %v\n", p, err)
			return 1
		}
		results = append(results, map[string]any{
			"file":            p,
			"valid":           true,
			"name":            cb.Name,
			"ttl_sec":         cb.TTLSec,
			"slots":           len(cb.Slots),
			"quorum_mode":     cb.QuorumMode,
			"reconcile_rules": len(cb.Reconcile),
		})
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if len(results) == 1 {
		_ = enc.Encode(results[0])
	} else {
		_ = enc.Encode(map[string]any{"valid": true, "barriers": results})
	}
	return 0
}

func runKeyTest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("key-test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	expectEqual := fs.Bool("expect-equal", false, "fail if normalized keys do not all match")
	asJSON := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() < 2 {
		fmt.Fprintln(stderr, "usage: joinlint key-test [--expect-equal] [--json] <barrier.yaml|json> <key1> [key2...]")
		return 2
	}
	raw, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "read %s: %v\n", fs.Arg(0), err)
		return 1
	}
	cb, err := barrier.Compile(raw, barrier.UnlimitedLimits(false))
	if err != nil {
		fmt.Fprintf(stderr, "INVALID barrier: %v\n", err)
		return 1
	}

	type item struct {
		Raw        string `json:"raw"`
		Normalized string `json:"normalized,omitempty"`
		Error      string `json:"error,omitempty"`
	}
	var out []item
	var firstNorm string
	allEqual := true
	hasErr := false
	for i, rk := range fs.Args()[1:] {
		nk, err := cb.NormalizeKey(rk)
		if err != nil {
			hasErr = true
			allEqual = false
			out = append(out, item{Raw: rk, Error: err.Error()})
			continue
		}
		if i == 0 {
			firstNorm = nk
		} else if nk != firstNorm {
			allEqual = false
		}
		out = append(out, item{Raw: rk, Normalized: nk})
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"barrier":   cb.Name,
			"all_equal": allEqual && !hasErr,
			"keys":      out,
		})
	} else {
		for _, it := range out {
			if it.Error != "" {
				fmt.Fprintf(stdout, "%q -> ERROR: %s\n", it.Raw, it.Error)
			} else {
				fmt.Fprintf(stdout, "%q -> %q\n", it.Raw, it.Normalized)
			}
		}
		fmt.Fprintf(stdout, "all_equal=%v\n", allEqual && !hasErr)
	}
	if hasErr || (*expectEqual && !allEqual) {
		return 1
	}
	return 0
}

func runSim(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sim", flag.ContinueOnError)
	fs.SetOutput(stderr)
	barrierPath := fs.String("barrier", "", "optional path to barrier spec overriding suite.barrier / suite.barrier_file")
	asJSON := fs.Bool("json", false, "output structured JSON simulation report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: joinlint sim [--barrier <barrier.yaml>] [--json] <suite.yaml|json>")
		return 2
	}
	suitePath := fs.Arg(0)
	suiteRaw, err := os.ReadFile(suitePath)
	if err != nil {
		fmt.Fprintf(stderr, "read suite %s: %v\n", suitePath, err)
		return 1
	}

	var barrierBytes []byte
	if strings.TrimSpace(*barrierPath) != "" {
		barrierBytes, err = os.ReadFile(*barrierPath)
		if err != nil {
			fmt.Fprintf(stderr, "read barrier %s: %v\n", *barrierPath, err)
			return 1
		}
	} else {
		canonSuite, err := spec.NormalizeToJSON(suiteRaw)
		if err != nil {
			fmt.Fprintf(stderr, "parse suite: %v\n", err)
			return 1
		}
		suiteVal, err := ir.DecodeJSON(canonSuite)
		if err != nil || suiteVal.Kind != ir.KindObject {
			fmt.Fprintf(stderr, "invalid suite object\n")
			return 1
		}
		if bv, ok := suiteVal.Get("barrier"); ok {
			barrierBytes, err = ir.EncodeJSON(bv, false)
			if err != nil {
				fmt.Fprintf(stderr, "encode embedded barrier: %v\n", err)
				return 1
			}
		} else if bf, ok := suiteVal.Get("barrier_file"); ok && bf.Kind == ir.KindString {
			rel := strings.TrimSpace(bf.Str)
			if !filepath.IsAbs(rel) {
				rel = filepath.Join(filepath.Dir(suitePath), rel)
			}
			barrierBytes, err = os.ReadFile(rel)
			if err != nil {
				fmt.Fprintf(stderr, "read barrier_file %s: %v\n", rel, err)
				return 1
			}
		} else {
			fmt.Fprintln(stderr, "suite must include barrier, barrier_file, or --barrier")
			return 2
		}
	}

	rep, err := barrier.SimulateTimeline(barrierBytes, suiteRaw, barrier.UnlimitedLimits(false))
	if err != nil {
		fmt.Fprintf(stderr, "SIM ERROR: %v\n", err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		for _, st := range rep.Steps {
			fmt.Fprintf(stdout, "[step %d @ +%ds] op=%s slot=%s key=%s -> status=%s emitted=%d\n",
				st.StepIndex, st.OffsetSec, st.Op, st.Slot, st.NormalizedKey, st.Status, len(st.Emissions))
			if st.AssertionError != "" {
				fmt.Fprintf(stdout, "  FAIL: %s\n", st.AssertionError)
			}
		}
		fmt.Fprintf(stdout, "barrier=%s passed=%v steps=%d emitted=%d failures=%d\n",
			rep.BarrierName, rep.Passed, rep.StepCount, rep.TotalEmitted, rep.FailureCount)
	}
	if !rep.Passed {
		return 1
	}
	return 0
}
