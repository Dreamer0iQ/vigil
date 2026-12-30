//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"vigil/internal/app"
	"vigil/internal/cli"
	"vigil/internal/core"
	"vigil/internal/hub"
	"vigil/internal/store"
)

// --- vigil chain verify <node-id> ---

const hubNodePubkeyBaselinePrefix = "hub:node_pubkey:"

func runChain(cfgPath string, args []string) error {
	if len(args) == 0 || isHelpFlag(args[0]) || strings.EqualFold(args[0], "help") {
		fmt.Fprintln(os.Stdout, "Usage: vigil chain verify <node-id> [--since-seq <N>] [--allow-truncated]")
		fmt.Fprintln(os.Stdout)
		fmt.Fprintln(os.Stdout, "Verify Ed25519 signatures and hash-chain continuity of event_chain rows for a node.")
		if len(args) == 0 {
			return fmt.Errorf("usage: vigil chain verify <node-id> [--since-seq <N>]")
		}
		return nil
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	switch sub {
	case "verify":
		return runChainVerify(cfgPath, args[1:])
	default:
		return fmt.Errorf("unknown chain subcommand %q (usage: vigil chain verify <node-id> [--since-seq <N>])", args[0])
	}
}

func findFirstValidTailSeq(pub ed25519.PublicKey, events []core.SignedEvent) int64 {
	if len(events) < 2 {
		return 0
	}
	if hub.VerifyEventSignature(pub, events[len(events)-1]) != nil {
		return 0
	}
	idx := sort.Search(len(events), func(i int) bool {
		return hub.VerifyEventSignature(pub, events[i]) == nil
	})
	if idx < len(events) && events[idx].Seq > 1 {
		return events[idx].Seq
	}
	return 0
}

func runChainVerify(cfgPath string, args []string) error {
	const usage = "usage: vigil chain verify <node-id> [--since-seq <N>] [--allow-truncated]"
	var (
		nodeID   string
		sinceSeq int64
	)
	requireGenesis := true
	for i := 0; i < len(args); i++ {
		a := strings.TrimSpace(args[i])
		switch {
		case isHelpFlag(a):
			fmt.Fprintln(os.Stdout, "Usage: vigil chain verify <node-id> [--since-seq <N>] [--allow-truncated]")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Verify every Ed25519 signature and hash link in event_chain for <node-id> against its pinned public key.")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Flags:")
			fmt.Fprintln(os.Stdout, "  --since-seq <N>      Verify events starting from seq >= N (skips genesis check when N > 1)")
			fmt.Fprintln(os.Stdout, "  --allow-truncated    Allow verification when seq 1 is absent")
			return nil
		case a == "--allow-truncated":
			requireGenesis = false
		case a == "--since-seq" && i+1 < len(args):
			n, err := strconv.ParseInt(strings.TrimSpace(args[i+1]), 10, 64)
			if err != nil || n < 0 {
				return fmt.Errorf("invalid --since-seq %q (expected non-negative integer)", args[i+1])
			}
			sinceSeq = n
			i++
		case strings.HasPrefix(a, "--since-seq="):
			raw := strings.TrimSpace(strings.TrimPrefix(a, "--since-seq="))
			n, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || n < 0 {
				return fmt.Errorf("invalid --since-seq %q (expected non-negative integer)", raw)
			}
			sinceSeq = n
		case a == "--since-seq":
			return fmt.Errorf("--since-seq requires an integer value")
		default:
			if strings.HasPrefix(a, "-") {
				return fmt.Errorf("unknown flag %q (%s)", args[i], usage)
			}
			if nodeID != "" {
				return fmt.Errorf("unexpected argument %q (%s)", args[i], usage)
			}
			nodeID = a
		}
	}
	if nodeID == "" {
		return fmt.Errorf("%s", usage)
	}

	st := cli.NewStyler(os.Stdout)
	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}
	defer selfConfigReadExitGrace()
	if cfg.Role == core.RoleNode {
		return fmt.Errorf("chain verify must be run on a solo or hub host with a database (current role=%s)", cfg.Role)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	dbStore, err := store.OpenTargetReadOnly(ctx, cfg.EffectiveDBTarget(), 2)
	if err != nil {
		return fmt.Errorf("open %s (%s): %w", dbDriverDisplayName(cfg.EffectiveDBDriver()), cfg.DisplayDBTarget(), err)
	}
	defer func() { _ = dbStore.Close() }()

	baseline, err := dbStore.GetBaseline(ctx, hubNodePubkeyBaselinePrefix+nodeID)
	if err != nil {
		if errors.Is(err, core.ErrNotFound) {
			return fmt.Errorf("no pinned Ed25519 public key found for node %q", nodeID)
		}
		return fmt.Errorf("load pinned pubkey for node %q: %w", nodeID, err)
	}
	pub, err := hub.DecodePublicKey(baseline.ValueJSON)
	if err != nil {
		return fmt.Errorf("decode pinned pubkey for node %q: %w", nodeID, err)
	}

	const pageSize = 1000
	var (
		allEvents []core.SignedEvent
		afterSeq  int64
	)
	if sinceSeq > 1 {
		afterSeq = sinceSeq - 1
	}
	for {
		batch, lErr := dbStore.ListSignedEvents(ctx, nodeID, afterSeq, pageSize)
		if lErr != nil {
			return fmt.Errorf("list event_chain for node %q: %w", nodeID, lErr)
		}
		if len(batch) == 0 {
			break
		}
		for _, ev := range batch {
			if sinceSeq > 1 && ev.Seq < sinceSeq {
				continue
			}
			allEvents = append(allEvents, ev)
		}
		lastSeq := batch[len(batch)-1].Seq
		if lastSeq <= afterSeq || len(batch) < pageSize {
			break
		}
		afterSeq = lastSeq
	}

	st.Header(os.Stdout, fmt.Sprintf("chain verify  %s", cli.CleanTerm(nodeID)))
	if len(allEvents) == 0 {
		if sinceSeq > 1 {
			st.Info(os.Stdout, "no event_chain records found for node %s at seq >= %d (pubkey=%s)", cli.CleanTerm(nodeID), sinceSeq, hub.PubKeyFingerprint(pub))
		} else {
			st.Info(os.Stdout, "no event_chain records found for node %s (pubkey=%s)", cli.CleanTerm(nodeID), hub.PubKeyFingerprint(pub))
		}
		return nil
	}

	if sinceSeq > 1 {
		requireGenesis = false
	}
	if err := hub.VerifySignedChain(pub, allEvents, requireGenesis); err != nil {
		if sinceSeq <= 1 && strings.Contains(err.Error(), "hash mismatch") {
			if nextSeq := findFirstValidTailSeq(pub, allEvents); nextSeq > 1 {
				return fmt.Errorf("chain verification failed for %s: %w (hint: pre-v0.4.0 PostgreSQL rows may have legacy nanosecond timestamps; re-run with --since-seq %d to verify post-v0.4.0 events)", nodeID, err, nextSeq)
			}
			return fmt.Errorf("chain verification failed for %s: %w (hint: pre-v0.4.0 PostgreSQL rows may have legacy nanosecond timestamps; re-run with --since-seq <N> to verify post-v0.4.0 events)", nodeID, err)
		}
		return fmt.Errorf("chain verification failed for %s: %w", nodeID, err)
	}

	first := allEvents[0]
	last := allEvents[len(allEvents)-1]
	st.OK(os.Stdout, "verified %d signed event(s) for %s (seq %d..%d, pubkey=%s, tip=%s)",
		len(allEvents), cli.CleanTerm(nodeID), first.Seq, last.Seq, hub.PubKeyFingerprint(pub), last.Hash)
	return nil
}

// --- vigil archive-chain <node-id> --through-seq <N> --out <file> ---

func runArchiveChain(cfgPath string, args []string) error {
	var (
		nodeID     string
		throughSeq int64
		outPath    string
		jsonOut    bool
	)
	const usage = "usage: vigil archive-chain <node-id> --through-seq <N> --out <file> [--json]"
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case isHelpFlag(a):
			fmt.Fprintln(os.Stdout, "Usage: vigil archive-chain <node-id> [--through-seq <N>] --out <file> [--json]")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Export append-only event_chain rows for <node-id> as a SHA-256 checksummed JSONL archive.")
			fmt.Fprintln(os.Stdout)
			fmt.Fprintln(os.Stdout, "Flags:")
			fmt.Fprintln(os.Stdout, "  --through-seq <N>   Export events with seq <= N (0 exports all events)")
			fmt.Fprintln(os.Stdout, "  --out <file>        Output JSONL archive file path (written atomically, mode 0600)")
			fmt.Fprintln(os.Stdout, "  --json              Print archive metadata as JSON")
			return nil
		case a == "--through-seq" && i+1 < len(args):
			n, err := strconv.ParseInt(strings.TrimSpace(args[i+1]), 10, 64)
			if err != nil || n < 0 {
				return fmt.Errorf("invalid --through-seq %q (expected non-negative integer)", args[i+1])
			}
			throughSeq = n
			i++
		case strings.HasPrefix(a, "--through-seq="):
			raw := strings.TrimSpace(strings.TrimPrefix(a, "--through-seq="))
			n, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || n < 0 {
				return fmt.Errorf("invalid --through-seq %q (expected non-negative integer)", raw)
			}
			throughSeq = n
		case a == "--through-seq":
			return fmt.Errorf("--through-seq requires an integer value")
		case a == "--out" && i+1 < len(args):
			outPath = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(a, "--out="):
			outPath = strings.TrimSpace(strings.TrimPrefix(a, "--out="))
		case a == "--out":
			return fmt.Errorf("--out requires a file path")
		case a == "--json":
			jsonOut = true
		case strings.HasPrefix(a, "-"):
			return fmt.Errorf("unknown flag %q (%s)", a, usage)
		case nodeID == "":
			nodeID = strings.TrimSpace(a)
		default:
			return fmt.Errorf("unexpected argument %q (%s)", a, usage)
		}
	}
	if nodeID == "" || outPath == "" {
		return fmt.Errorf("%s", usage)
	}

	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}
	defer selfConfigReadExitGrace()
	if cfg.Role == core.RoleNode {
		return fmt.Errorf("archive-chain must be run on a solo or hub host with a database (current role=%s)", cfg.Role)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	dbStore, err := store.OpenTargetReadOnly(ctx, cfg.EffectiveDBTarget(), 2)
	if err != nil {
		return fmt.Errorf("open %s (%s): %w", dbDriverDisplayName(cfg.EffectiveDBDriver()), cfg.DisplayDBTarget(), err)
	}
	defer func() { _ = dbStore.Close() }()

	archiver, ok := dbStore.(store.EventChainArchiver)
	if !ok {
		return errors.New("store backend does not implement EventChainArchiver")
	}

	cleanOut := filepath.Clean(outPath)
	outDir := filepath.Dir(cleanOut)
	// #nosec G703 -- operator-supplied archive output path
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return fmt.Errorf("create output directory %s: %w", outDir, err)
	}
	tmpFile, err := os.CreateTemp(outDir, ".vigil-archive-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp archive file: %w", err)
	}
	tmpName := tmpFile.Name()
	abortTmp := func() {
		_ = tmpFile.Close()
		// #nosec G703 -- cleanup temp archive file created in operator-supplied output dir
		_ = os.Remove(tmpName)
	}
	if err := tmpFile.Chmod(0o600); err != nil {
		abortTmp()
		return err
	}

	res, err := archiver.ArchiveEventChain(ctx, nodeID, throughSeq, tmpFile)
	if err != nil {
		abortTmp()
		return fmt.Errorf("archive event_chain for %s: %w", nodeID, err)
	}
	if err := tmpFile.Sync(); err != nil {
		abortTmp()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		// #nosec G703 -- cleanup temp archive file created in operator-supplied output dir
		_ = os.Remove(tmpName)
		return err
	}
	// #nosec G703 -- atomic rename to operator-supplied archive output path
	if err := os.Rename(tmpName, cleanOut); err != nil {
		// #nosec G703 -- cleanup temp archive file created in operator-supplied output dir
		_ = os.Remove(tmpName)
		return err
	}

	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"output": cleanOut,
			"result": res,
		})
	}

	st := cli.NewStyler(os.Stdout)
	st.Header(os.Stdout, fmt.Sprintf("archive-chain  %s", cli.CleanTerm(nodeID)))
	st.OK(os.Stdout, "archived %d event(s) (seq %d..%d) to %s (sha256=%s, tip=%s)",
		res.Count, res.MinSeq, res.MaxSeq, cleanOut, res.SHA256, res.TipHash)
	return nil
}
