// Package cli is the command-line surface of the next-format tool: the command registry, the outputs
// contract of claims-model note §13 (closed vocabulary, exit table, exit 2 before any work, RFC 9457
// problem details, inert peer text) and the commands over a local store. cmd/commons is a thin main around
// Main, so every command runs in-process under test.
package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"

	"github.com/research-common/research-commons/internal/refusal"
	"github.com/research-common/research-commons/internal/store"
)

// Build identifies the binary. main sets Version and Commit through -ldflags; an empty Commit falls back to
// the VCS revision the Go toolchain stamped into the binary.
type Build struct {
	Version, Commit string
}

// Env is everything Main reads from the process, injectable for tests.
type Env struct {
	Stdout, Stderr io.Writer
	Getenv         func(string) string
	Getwd          func() (string, error)
	Build          Build
	// Rerun is the re-run bridge `verify --rerun` calls; nil in a build without execution (the command then
	// answers "re-run not available in this build", exit 3). This package never executes anything itself.
	Rerun Rerunner
	// Exec is the bridge `run` executes through (the same execution layer); nil in a build without execution
	// (the command then answers "run is not available in this build", exit 3).
	Exec Executor
	// Stdin and Interactive serve a command that may ask the user (revoke without --reason). Interactive is true
	// only when stdin is a terminal; with it false (a pipe, a test, cron) such a command refuses instead of
	// asking. A nil Stdin reads nothing.
	Stdin       io.Reader
	Interactive bool
	// Fetch builds the network transport `fetch` dials through; nil in a build without network access (fetch then
	// answers from what is held, exit 3 for anything not held). This package never dials anything itself.
	Fetch Fetcher
	// Calendars builds the timestamp calendar clients `anchor stamp` submits through and `anchor upgrade` asks (a
	// client that is also a btctime.Upgrader); nil in a build without network access (both then answer "calendars are
	// not available in this build", exit 3). This package dials nothing itself.
	Calendars CalendarBuilder
	// Ledger opens the hardware signer `key show --ledger` and `key sign --ledger` talk to (a device spec: "" for the
	// one attached by USB, a hidraw node, or tcp:<host>:<port> for an emulator); nil in a build without the
	// connector (both then answer "the Ledger connector is not available in this build", exit 3).
	Ledger LedgerOpener
	// Interrupt starts watching for the user's interrupt (SIGINT, SIGTERM) around an exchange that waits for the
	// holder on a device (a review): it returns a channel that delivers the signal's name and a stop function
	// (idempotent) that restores the default handling. nil: nothing is watched and an interrupt ends the process
	// as the system does. This package installs no signal handler itself.
	Interrupt InterruptWatcher
}

// InterruptWatcher starts watching for an interrupt; see Env.Interrupt.
type InterruptWatcher func() (signals <-chan string, stop func())

// Ctx is one invocation as a command's Run sees it: arguments and flags already validated, the store (when
// the command reads one) discovered, checked and open.
type Ctx struct {
	Cmd  *Command
	Args map[string]string
	// Many holds every value of a variadic argument, in order (Args holds the first).
	Many  map[string][]string
	Flags map[string]string // present flags; a boolean flag maps to ""
	// Repeated holds every value of a repeatable flag (Flag.Repeat), in order.
	Repeated map[string][]string
	JSON     bool
	Root     string
	Policy   *Policy
	Store    *store.Store
	Env      *Env
	// state carries what a command's Before checked and Run uses (a loaded key), so Run does not re-read it.
	state any
	// Prep is what the command's Prepare hook read, for Run.
	Prep any
}

// Flag reports a flag's value and whether it was given.
func (c *Ctx) Flag(name string) (string, bool) {
	v, ok := c.Flags[name]
	return v, ok
}

// StoreEnv is the environment variable naming the store when --store is not given.
const StoreEnv = "COMMONS_STORE"

var (
	reDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	reID     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func isDigest(s string) bool { return reDigest.MatchString(s) }
func isID(s string) bool     { return reID.MatchString(s) }

// Main runs one invocation and returns its exit code. It never panics: an internal error is reported as a
// problem with exit 3, because by then work may have started and exit 2 would claim it had not.
func Main(argv []string, env *Env) (code int) {
	jsonOut := slices.Contains(argv, "--json")
	defer func() {
		if r := recover(); r != nil {
			p := &Problem{Slug: "internal-error", Title: "internal error", Class: refusal.Operational, Scope: "invocation",
				Detail: "the tool hit a bug; nothing it printed before this is complete", Next: "report the bug with the command line",
				Peer: fmt.Sprint(r), Exit: ExitCouldNot}
			code = emitProblem(env, p, jsonOut)
		}
	}()
	obj, code, err := dispatch(argv, env)
	if err != nil {
		var p *Problem
		if pp, ok := err.(*Problem); ok {
			p = pp
		} else {
			p = failed(err, "invocation", false, "run the command again; if it recurs, run status")
		}
		return emitProblem(env, p, jsonOut)
	}
	ExitName(code) // panics (recovered above) on a code outside the table
	if obj == nil {
		return code
	}
	var data []byte
	switch {
	case jsonOut:
		data = encodeJSON(obj)
	case obj.text != nil:
		data = []byte(obj.text(termWidth(env)))
	default:
		data = []byte(human(obj))
	}
	if writeStdout(env.Stdout, data) != nil {
		// A top-level operation is a commit receipt (including pull and gc
		// --release). Nested operation IDs in status/history are not receipts.
		op, _ := obj.get("operation").(refV)
		return lostResult(env, code, isID(string(op)) || obj.get("committed") == boolV(true), string(op))
	}
	return code
}

// Never retry a prefix: the receiver may already have part of the result.
func writeStdout(w io.Writer, data []byte) error {
	if w == nil {
		return io.ErrClosedPipe
	}
	n, err := w.Write(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

// Only fixed text and a validated local operation ID belong in the fallback,
// never the partial report, peer text or the writer's error string.
func lostResult(env *Env, code int, committed bool, op string) int {
	if env.Stderr != nil {
		msg := "commons: could not write result to stdout"
		if committed {
			msg += "; operation committed"
			if isID(op) {
				msg += " (commons history --op " + op + "; history is best-effort)"
			}
			msg += "; inspect the store before retrying"
		}
		io.WriteString(env.Stderr, msg+"\n")
	}
	if code == ExitOK {
		return ExitCouldNot
	}
	return code
}

func emitProblem(env *Env, p *Problem, jsonOut bool) int {
	ExitName(p.Exit)
	if jsonOut {
		if writeStdout(env.Stdout, encodeJSON(p.obj())) != nil {
			op := ""
			if id, ok := strings.CutPrefix(p.Scope, "operation "); ok {
				op = id
			}
			return lostResult(env, p.Exit, p.Committed, op)
		}
	} else if env.Stderr != nil {
		io.WriteString(env.Stderr, "commons: "+p.Title+"\n"+human(p.obj()))
	}
	return p.Exit
}

// parsed is a command line split into words, flags and positional arguments.
type parsed struct {
	words []string // everything that is not a flag, in order
	flags map[string]string
	many  map[string][]string // every value of a repeatable flag, in order
	order []string            // flag names in order, for duplicate detection
}

// split separates flags from words. A flag is --name, --name=value or --name value; the value form is decided
// by the flag's declaration, so split takes the known flags. "--" ends options. Anything starting with "-"
// that is not a known flag is an unknown option: exit 2.
func split(argv []string, known func(string) (Flag, bool)) (*parsed, *Problem) {
	p := &parsed{flags: map[string]string{}, many: map[string][]string{}}
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		if a == "--" {
			p.words = append(p.words, argv[i+1:]...)
			break
		}
		if a == "-h" {
			a = "--help"
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			p.words = append(p.words, a)
			continue
		}
		name, val, hasVal := strings.Cut(strings.TrimPrefix(a, "--"), "=")
		f, ok := known(name)
		if !strings.HasPrefix(a, "--") || !ok {
			return nil, usage("unknown-option", "unknown option", "this command has no such option; nothing was done",
				"invocation", "run commons help to list the options", a)
		}
		if f.Value == "" && hasVal {
			return nil, usage("malformed-argument", "an option that takes no value was given one",
				"nothing was done", "option --"+f.Name, "drop the value", a)
		}
		if f.Value != "" && !hasVal {
			if i+1 >= len(argv) {
				return nil, usage("malformed-argument", "an option is missing its value", "nothing was done",
					"option --"+f.Name, "give --"+f.Name+" <"+f.Value+">", "")
			}
			i++
			val = argv[i]
		}
		if _, dup := p.flags[f.Name]; dup && !f.Repeat {
			return nil, usage("malformed-argument", "an option was given twice", "nothing was done",
				"option --"+f.Name, "give it once", "")
		}
		if f.Check != nil {
			if err := f.Check(val); err != nil {
				return nil, usage("malformed-argument", "an option's value has the wrong shape", err.Error(),
					"option --"+f.Name, "see commons help", val)
			}
		}
		if _, dup := p.flags[f.Name]; !dup {
			p.flags[f.Name] = val
		}
		if f.Repeat {
			p.many[f.Name] = append(p.many[f.Name], val)
		}
		p.order = append(p.order, f.Name)
	}
	return p, nil
}

func dispatch(argv []string, env *Env) (*Obj, int, error) {
	// first pass: find the command by its words, accepting every flag any command declares, so a flag before
	// the command name is not mistaken for the name. Two commands may declare one name with different checks or
	// repeatability, so this pass checks neither: the second pass, over the command's own flags, does.
	anyFlag := func(n string) (Flag, bool) {
		for _, g := range globalFlags {
			if g.Name == n {
				return g, true
			}
		}
		for _, c := range registry {
			for _, f := range c.Flags {
				if f.Name == n {
					f.Check = nil
					f.Repeat = f.Value != ""
					return f, true
				}
			}
		}
		return Flag{}, false
	}
	pre, prob := split(argv, anyFlag)
	if prob != nil {
		// the command is not known yet: name it in the hint when the words given (an option's value may
		// precede it) spell one
		if prob.Slug == "unknown-option" {
			var words []string
			for _, a := range argv {
				if a == "--" {
					break
				}
				if !strings.HasPrefix(a, "-") || a == "-" {
					words = append(words, a)
				}
			}
			for len(words) > 0 {
				if c, _ := lookup(words); c != nil {
					prob.Next = unknownOptionHint(c)
					break
				}
				words = words[1:]
			}
		}
		return nil, 0, prob
	}
	if _, ok := pre.flags["version"]; ok && len(pre.words) == 0 {
		return versionObj(env.Build), ExitOK, nil
	}
	if len(pre.words) == 0 {
		return helpObj(nil), ExitOK, nil
	}
	if pre.words[0] == "help" {
		// a multi-word name may arrive quoted as one word ("hub check") or as separate words
		var topic []string
		for _, w := range pre.words[1:] {
			topic = append(topic, strings.Fields(w)...)
		}
		c, n := lookup(topic)
		if len(topic) > 0 && (c == nil || n != len(topic)) {
			if len(topic) == 1 && (topic[0] == "outputs" || topic[0] == "exits") {
				return outputsObj(topic[0]), ExitOK, nil
			}
			return nil, 0, usage("unknown-command", "unknown command", "there is no such command; nothing was done",
				"invocation", unknownCommandHint(topic), strings.Join(topic, " "))
		}
		return helpObj(c), ExitOK, nil
	}
	cmd, n := lookup(pre.words)
	if cmd == nil {
		return nil, 0, usage("unknown-command", "unknown command", "there is no such command; nothing was done",
			"invocation", unknownCommandHint(pre.words), pre.words[0])
	}
	// second pass: only this command's flags and the global ones
	own := func(n string) (Flag, bool) {
		for _, f := range append(slices.Clone(globalFlags), cmd.Flags...) {
			if f.Name == n {
				return f, true
			}
		}
		return Flag{}, false
	}
	p, prob := split(argv, own)
	if prob != nil {
		if prob.Slug == "unknown-option" {
			prob.Next = unknownOptionHint(cmd)
		}
		return nil, 0, prob
	}
	if _, ok := p.flags["help"]; ok {
		return helpObj(cmd), ExitOK, nil
	}
	if _, ok := p.flags["version"]; ok {
		return versionObj(env.Build), ExitOK, nil
	}
	ctx := &Ctx{Cmd: cmd, Args: map[string]string{}, Many: map[string][]string{}, Flags: p.flags, Repeated: p.many, Env: env}
	_, ctx.JSON = p.flags["json"]
	pos := p.words[n:]
	if prob := bindArgs(cmd, pos, ctx.Args, ctx.Many); prob != nil {
		return nil, 0, prob
	}
	if cmd.Prepare != nil {
		if prob := cmd.Prepare(ctx); prob != nil {
			return nil, 0, prob
		}
	}
	if cmd.Store {
		root, prob := discover(p.flags, env)
		if prob != nil {
			return nil, 0, prob
		}
		pol, prob := loadHubPolicy(root)
		if prob != nil {
			return nil, 0, prob
		}
		if cmd.ReaderPolicy {
			if pol.Reader, pol.ReaderSource, prob = loadReaderPolicy(p.flags, env); prob != nil {
				return nil, 0, prob
			}
		}
		ctx.Root, ctx.Policy = root, pol
		if prob := resolveAliases(cmd, ctx); prob != nil {
			return nil, 0, prob
		}
		if cmd.Before != nil {
			if prob := cmd.Before(ctx); prob != nil {
				return nil, 0, prob
			}
		}
		// every argument and configuration check has passed: from here on, work starts (journal replay)
		s, err := store.Open(root, storeOptions)
		if err != nil {
			return nil, 0, failed(err, "store", false, "run status; if the store is damaged, fsck")
		}
		ctx.Store = s
	} else {
		if _, ok := p.flags["store"]; ok {
			next := "drop --store"
			if cmd.NoStoreHint != "" {
				next = cmd.NoStoreHint
			}
			return nil, 0, usage("unknown-option", "this command reads no store", "--store does not apply; nothing was done",
				"option --store", next, "")
		}
		if cmd.Before != nil {
			if prob := cmd.Before(ctx); prob != nil {
				return nil, 0, prob
			}
		}
	}
	return cmd.Run(ctx)
}

func bindArgs(cmd *Command, pos []string, into map[string]string, many map[string][]string) *Problem {
	variadic := len(cmd.Args) > 0 && cmd.Args[len(cmd.Args)-1].Variadic
	if len(pos) > len(cmd.Args) && !variadic {
		return usage("unexpected-argument", "too many arguments", "nothing was done", "invocation",
			"see commons help "+cmd.Name, pos[len(cmd.Args)])
	}
	for i, a := range cmd.Args {
		if i >= len(pos) {
			if a.Optional {
				continue
			}
			return usage("missing-argument", "a required argument is missing", "nothing was done",
				"argument "+a.Name, "see commons help "+cmd.Name, "")
		}
		vals := pos[i : i+1]
		if a.Variadic {
			vals = pos[i:]
		}
		for _, v := range vals {
			if prob := checkShape(a, v); prob != nil {
				return prob
			}
		}
		into[a.Name] = vals[0]
		if a.Variadic {
			many[a.Name] = slices.Clone(vals)
		}
	}
	return nil
}

// checkShape checks one positional value against its argument's shape.
func checkShape(a Arg, v string) *Problem {
	ok := true
	want := ""
	switch a.Shape {
	case ShapeRef:
		// a display alias has the shape of a ref too; it is resolved against the store once the store is known
		// (resolveAliases), before any work starts
		ok, want = isDigest(v) || isID(v) || store.IsAlias(v), "a content digest (sha256: + 64 lowercase hex), a statement id (64 lowercase hex), or a display alias of either (12 lowercase hex, optionally after sha256:)"
	case ShapeRefOrKey:
		ok, want = isDigest(v) || isID(v) || store.IsAlias(v) || isKeyRef(v), "a content digest (sha256: + 64 lowercase hex), a statement id (64 lowercase hex), a display alias of either (12 lowercase hex, optionally after sha256:), or a key (ed25519: + 64 lowercase hex, or 0x + 40 lowercase hex)"
	case ShapeDigest:
		ok, want = isDigest(v), "a content digest (sha256: + 64 lowercase hex)"
	case ShapeID:
		ok, want = isID(v), "a statement id (64 lowercase hex)"
	}
	if !ok {
		return usage("malformed-argument", "an argument has the wrong shape",
			"the argument must be "+want+"; nothing was done", "argument "+a.Name, "give the full digest or id", v)
	}
	return nil
}

// resolveAliases replaces each display-alias argument with the one full digest or id it names (wire-format
// note §3, "Display aliases"; claims-model I1). An alias is accepted only when exactly one held object matches:
// none is `alias-not-found` and two or more is `ambiguous-alias`, an error listing every candidate's full hash
// and selecting nothing (C-core-03). Both exit 2: the argument names nothing the command can act on, and only
// file names have been read, so no work has started and nothing is committed. A full digest or id is never
// looked up here: it is answered about whether or not anything is held under it.
func resolveAliases(cmd *Command, c *Ctx) *Problem {
	for _, a := range cmd.Args {
		if a.Variadic && a.Shape == ShapeRef {
			vals := c.Many[a.Name]
			for i, v := range vals {
				if !store.IsAlias(v) {
					continue
				}
				full, prob := resolveAlias(c, a, v)
				if prob != nil {
					return prob
				}
				vals[i] = full
			}
			if len(vals) > 0 {
				c.Args[a.Name] = vals[0]
			}
			continue
		}
		v, ok := c.Args[a.Name]
		if !ok || (a.Shape != ShapeRef && a.Shape != ShapeRefOrKey) || !store.IsAlias(v) {
			continue
		}
		full, prob := resolveAlias(c, a, v)
		if prob != nil {
			return prob
		}
		c.Args[a.Name] = full
	}
	return nil
}

// resolveAlias is one alias of resolveAliases: the one full hash it names, or the problem.
func resolveAlias(c *Ctx, a Arg, v string) (string, *Problem) {
	cands, err := store.AliasCandidates(c.Root, v)
	if err != nil {
		p := usage("alias-unreadable", "the store could not be searched for the alias", "the alias was not resolved; nothing was done",
			"argument "+a.Name, "give the full digest or id", err.Error())
		p.Class = refusal.Operational
		return "", p
	}
	switch len(cands) {
	case 1:
		return cands[0], nil
	case 0:
		return "", usage("alias-not-found", "no held object matches the alias",
			"no blob or statement held in this store has a full hash starting with the alias; nothing was done",
			"argument "+a.Name, "give the full digest or id (a digest no held blob has is still answered in full)", v)
	}
	return "", usage("ambiguous-alias", "the alias matches more than one held object",
		"candidates: "+strings.Join(cands, ", ")+"; none was selected and nothing was done",
		"argument "+a.Name, "give the full digest or id of the one you mean", v)
}

// discover finds the store: --store, else $COMMONS_STORE, else the nearest ancestor of the working directory
// holding an rc-store marker. A named directory without a marker, or with a marker naming another layout, is
// exit 2: the read commands never create a store.
func discover(flags map[string]string, env *Env) (string, *Problem) {
	noStore := func(detail, scope, peer string) *Problem {
		p := usage("no-store", "no store to read", detail+"; nothing was done", scope,
			"run inside a store, or give --store <dir> or "+StoreEnv, peer)
		p.Class = refusal.Operational
		return p
	}
	check := func(dir, scope string) (string, *Problem) {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return "", noStore("the directory could not be resolved", scope, dir)
		}
		switch err := store.CheckMarker(abs); {
		case err == store.ErrNoMarker:
			return "", noStore("the directory holds no rc-store marker", scope, dir)
		case err != nil:
			return "", noStore("the rc-store marker is unusable or names a layout this tool does not implement ("+store.Layout()+")", scope, dir)
		}
		return abs, nil
	}
	if d, ok := flags["store"]; ok {
		return check(d, "option --store")
	}
	if d := env.Getenv(StoreEnv); d != "" {
		return check(d, "environment "+StoreEnv)
	}
	wd, err := env.Getwd()
	if err != nil {
		return "", noStore("the working directory could not be read", "invocation", "")
	}
	for dir := wd; ; {
		if err := store.CheckMarker(dir); err == nil {
			return dir, nil
		} else if err != store.ErrNoMarker {
			return "", noStore("the nearest rc-store marker is unusable or names a layout this tool does not implement", "store", dir)
		}
		up := filepath.Dir(dir)
		if up == dir {
			return "", noStore("no rc-store marker in the working directory or any parent", "invocation", "")
		}
		dir = up
	}
}

// OSEnv is the process environment.
func OSEnv(b Build) *Env {
	interactive := false
	if fi, err := os.Stdin.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
		interactive = true
	}
	return &Env{Stdout: os.Stdout, Stderr: os.Stderr, Getenv: os.Getenv, Getwd: os.Getwd, Build: b, Stdin: os.Stdin, Interactive: interactive}
}

func versionObj(b Build) *Obj {
	v, c := b.Version, b.Commit
	if v == "" {
		v = "devel"
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		if c == "" {
			for _, s := range bi.Settings {
				if s.Key == "vcs.revision" {
					c = s.Value
				}
			}
		}
		if c == "" {
			c = "unknown"
		}
		return newObj().set("version", textV(v)).set("commit", textV(c)).set("go", textV(bi.GoVersion))
	}
	if c == "" {
		c = "unknown"
	}
	return newObj().set("version", textV(v)).set("commit", textV(c))
}

func helpObj(c *Command) *Obj {
	if c == nil {
		o := newObj().set("usage", textV("commons <command> [options] [--json]"))
		var cmds listV
		for _, c := range registry {
			cmds = append(cmds, newObj().set("command", textV(c.Name)).set("summary", textV(c.Summary)))
		}
		o.set("commands", cmds)
		var gl listV
		for _, f := range globalFlags {
			gl = append(gl, newObj().set("option", textV("--"+f.Name)).set("summary", textV(f.Help)))
		}
		o.set("global_options", gl)
		o.set("more", textV(helpMore))
		o.text = func(w int) string { return renderTopHelp(w) }
		return o
	}
	o := newObj().set("usage", textV(synopsis(c))).set("summary", textV(c.Summary))
	if c.Help != "" {
		o.set("description", textV(c.Help))
	}
	var fl listV
	for _, f := range c.Flags {
		fl = append(fl, newObj().set("option", textV("--"+f.Name)).set("summary", textV(f.Help)))
	}
	if len(fl) > 0 {
		o.set("options", fl)
	}
	var al listV
	for _, e := range argEntries(c) {
		al = append(al, newObj().set("argument", textV(e[0])).set("summary", textV(e[1])))
	}
	if len(al) > 0 {
		o.set("arguments", al)
	}
	o.text = func(w int) string { return renderCommandHelp(c, w) }
	return o
}

func outputsObj(which string) *Obj {
	o := newObj()
	if which == "exits" {
		var l listV
		for _, r := range ExitRows() {
			l = append(l, newObj().set("exit", textV(r[0])).set("name", textV(r[1])).set("meaning", textV(r[2])))
		}
		o.text = renderExitsHelp
		return o.set("exit_codes", l)
	}
	var l listV
	for _, t := range vocabulary {
		l = append(l, newObj().set("token", textV(t.Word)).set("kind", textV(t.Kind)).set("meaning", textV(t.Meaning)))
	}
	o.text = renderOutputsHelp
	return o.set("state_tokens", l)
}

// outputsMarkdown is docs/CLI-OUTPUTS.md: the exit table and the closed vocabulary, generated from the tables
// the code prints from (claims-model note §13; C-core-132, C-core-133).
func outputsMarkdown() string {
	var b strings.Builder
	b.WriteString("# Command-line outputs\n\n")
	b.WriteString("Generated from `internal/cli` (`exit.go`, `vocab.go`) by `RC_UPDATE_DOCS=1 go test -run TestOutputsDoc ./internal/cli`.\n")
	b.WriteString("Do not edit by hand: a test fails when this file and the code differ. `commons help exits` and\n`commons help outputs` print the same tables.\n\n")
	b.WriteString("Errors are RFC 9457 problem-details objects (`type`, `title`, `detail`, `class`, `scope`, `committed`,\n`next`, `exit`; peer-supplied text only in `peer_text`). Types are `" + ProblemTypeBase + "<slug>`.\n\n")
	b.WriteString("A refusal for size that measured the object adds three integer members: `size_bytes`, `limit_bytes` and `excess_bytes`. A statement over the signed-string limit (65,536 bytes) is the case today. A dry run of a signing command prints, on each statement, `signed_bytes` and `signed_bytes_limit`: the size that limit bounds.\n\n")
	b.WriteString("If writing the result to stdout fails or stops short, an otherwise successful command exits 3. An existing nonzero exit stands. Discard partial output, including JSON. A diagnostic on stderr gives the operation ID when known. Inspect the same store before retrying: `commons status` shows pending work and `commons history --op <id>` can help locate the statements. History is best-effort; an empty result does not rule out a commit. Check the statements themselves. Repeating `publish` can append new statements. A successful write is not a guarantee of durable storage or downstream delivery.\n\n")
	b.WriteString("Platforms: Linux and macOS. Windows is not supported: the tool does not build for it.\n\n")
	b.WriteString("Stability: the `--json` output is not part of the format freeze. It carries no `schema` member yet, and may change when one is added. This includes `hub check --json` row keys and label tokens. Pin automated checks to a tested tool revision and review the output before updating it.\n\n")
	b.WriteString("Signed fields beside the disclosures: `show`, `list`, `verify` and `explain` of a blob add a `declared_fields` member (an object, empty when nothing is declared) with the signed `authored` fields that are not disclosures: `type`, `description`, `attribution`, `comparator`, `supersedes` and `extends`. Each present field has a `state` token, the default `value` and its `signers`, and `rivals` (signer, statement and value of a claimant outside the default unit); a field with no default has `values` instead, every signed value with its signer and statement. The text output prints the block and, on the licence's lines, the attribution. `supersedes` and `extends` describe the statement's own blob only; the blob they name is not marked superseded. Members were only added.\n\n")
	b.WriteString("## Edition and batch reads\n\nAn authorized edition or approval ID adds `pinned_edition.membership` to `show`, `explain` and `verify`. `resource_view.membership` still means current. Each applies that edition's own rules to the evidence held now.\n\n`verify --local-files ID` adds `local_files` without changing the verification exit. Check `checked` and `all_listed_content_present` separately. The report covers only direct content entries.\n\nWith 2–32 references, `verify` returns ordered `results` rows (`target`, `result`) with single-target exits and causes, plus `exit` and `exit_name` for the batch. All rows share one loaded statement view. The lowest nonzero exit wins; all zero yields zero. See [Reading an edition](READING-AN-EDITION.md) for scope and examples.\n\n")
	b.WriteString("## Exit codes\n\n| exit | name | meaning |\n|---|---|---|\n")
	for _, r := range ExitRows() {
		b.WriteString("| " + r[0] + " | " + r[1] + " | " + r[2] + " |\n")
	}
	b.WriteString("\n## State tokens\n\nA statement's `body` printed by `show` or `explain` is the signer's JSON, rendered inert: member names inside it\nare not token members, whatever they are called.\n\nJSON members carrying tokens: `" + strings.Join(tokenKeys, "`, `") + "`.\n\n| token | kind | meaning |\n|---|---|---|\n")
	for _, t := range vocabulary {
		b.WriteString("| `" + t.Word + "` | " + t.Kind + " | " + t.Meaning + " |\n")
	}
	return b.String()
}
