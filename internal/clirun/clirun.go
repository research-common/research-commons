// Package clirun is the one bridge between the command line and the execution layer: it implements
// cli.Rerunner over run.Rerun, and cli.Executor over run.Execute and run.PlanPublish (run.go). Package cli
// imports nothing that executes; the binary (cmd/commons) wires this bridge in, and it is the only execution
// import the binary has (checked by the CLI's static test).
package clirun

import (
	"context"
	"errors"
	"strings"

	"github.com/research-common/research-commons/internal/cli"
	"github.com/research-common/research-commons/internal/refusal"
	"github.com/research-common/research-commons/internal/run"
)

// Bridge runs re-runs on Runner (the OCI sandbox in the binary, a fake under test).
type Bridge struct {
	Runner run.Runner
	// Comparator, when set, replaces the comparator runner the bridge builds per request (tests). The bridge
	// builds one for every request whose workflow declares a comparator: see comparator.
	Comparator run.Comparator
	// StagingRoot is where staging directories go ("" = the OS temp directory).
	StagingRoot string
}

// Sandbox is the binary's bridge: re-runs on the OCI sandbox runner (execution note §2.1). A protocol workflow's
// comparator runs on the same runner, under the same execution policy (comparator).
func Sandbox() *Bridge { return &Bridge{Runner: &run.OCI{}} }

// comparator is the comparator runner for one request (execution note §5.3): the declared comparator k as the
// reader's store holds it, run as a workflow on the bridge's runner under the reader's own execution policy, so
// it is admitted by its author or its hash like any workflow and a comparator the policy does not admit
// compares nothing (`unchecked`, with the reason). Blobs are read from the store when a comparison asks; the
// run's fresh output is offered by the execution layer. nil when the workflow declares no comparator.
func (b *Bridge) comparator(ctx context.Context, pol *cli.ExecPolicy, k string, d *cli.ComparatorDecl, blob func(string) ([]byte, bool)) run.Comparator {
	if b.Comparator != nil {
		return b.Comparator
	}
	if k == "" || d == nil || pol == nil {
		return nil
	}
	cr := &run.ComparatorRunner{Ctx: ctx, Policy: Policy(pol), Runner: b.Runner, Lookup: blob, StagingRoot: b.StagingRoot,
		Specs: map[string][]byte{}, Signers: map[string]string{k: d.Signer}, Replication: map[string]string{k: d.Replication}}
	if d.Spec != nil {
		cr.Specs[k] = d.Spec
	}
	return cr
}

// Policy converts the CLI's execution policy into the execution layer's. Grants, native and own keys stay
// empty: the provisional file format has no place for them.
func Policy(p *cli.ExecPolicy) *run.Policy {
	rp := &run.Policy{ExecSigners: p.ExecSigners, ExecWorkflows: p.ExecWorkflows, Network: p.Network, Images: p.Images,
		Ceiling: run.Resources{}}
	for k, v := range p.Ceiling {
		rp.Ceiling[k] = v
	}
	return rp
}

// Rerun implements cli.Rerunner.
func (b *Bridge) Rerun(ctx context.Context, q cli.RerunRequest) (cli.RerunResult, error) {
	spec, err := run.ParseSpec(q.Spec)
	if err != nil {
		return refusedResult(err), nil
	}
	blobs := map[string][]byte{}
	need := append([]string{spec.Code}, spec.InputDigests()...)
	for _, d := range need {
		data, ok := q.Blob(d)
		if !ok {
			return cli.RerunResult{Refused: "blob " + d + " is not held here (staging needs the code and every pinned input; fetch them)"}, nil
		}
		blobs[d] = data
	}
	pin := run.Pin{Mode: q.Mode, Comparator: q.Comparator, Match: q.Match, Env: run.Fields(q.PinEnv), Output: q.Output, Digest: q.Digest}
	inv := run.Invocation{Request: run.Request{Spec: spec, Signer: q.Signer}, Blobs: blobs, StagingRoot: b.StagingRoot}
	_, d, err := run.Rerun(ctx, Policy(q.Policy), b.Runner, inv, pin, b.comparator(ctx, q.Policy, q.Comparator, q.ComparatorDecl, q.Blob))
	if err != nil {
		var r *refusal.Refusal
		if errors.As(err, &r) {
			return refusedResult(r), nil
		}
		return cli.RerunResult{}, err
	}
	return cli.RerunResult{Token: Word(d.Token), Detail: d.Token.String(), Exit: d.Token.Exit(), Explain: d.Explain}, nil
}

func refusedResult(err error) cli.RerunResult {
	var r *refusal.Refusal
	if errors.As(err, &r) {
		return cli.RerunResult{Refused: string(r.Class) + ": " + r.Reason + " (" + r.Detail + ")"}
	}
	return cli.RerunResult{Refused: err.Error()}
}

// Word is the closed-vocabulary word of a run token: the token without its parameter.
func Word(t run.Token) string {
	switch t.Kind {
	case run.FailedExit:
		return "failed"
	case run.FailedCap:
		return "failed: operational"
	case run.EnvMismatch:
		return "environment mismatch"
	case run.Match:
		if t.Identical {
			return "match (identical bytes)"
		}
	}
	return strings.TrimSpace(string(t.Kind))
}
