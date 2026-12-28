package agenttaint

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// ErrSandboxUnavailable says that this host cannot enforce the spec, so the
// program was not run.
var ErrSandboxUnavailable = errors.New("sandbox unavailable")

// MaxOutput is how many bytes RunSandboxed keeps of each output stream. A
// program that writes more is killed.
const MaxOutput = 64 << 20

// SandboxCommand returns the command that runs spec.Command in the sandbox, for
// programs someone else starts, such as an MCP server started by its client.
// The command works until remove is called. An empty ContractVersion is filled
// in.
func SandboxCommand(spec SandboxSpec) (command []string, remove func() error, err error) {
	program, err := FindProgram(sandboxProgram)
	if err != nil {
		return nil, nil, err
	}
	if spec.ContractVersion == "" {
		spec.ContractVersion = ContractVersion
	}
	text, err := json.Marshal(spec)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrContract, err)
	}
	// Nobody else can enter this folder; the spec may hold secrets.
	folder, err := os.MkdirTemp("", "agenttaint-")
	if err != nil {
		return nil, nil, err
	}
	remove = func() error { return os.RemoveAll(folder) }
	path := filepath.Join(folder, "spec.json")
	if err := os.WriteFile(path, text, 0o600); err != nil {
		remove()
		return nil, nil, err
	}
	return []string{program, "run", "--spec=" + path}, remove, nil
}

// CheckSandbox fails with ErrSandboxUnavailable if this host cannot enforce
// spec.
func CheckSandbox(ctx context.Context, spec SandboxSpec) error {
	command, remove, err := SandboxCommand(spec)
	if err != nil {
		return err
	}
	defer remove()
	done, err := execute(ctx, []string{command[0], "check", command[2]}, nil)
	if err != nil {
		return err
	}
	if done.ExitCode != 0 {
		return fmt.Errorf("%w: %s", ErrSandboxUnavailable, strings.TrimSpace(done.Stderr))
	}
	return nil
}

// RunSandboxed runs the command in spec and returns what it wrote. Its standard
// input is input, or empty if that is nil. The exit code is 124 after a timeout
// and 137 if the program was killed.
func RunSandboxed(ctx context.Context, spec SandboxSpec, input io.Reader) (*Finished, error) {
	if err := CheckSandbox(ctx, spec); err != nil {
		return nil, err
	}
	command, remove, err := SandboxCommand(spec)
	if err != nil {
		return nil, err
	}
	defer remove()
	return execute(ctx, command, input)
}

// limited keeps up to MaxOutput bytes and calls full if there are more.
type limited struct {
	// Not embedded: its ReadFrom would get around the limit.
	text bytes.Buffer
	full func(error)
}

func (l *limited) Write(more []byte) (int, error) {
	if l.text.Len()+len(more) > MaxOutput {
		err := fmt.Errorf("the program wrote more than %d bytes", MaxOutput)
		l.full(err)
		return 0, err
	}
	return l.text.Write(more)
}

func execute(ctx context.Context, command []string, input io.Reader) (*Finished, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	process := exec.CommandContext(ctx, command[0], command[1:]...)
	process.WaitDelay = 10 * time.Second
	process.Stdin = input
	stdout, stderr := &limited{full: cancel}, &limited{full: cancel}
	process.Stdout, process.Stderr = stdout, stderr
	err := process.Run()
	if cause := context.Cause(ctx); cause != nil {
		return nil, cause
	}
	// Without an exit code it was not started, or something else killed it.
	if process.ProcessState == nil || process.ProcessState.ExitCode() < 0 {
		return nil, err
	}
	return &Finished{process.ProcessState.ExitCode(), stdout.text.String(), stderr.text.String()}, nil
}
