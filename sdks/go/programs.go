package agenttaint

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

const (
	gatewayProgram = "agenttaint-gateway"
	sandboxProgram = "agenttaint-sandbox"
)

// ErrProgramNotFound says that an AgentTaint program is not installed. Nothing
// runs without it.
var ErrProgramNotFound = errors.New("program not found")

// FindProgram returns the absolute path of an AgentTaint program.
//
// AGENTTAINT_BIN names the directory to look in; without it, PATH is searched.
// If the variable is set, PATH is not a fallback: running some other version
// than the one asked for would be a silent change.
func FindProgram(name string) (string, error) {
	folder := os.Getenv("AGENTTAINT_BIN")
	wanted, where := name, "PATH"
	if folder != "" {
		absolute, err := filepath.Abs(folder)
		if err != nil {
			return "", fmt.Errorf("%w: %w", ErrProgramNotFound, err)
		}
		wanted, where = filepath.Join(absolute, name), folder
	}
	found, err := exec.LookPath(wanted)
	if err != nil {
		return "", fmt.Errorf("%w: %s is not in %s; build it with `cargo build --release`", ErrProgramNotFound, name, where)
	}
	return found, nil
}
