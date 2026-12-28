package agenttaint

import (
	"fmt"
	"os/exec"
	"strings"
)

// Approver approves or denies held decisions with the approver's private key.
//
// Use it in the program a person sits in front of, never in the agent's:
// whoever can read Key can approve anything.
type Approver struct {
	Config       string
	Key          string
	LogPublicKey string
	// Name is recorded with every answer.
	Name string
}

// Describe returns the action and why it is held, to show before asking.
func (a *Approver) Describe(decisionID string) (string, error) {
	// 1 means: shown, and waiting for an answer.
	return a.approve(decisionID, 1)
}

// Approve lets the exact action through once, if it is repeated within some
// minutes. 10 if minutes is 0.
func (a *Approver) Approve(decisionID string, minutes uint) error {
	if minutes == 0 {
		minutes = 10
	}
	_, err := a.approve(decisionID, 0, "--yes", fmt.Sprintf("--minutes=%d", minutes))
	return err
}

// Deny refuses the action for the rest of its session.
func (a *Approver) Deny(decisionID string) error {
	_, err := a.approve(decisionID, 0, "--deny")
	return err
}

// Stop ends a session for good. Whatever its agents still ask for is refused.
func (a *Approver) Stop(session string) error {
	_, err := a.run("stop", session, 0)
	return err
}

func (a *Approver) approve(decisionID string, expected int, more ...string) (string, error) {
	return a.run("approve", decisionID, expected, append(more, "--log-public-key="+a.LogPublicKey)...)
}

func (a *Approver) run(command, subject string, expected int, more ...string) (string, error) {
	program, err := FindProgram(gatewayProgram)
	if err != nil {
		return "", err
	}
	arguments := append([]string{
		command, "--config=" + a.Config, "--key=" + a.Key, "--approver=" + a.Name,
	}, more...)
	process := exec.Command(program, append(arguments, "--", subject)...)
	var said strings.Builder
	process.Stderr = &said
	err = process.Run()
	text := strings.TrimSpace(said.String())
	if process.ProcessState == nil || process.ProcessState.ExitCode() != expected {
		if text == "" {
			text = fmt.Sprint(err)
		}
		return "", fmt.Errorf("%w: %s", ErrGateway, text)
	}
	return text, nil
}
