package agenttaint

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"net"
	"time"
)

// Finished is what a command wrote and how it ended.
type Finished struct {
	ExitCode int
	Stdout   string
	Stderr   string
}

// Workspace is the commands and files of a gateway, from the agent's side.
//
// Every method fails with a *Refused if the gateway does not allow it, and with
// ErrGateway if it cannot be done.
type Workspace struct {
	socket     string
	capability jsontext.Value
}

// NewWorkspace uses the workspace behind a socket.
func NewWorkspace(socket string) *Workspace {
	return &Workspace{socket: socket}
}

// Run runs a shell command in the sandbox. If dir is empty, it starts in the
// root of the workspace.
func (w *Workspace) Run(ctx context.Context, command, dir string) (*Finished, error) {
	found := &struct {
		Exit   *int   `json:"exit"`
		Stdout string `json:"stdout"`
		Stderr string `json:"stderr"`
	}{}
	err := w.ask(ctx, "shell", map[string]any{"command": command, "working_dir": dir}, "exit", found)
	if err != nil {
		return nil, err
	}
	if found.Exit == nil {
		return nil, fmt.Errorf("%w: the command has no exit code", ErrGateway)
	}
	return &Finished{*found.Exit, found.Stdout, found.Stderr}, nil
}

// Read returns the text of a file.
func (w *Workspace) Read(ctx context.Context, path string) (string, error) {
	var found struct {
		Content string `json:"content"`
	}
	err := w.ask(ctx, "read", map[string]any{"path": path}, "content", &found)
	return found.Content, err
}

// Write creates or replaces a file.
func (w *Workspace) Write(ctx context.Context, path, content string) error {
	request := map[string]any{"path": path, "content": content}
	return w.ask(ctx, "write", request, "written", nil)
}

// ask sends one request and reads its answer, which has to have the field
// expected, into found.
func (w *Workspace) ask(ctx context.Context, verb string, what any, expected string, found any) error {
	request := map[string]any{verb: what}
	if w.capability != nil {
		request["capability"] = w.capability
	}
	return askSocket(ctx, w.socket, request, expected, found)
}

func askSocket(ctx context.Context, socket string, request map[string]any, expected string, found any) error {
	line, err := json.Marshal(request)
	if err != nil {
		return fmt.Errorf("%w: this cannot be checked: %w", ErrGateway, err)
	}
	received, err := exchange(ctx, socket, append(line, '\n'))
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return fmt.Errorf("%w: it does not answer: %w", ErrGateway, err)
	}

	var answer map[string]jsontext.Value
	if err := json.Unmarshal(received, &answer); err != nil {
		return fmt.Errorf("%w: unexpected answer: %s", ErrGateway, received)
	}
	// Gateways before 1.8 do not say which version they speak.
	if said, ok := answer["contract_version"]; ok {
		var version string
		if json.Unmarshal(said, &version) != nil {
			version = string(said)
		}
		if _, err := CheckVersion(version); err != nil {
			return fmt.Errorf("%w: it answers in another version: %w", ErrGateway, err)
		}
	}
	if _, ok := answer[expected]; ok {
		if found == nil {
			return nil
		}
		if err := json.Unmarshal(received, found); err != nil {
			return fmt.Errorf("%w: unexpected answer: %w", ErrGateway, err)
		}
		return nil
	}
	var refused refusal
	if json.Unmarshal(answer["refused"], &refused) == nil {
		return refused.asError(refused.Explanation)
	}
	return fmt.Errorf("%w: %s", ErrGateway, bytes.TrimSpace(received))
}

func exchange(ctx context.Context, socket string, line []byte) ([]byte, error) {
	var dialer net.Dialer
	connection, err := dialer.DialContext(ctx, "unix", socket)
	if err != nil {
		return nil, err
	}
	defer connection.Close()
	stop := context.AfterFunc(ctx, func() { connection.Close() })
	defer stop()
	if _, err := connection.Write(line); err != nil {
		return nil, err
	}
	return io.ReadAll(connection)
}

// Grant is what a new agent may do.
type Grant struct {
	Operations []OperationKind
	Resources  []string
	Calls      uint64
	// Children is how many agents it may start itself.
	Children uint32
	// Minutes is how long it lasts. An hour if left out.
	Minutes uint64
	// Tokens, CostMicros and NetworkBytes are the starter's own limits if nil.
	// CostMicros is in millionths of the currency of the operator's price table.
	Tokens       *uint64
	CostMicros   *uint64
	NetworkBytes *uint64
}

// Agent is one of several agents that share a session, told apart by
// capability. Its files and commands are those of the workspace, if there is
// one.
type Agent struct{ Workspace }

// NewAgent uses the agents behind a socket as the one that holds capability.
func NewAgent(socket string, capability []byte) *Agent {
	return &Agent{Workspace{socket, jsontext.Value(capability).Clone()}}
}

// Capability is the JSON to give to the program of this agent. Who holds it can
// act as this agent.
func (a *Agent) Capability() []byte { return a.capability.Clone() }

// Spawn starts an agent that may do part of what this one may. It is called
// "<this agent>/<name>".
func (a *Agent) Spawn(ctx context.Context, name string, grant Grant) (*Agent, error) {
	if grant.Minutes == 0 {
		grant.Minutes = 60
	}
	request := map[string]any{
		"name": name, "operations": grant.Operations, "resources": grant.Resources,
		"calls": grant.Calls, "children": grant.Children, "minutes": grant.Minutes,
	}
	limits := map[string]*uint64{
		"tokens": grant.Tokens, "cost_micros": grant.CostMicros, "network_bytes": grant.NetworkBytes,
	}
	for name, limit := range limits {
		if limit != nil {
			request[name] = *limit
		}
	}
	var found struct {
		Capability jsontext.Value `json:"capability"`
	}
	if err := a.ask(ctx, "spawn", request, "capability", &found); err != nil {
		return nil, err
	}
	return NewAgent(a.socket, found.Capability), nil
}

// Send leaves a message for another agent, or for this one.
func (a *Agent) Send(ctx context.Context, recipient, message string) error {
	return a.ask(ctx, "send", map[string]any{"to": recipient, "message": message}, "sent", nil)
}

// Receive returns the oldest unread message, or nil if there is none. It waits
// for one up to wait, at most 30 seconds.
func (a *Agent) Receive(ctx context.Context, wait time.Duration) (*AgentMessage, error) {
	var found struct {
		Message jsontext.Value `json:"message"`
	}
	request := map[string]any{"wait_ms": max(0, wait.Milliseconds())}
	if err := a.ask(ctx, "receive", request, "message", &found); err != nil {
		return nil, err
	}
	if found.Message.Kind() == 'n' {
		return nil, nil
	}
	message, err := ReadContract[AgentMessage](found.Message)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrGateway, err)
	}
	return &message, nil
}

// Budget is what an agent may use, has used and has left. Left also counts what
// those who started it have used, and is nil where there is no limit.
type Budget struct {
	Limits CapabilityBudget `json:"limits"`
	Used   struct {
		Calls    uint64 `json:"calls"`
		Children uint64 `json:"children"`
		Usage
	} `json:"used"`
	Left struct {
		Calls        uint64  `json:"calls"`
		Tokens       *uint64 `json:"tokens"`
		CostMicros   *uint64 `json:"cost_micros"`
		NetworkBytes *uint64 `json:"network_bytes"`
	} `json:"left"`
}

// Budget asks what this agent may use, has used and has left.
func (a *Agent) Budget(ctx context.Context) (Budget, error) {
	var found struct {
		Budget Budget `json:"budget"`
	}
	err := a.ask(ctx, "budget", struct{}{}, "budget", &found)
	return found.Budget, err
}
