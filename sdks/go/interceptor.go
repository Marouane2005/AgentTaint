package agenttaint

import (
	"context"
	"encoding/json/jsontext"
	"fmt"
)

// Interceptor asks the gateway on behalf of something else that agents act on,
// such as a database or a mail server. Carry out what Decide returns, and hand
// out only what went through Observe. After an error, let nothing pass.
type Interceptor struct{ socket string }

// NewInterceptor uses the gateway behind a socket.
func NewInterceptor(socket string) *Interceptor { return &Interceptor{socket} }

// Action is something an agent is about to do.
type Action struct {
	Operation OperationKind
	// Target is what is used, like "sql.query".
	Target    string
	Arguments any
	// Kinds marks arguments that are more sensitive than they look, for
	// example as "opaque".
	Kinds map[string]ArgumentKind
	// Capability is that of who acts, if agents have their own.
	Capability []byte
}

// Session is the one that everything counts for.
func (i *Interceptor) Session(ctx context.Context) (string, error) {
	var found struct {
		Hello struct {
			Session string `json:"session"`
		} `json:"hello"`
	}
	err := i.ask(ctx, map[string]any{"hello": struct{}{}}, "hello", &found)
	return found.Hello.Session, err
}

// Decide reads the arguments to use into checked, if the action is allowed.
func (i *Interceptor) Decide(ctx context.Context, action Action, checked any) error {
	kinds := action.Kinds
	if kinds == nil {
		kinds = map[string]ArgumentKind{}
	}
	request := map[string]any{"decide": map[string]any{
		"operation": action.Operation, "target": action.Target,
		"arguments": action.Arguments, "kinds": kinds,
	}}
	if action.Capability != nil {
		request["capability"] = jsontext.Value(action.Capability)
	}
	var found struct {
		Allowed struct {
			Arguments jsontext.Value `json:"arguments"`
		} `json:"allowed"`
	}
	if err := i.ask(ctx, request, "allowed", &found); err != nil {
		return err
	}
	if err := decode(found.Allowed.Arguments, checked); err != nil {
		return fmt.Errorf("%w: unexpected arguments: %w", ErrGateway, err)
	}
	return nil
}

// Observe registers what the agent is about to read, as untrusted, and returns
// its id.
func (i *Interceptor) Observe(ctx context.Context, origin, content string) (string, error) {
	var found struct {
		Span string `json:"span"`
	}
	request := map[string]any{"observe": map[string]any{"origin": origin, "content": content}}
	err := i.ask(ctx, request, "span", &found)
	return found.Span, err
}

func (i *Interceptor) ask(ctx context.Context, request map[string]any, expected string, found any) error {
	request["contract_version"] = ContractVersion
	return askSocket(ctx, i.socket, request, expected, found)
}
