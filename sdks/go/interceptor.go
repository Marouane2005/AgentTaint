package agenttaint

import (
	"context"
	"encoding/json/jsontext"
	"fmt"
)

// Interceptor asks the gateway on behalf of something else that agents act on,
// such as a database or a mail server. Carry out what Decide returns, and hand
// out only what went through Observe. After an error, let nothing pass.
type Interceptor struct {
	socket string
	// ReporterSecret is for Reserve and Report only.
	ReporterSecret string
}

// NewInterceptor uses the gateway behind a socket.
func NewInterceptor(socket string) *Interceptor { return &Interceptor{socket: socket} }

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

// ModelRequest is a request to a model that is about to be sent.
type ModelRequest struct {
	Model       string
	InputTokens uint64
	// MaxOutputTokens is what the price table says if it is nil.
	MaxOutputTokens *uint64
	// Capability is that of who asks, if agents have their own.
	Capability []byte
}

// ModelUsage is what is counted for a request to a model. CostMicros is in
// millionths of the currency of the operator's price table.
type ModelUsage struct {
	Tokens     uint64 `json:"tokens"`
	CostMicros uint64 `json:"cost_micros"`
}

// Reservation is what was set aside for a request. ID is for Report.
type Reservation struct {
	ID string `json:"id"`
	ModelUsage
}

// Reserve sets aside what a request to a model may use, before it is sent. The
// model has to be in the operator's price table.
func (i *Interceptor) Reserve(ctx context.Context, model ModelRequest) (Reservation, error) {
	asked := map[string]any{"model": model.Model, "input_tokens": model.InputTokens}
	if model.MaxOutputTokens != nil {
		asked["max_output_tokens"] = *model.MaxOutputTokens
	}
	request := map[string]any{"reserve": asked, "reporter_secret": i.ReporterSecret}
	if model.Capability != nil {
		request["capability"] = jsontext.Value(model.Capability)
	}
	var found struct {
		Reserved Reservation `json:"reserved"`
	}
	err := i.ask(ctx, request, "reserved", &found)
	return found.Reserved, err
}

// Report replaces what was reserved under id by what the request came to, and
// returns that. Without a report, all that was reserved stays counted.
func (i *Interceptor) Report(ctx context.Context, id, model string, inputTokens, outputTokens uint64) (ModelUsage, error) {
	request := map[string]any{"reporter_secret": i.ReporterSecret, "usage": map[string]any{
		"id": id, "model": model, "input_tokens": inputTokens, "output_tokens": outputTokens,
	}}
	var found struct {
		Counted ModelUsage `json:"counted"`
	}
	err := i.ask(ctx, request, "counted", &found)
	return found.Counted, err
}

func (i *Interceptor) ask(ctx context.Context, request map[string]any, expected string, found any) error {
	request["contract_version"] = ContractVersion
	return askSocket(ctx, i.socket, request, expected, found)
}
