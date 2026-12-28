// Package agenttaint puts the AgentTaint Gateway between an AI agent and its
// tools.
//
// Every decision is made by the agenttaint-gateway program; this package starts
// it, talks to it and enforces what it says.
package agenttaint

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// ErrGateway says that the gateway failed or gave an answer that makes no
// sense. Treat it as a refusal: nothing was allowed.
var ErrGateway = errors.New("gateway error")

// Refused is the error if the gateway did not let something through.
type Refused struct {
	Verdict     Verdict
	Reason      string
	DecisionID  string
	Explanation string
}

func (r *Refused) Error() string { return r.Explanation }

// Held says that a person can still approve it; then repeat exactly the same
// call.
func (r *Refused) Held() bool { return r.Verdict == Confirm }

// Options describes the session of a gateway. All of it may be left out.
type Options struct {
	// Task is what the user asked for. It is trusted, so it must be what the
	// user typed and never text a model wrote.
	Task string
	// Session is the id of the session. By default it is a random one.
	Session string
	// Capability is a file with the agent's capability, issued for Session.
	Capability string
}

func (o Options) arguments(config string) []string {
	// One argument each: a task may begin with a dash.
	arguments := []string{"--config=" + config}
	for _, given := range [][2]string{
		{"--task=", o.Task}, {"--session=", o.Session}, {"--capability=", o.Capability},
	} {
		if given[1] != "" {
			arguments = append(arguments, given[0]+given[1])
		}
	}
	return arguments
}

// Permitted is a request the gateway let through. Send Params, not the
// original.
type Permitted struct {
	Method string
	Params jsontext.Value
	id     int64
}

// Arguments decodes the checked arguments of a tool call.
func (p *Permitted) Arguments(into any) error {
	var params struct {
		Arguments jsontext.Value `json:"arguments"`
	}
	if err := json.Unmarshal(p.Params, &params); err != nil {
		return err
	}
	return decode(params.Arguments, into)
}

// Gateway is one session with the gateway, for code that carries out calls
// itself. It can be used by several goroutines.
//
// For every call: ask with CallTool, carry out what it returns, and pass the
// outcome through Result before the model sees it. A call that is not allowed
// ends in a *Refused.
//
// A session cannot be continued by a new process once it has read something, so
// keep the Gateway for as long as the conversation lasts, and Close it then.
type Gateway struct {
	session string
	command *exec.Cmd
	ended   chan struct{}

	// Held while a question is written, so that the answers come in the order of
	// waiting. It is apart from mu because a write may have to wait for the
	// answers to be read.
	writing sync.Mutex
	input   io.WriteCloser

	mu      sync.Mutex
	waiting []chan []byte
	closed  error
	lastID  int64
}

// Open starts a session. A gateway that cannot work with config says so in the
// error of the first call.
func Open(config string, options Options) (*Gateway, error) {
	program, err := FindProgram(gatewayProgram)
	if err != nil {
		return nil, err
	}
	if options.Session == "" {
		id := make([]byte, 8)
		rand.Read(id)
		options.Session = hex.EncodeToString(id)
	}
	command := exec.Command(program, append([]string{"evaluate"}, options.arguments(config)...)...)
	errorText := &tail{}
	command.Stderr = errorText
	input, err := command.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrGateway, err)
	}
	output, err := command.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrGateway, err)
	}
	if err := command.Start(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrGateway, err)
	}
	g := &Gateway{
		session: options.Session, command: command, input: input, ended: make(chan struct{}),
	}
	go g.listen(output, errorText)
	return g, nil
}

// Session is the id of the session.
func (g *Gateway) Session() string { return g.session }

// tail keeps the end of what is written to it.
type tail struct{ text []byte }

func (t *tail) Write(more []byte) (int, error) {
	t.text = append(t.text, more...)
	t.text = t.text[max(0, len(t.text)-10_000):]
	return len(more), nil
}

func (g *Gateway) listen(output io.Reader, errorText *tail) {
	answers := bufio.NewReader(output)
	for {
		// A line without its end is no answer.
		answer, err := answers.ReadBytes('\n')
		if err != nil {
			break
		}
		g.mu.Lock()
		if len(g.waiting) > 0 {
			g.waiting[0] <- answer
			g.waiting = g.waiting[1:]
		}
		g.mu.Unlock()
	}
	err := g.command.Wait()
	reason := strings.TrimSpace(string(errorText.text))
	if reason == "" {
		reason = fmt.Sprint(err)
	}
	g.mu.Lock()
	if g.closed == nil {
		g.closed = fmt.Errorf("%w: it stopped: %s", ErrGateway, reason)
	}
	for _, waiting := range g.waiting {
		close(waiting)
	}
	g.waiting = nil
	g.mu.Unlock()
	close(g.ended)
}

// Close ends the session. Its error is always nil.
func (g *Gateway) Close() error {
	g.mu.Lock()
	if g.closed == nil {
		g.closed = fmt.Errorf("%w: the session is closed", ErrGateway)
	}
	g.mu.Unlock()
	timer := time.AfterFunc(10*time.Second, func() { g.command.Process.Kill() })
	defer timer.Stop()
	g.writing.Lock()
	g.input.Close()
	g.writing.Unlock()
	<-g.ended
	return nil
}

// ask sends one line to the gateway and returns its answer.
func (g *Gateway) ask(line []byte) ([]byte, error) {
	answer := make(chan []byte, 1)
	g.writing.Lock()
	g.mu.Lock()
	closed := g.closed
	if closed == nil {
		g.waiting = append(g.waiting, answer)
	}
	g.mu.Unlock()
	if closed == nil {
		// If this fails, the end of the process says why.
		g.input.Write(append(line, '\n'))
	}
	g.writing.Unlock()
	if closed != nil {
		return nil, closed
	}
	received, ok := <-answer
	if !ok {
		g.mu.Lock()
		defer g.mu.Unlock()
		return nil, g.closed
	}
	return received, nil
}

type rpc struct {
	Version string    `json:"jsonrpc"`
	ID      int64     `json:"id"`
	Method  string    `json:"method,omitempty"`
	Params  any       `json:"params,omitzero"`
	Result  any       `json:"result,omitzero"`
	Error   *rpcError `json:"error,omitzero"`
}

type rpcError struct {
	Code    int            `json:"code"`
	Message string         `json:"message"`
	Data    toolResultMeta `json:"data,omitzero"`
}

type toolResultMeta struct {
	Decision *refusal `json:"agenttaint/decision"`
}

type refusal struct {
	ID          string  `json:"id"`
	Verdict     Verdict `json:"verdict"`
	Reason      string  `json:"reason"`
	Explanation string  `json:"explanation"`
}

func (r *refusal) asError(explanation string) error {
	switch r.Verdict {
	case Allow, Confirm, Block:
		return &Refused{r.Verdict, r.Reason, r.ID, explanation}
	}
	return fmt.Errorf("%w: unknown verdict %q", ErrGateway, r.Verdict)
}

// answer is what the gateway says to a line. One of the fields is set.
type answer struct {
	Span    string `json:"span"`
	Forward *struct {
		ID     int64          `json:"id"`
		Method string         `json:"method"`
		Params jsontext.Value `json:"params"`
		Result jsontext.Value `json:"result"`
	} `json:"forward"`
	Reply *struct {
		Error  *rpcError `json:"error"`
		Result *struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			Meta toolResultMeta `json:"_meta"`
		} `json:"result"`
	} `json:"reply"`
	Decision jsontext.Value `json:"decision"`

	raw []byte
}

// send asks with message as JSON. Text that is not Unicode is an error: the
// gateway would see something else than the caller.
func (g *Gateway) send(message any) (*answer, error) {
	line, err := json.Marshal(message)
	if err != nil {
		return nil, fmt.Errorf("%w: this cannot be checked: %w", ErrGateway, err)
	}
	received, err := g.ask(line)
	if err != nil {
		return nil, err
	}
	found := &answer{raw: bytes.TrimSpace(received)}
	if err := json.Unmarshal(received, found); err != nil {
		return nil, found.unexpected()
	}
	return found, nil
}

func (a *answer) unexpected() error {
	return fmt.Errorf("%w: unexpected answer: %s", ErrGateway, a.raw)
}

func (a *answer) refusal() error {
	if a.Reply == nil || (a.Reply.Error == nil && a.Reply.Result == nil) {
		return a.unexpected()
	}
	var parts []string
	var meta toolResultMeta
	if a.Reply.Error != nil {
		parts, meta = []string{a.Reply.Error.Message}, a.Reply.Error.Data
	} else {
		for _, part := range a.Reply.Result.Content {
			parts = append(parts, part.Text)
		}
		meta = a.Reply.Result.Meta
	}
	explanation := strings.Join(parts, "\n")
	if meta.Decision == nil {
		return &Refused{Verdict: Block, Explanation: explanation}
	}
	return meta.Decision.asError(explanation)
}

// Source says where content came from.
type Source struct {
	// Origin names it, for example with an address.
	Origin string
	// Kind is ToolResult if left out.
	Kind SourceKind
	// Trust is Untrusted if left out.
	Trust Trust
}

// Observe registers something the model is about to read and returns its id. If
// it fails, the model must not get to see the content.
func (g *Gateway) Observe(content string, source Source) (string, error) {
	if source.Kind == "" {
		source.Kind = ToolResult
	}
	if source.Trust == "" {
		source.Trust = Untrusted
	}
	found, err := g.send(map[string]any{"observe": map[string]any{
		"source": source.Kind, "trust": source.Trust, "origin": source.Origin, "content": content,
	}})
	if err != nil {
		return "", err
	}
	if found.Span == "" {
		return "", fmt.Errorf("%w: content was not registered: %s", ErrGateway, found.raw)
	}
	return found.Span, nil
}

// Request asks whether an MCP request may be sent. Without params, use nil.
func (g *Gateway) Request(method string, params any) (*Permitted, error) {
	g.mu.Lock()
	g.lastID++
	id := g.lastID
	g.mu.Unlock()
	if params == nil {
		params = struct{}{}
	}
	found, err := g.send(rpc{Version: "2.0", ID: id, Method: method, Params: params})
	if err != nil {
		return nil, err
	}
	if found.Forward == nil || found.Forward.ID != id || found.Forward.Method == "" {
		return nil, found.refusal()
	}
	return &Permitted{found.Forward.Method, found.Forward.Params, id}, nil
}

type toolCall struct {
	Name      string         `json:"name"`
	Arguments any            `json:"arguments"`
	Meta      map[string]any `json:"_meta,omitempty"`
}

// CallTool asks whether a tool may be called with these arguments: a struct or
// a map, or nil if there are none.
func (g *Gateway) CallTool(name string, arguments any) (*Permitted, error) {
	return g.CallToolAs(nil, name, arguments)
}

// CallToolAs is CallTool for another agent that shares the session. The
// capability is its chain, as `capability delegate` printed it.
func (g *Gateway) CallToolAs(capability []byte, name string, arguments any) (*Permitted, error) {
	if arguments == nil {
		arguments = struct{}{}
	}
	call := toolCall{Name: name, Arguments: arguments}
	if capability != nil {
		call.Meta = map[string]any{"agenttaint/capability": jsontext.Value(capability)}
	}
	return g.Request("tools/call", call)
}

// Result registers the MCP result of a request and returns what to show the
// model.
func (g *Gateway) Result(permitted *Permitted, result any) (jsontext.Value, error) {
	found, err := g.send(rpc{Version: "2.0", ID: permitted.id, Result: result})
	if err != nil {
		return nil, err
	}
	if found.Forward == nil || found.Forward.Result.Kind() != '{' {
		return nil, fmt.Errorf("%w: the result is withheld: it could not be recorded", ErrGateway)
	}
	return found.Forward.Result, nil
}

// Failure registers that a request failed. The message may reach the model too.
func (g *Gateway) Failure(permitted *Permitted, message string) error {
	failed := &rpcError{Code: -32000, Message: strings.ToValidUTF8(message, "\uFFFD")}
	found, err := g.send(rpc{Version: "2.0", ID: permitted.id, Error: failed})
	if err == nil && found.Forward == nil {
		return fmt.Errorf("%w: the failure could not be recorded", ErrGateway)
	}
	return err
}

// HTTPRequest is a request an agent wants to send.
type HTTPRequest struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body,omitempty"`
}

// HTTP asks whether an HTTP request may be sent, and returns the decision.
//
// Do not follow redirects on your own, and check the address the name resolves
// to. The egress proxy does both.
func (g *Gateway) HTTP(request HTTPRequest) (*PolicyDecision, error) {
	found, err := g.send(map[string]any{"http": request})
	if err != nil {
		return nil, err
	}
	if found.Decision == nil {
		return nil, fmt.Errorf("%w: the request was not understood: %s", ErrGateway, found.raw)
	}
	decision, err := ReadContract[PolicyDecision](found.Decision)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrGateway, err)
	}
	if decision.Verdict != Allow {
		explanation := fmt.Sprintf("%s %s: %s (%s)", request.Method, request.URL, decision.Verdict, decision.ReasonCode)
		return nil, &Refused{decision.Verdict, decision.ReasonCode, decision.DecisionID, explanation}
	}
	return &decision, nil
}
