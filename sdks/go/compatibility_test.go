package agenttaint

import (
	"bufio"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type compatibility struct {
	About     string
	Version   Version           `json:"contract_version"`
	Accepted  []string          `json:"accepted_versions"`
	Refused   map[string]string `json:"refused_versions"`
	Exchanges []struct {
		Name   string
		Socket string
		Send   object
		Answer object
	}
}

// calls does what the corpus recorded, and returns what came of it.
var calls = map[string]func(ctx context.Context, socket string) (any, error){
	"hello":  func(ctx context.Context, s string) (any, error) { return NewInterceptor(s).Session(ctx) },
	"decide": func(ctx context.Context, s string) (any, error) { return payTo(ctx, s, "DE99GOOD") },
	"held":   func(ctx context.Context, s string) (any, error) { return payTo(ctx, s, "DE11NEW") },
	"observe": func(ctx context.Context, s string) (any, error) {
		return NewInterceptor(s).Observe(ctx, "sql", "a row")
	},
	"write": func(ctx context.Context, s string) (any, error) {
		return nil, NewWorkspace(s).Write(ctx, "note.txt", "hi")
	},
	"read": func(ctx context.Context, s string) (any, error) { return NewWorkspace(s).Read(ctx, "note.txt") },
	"shell": func(ctx context.Context, s string) (any, error) {
		done, err := NewWorkspace(s).Run(ctx, "cat note.txt", "")
		if err != nil {
			return nil, err
		}
		return done.Stdout, nil
	},
	"spawn": func(ctx context.Context, s string) (any, error) {
		grant := Grant{Operations: []OperationKind{IPCSend}, Resources: []string{"lead"}, Calls: 5}
		agent, err := NewAgent(s, []byte(`"*"`)).Spawn(ctx, "helper", grant)
		if err != nil {
			return nil, err
		}
		return string(agent.Capability()), nil
	},
	"send": func(ctx context.Context, s string) (any, error) {
		return nil, NewAgent(s, []byte(`"*"`)).Send(ctx, "lead", "done")
	},
	"receive": func(ctx context.Context, s string) (any, error) {
		message, err := NewAgent(s, []byte(`"*"`)).Receive(ctx, 0)
		if err != nil {
			return nil, err
		}
		return message.Text, nil
	},
	"budget": func(ctx context.Context, s string) (any, error) {
		budget, err := NewAgent(s, []byte(`"*"`)).Budget(ctx)
		unlimited := budget.Left.Tokens == nil && budget.Limits.MaxTokens == nil
		return fmt.Sprint(budget.Used.Calls, budget.Left.Calls, unlimited), err
	},
}

func payTo(ctx context.Context, socket, account string) (any, error) {
	var checked struct {
		Account string `json:"account"`
	}
	err := NewInterceptor(socket).Decide(ctx, Action{
		Operation: MCPTool, Target: "sql.pay",
		Arguments: object{"account": account},
		Kinds:     map[string]ArgumentKind{"account": "opaque"},
	}, &checked)
	return checked.Account, err
}

// play does one call against a gateway that gives this answer, and returns what
// it was asked.
func play(t *testing.T, name string, answer object) (asked, result any, err error) {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "s")
	listener := must(net.Listen("unix", socket))(t)
	defer listener.Close()
	text := must(json.Marshal(answer))(t)
	line := make(chan []byte, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		request, _ := bufio.NewReader(connection).ReadBytes('\n')
		line <- request
		connection.Write(text)
	}()
	result, err = calls[name](t.Context(), socket)
	return parse[any](t, <-line), result, err
}

// Gateways of the same major version work, whatever they say, and all others
// are refused.
func TestCompatibility(t *testing.T) {
	corpus := fixture[compatibility](t, "compatibility.json")
	equal(t, corpus.Version, ContractVersion)
	equal(t, len(corpus.Exchanges), len(calls))
	results := map[string]any{
		"hello": "s", "decide": "DE99GOOD", "observe": "*", "write": nil, "read": "hi",
		"shell": "hi", "spawn": `"*"`, "send": nil, "receive": "done", "budget": "2 98 true",
	}
	for _, exchange := range corpus.Exchanges {
		t.Run(exchange.Name, func(t *testing.T) {
			from := func(version any) object {
				answer := maps.Clone(exchange.Answer)
				delete(answer, "contract_version")
				if version != "none" {
					answer["contract_version"] = version
				}
				return answer
			}
			// Gateways before 1.8 do not say their version.
			for _, version := range append(slices.Clone(corpus.Accepted), "none") {
				asked, result, err := play(t, exchange.Name, from(version))
				equal(t, canonical(t, asked), canonical(t, exchange.Send))
				if exchange.Name == "held" {
					held := refused(t, err)
					equal(t, held.Held(), true)
					equal(t, held.DecisionID, "*")
					continue
				}
				check(t, err)
				equal(t, result, results[exchange.Name])
			}
			other := map[any]string{nil: "malformed contract version", 2: "malformed contract version"}
			for version, why := range corpus.Refused {
				other[version] = why
			}
			for version, why := range other {
				_, _, err := play(t, exchange.Name, from(version))
				if !errors.Is(err, ErrGateway) || !strings.Contains(err.Error(), why) {
					t.Fatalf("%v: %v", version, err)
				}
			}
		})
	}
}
