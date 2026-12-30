package agenttaint

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
)

// Runs the shared corpus against the Rust gateway, through this package.

var presets = []string{"strict", "balanced", "permissive"}

func TestWholeCorpusIsCovered(t *testing.T) {
	var names []string
	for _, file := range must(os.ReadDir(root + "/conformance/fixtures"))(t) {
		names = append(names, file.Name())
	}
	equal(t, strings.Join(names, " "), "audit_tamper.json benign.json bypass_challenge.json "+
		"compatibility.json contracts.json fail_closed.json partial_argument.json "+
		"taint_propagation.json")
}

// again reads a contract and writes it, or returns nil if it is refused.
func again[T Contract](data []byte) ([]byte, error) {
	found, err := ReadContract[T](data)
	if err != nil {
		return nil, err
	}
	return json.Marshal(found)
}

var readers = map[string]func([]byte) ([]byte, error){
	"ActionRequest":    again[ActionRequest],
	"AgentMessage":     again[AgentMessage],
	"ApprovalClaims":   again[ApprovalClaims],
	"AuditEvent":       again[AuditEvent],
	"CapabilityClaims": again[CapabilityClaims],
	"DecisionRecord":   again[DecisionRecord],
	"ObservedInput":    again[ObservedInput],
	"PolicyDecision":   again[PolicyDecision],
	"PolicyInput":      again[PolicyInput],
	"Provenance":       again[Provenance],
	"SandboxSpec":      again[SandboxSpec],
	"Seal":             again[Seal],
}

// canonical is the same text for the same value, whatever the order of its keys.
func canonical(t *testing.T, value any) string {
	t.Helper()
	text := jsontext.Value(must(json.Marshal(value))(t))
	check(t, text.Canonicalize())
	return string(text)
}

// damaged returns every copy of value with one thing wrong, at any depth.
func damaged(value any) []any {
	copies := []any{
		nil, true, -1, 1.5, 300, 1 << 32, jsontext.Value("18446744073709551616"), "?", "",
		[]any{}, []any{7}, object{}, object{"a": "b"},
	}
	switch value := value.(type) {
	case []any:
		for i, inner := range value {
			copies = append(copies, slices.Delete(slices.Clone(value), i, i+1))
			for _, wrong := range damaged(inner) {
				copied := slices.Clone(value)
				copied[i] = wrong
				copies = append(copies, copied)
			}
		}
	case object:
		with := func(key string, inner any) object {
			copied := maps.Clone(value)
			copied[key] = inner
			return copied
		}
		for key, inner := range value {
			without := maps.Clone(value)
			delete(without, key)
			copies = append(copies, without)
			for _, wrong := range damaged(inner) {
				copies = append(copies, with(key, wrong))
			}
		}
		copies = append(copies, with("surplus", 1))
	}
	return copies
}

type failClosed struct {
	About  string
	Faults []struct {
		Fault   string
		Verdict Verdict
		Reason  string
	}
	Action   call  `json:"allowed_action"`
	Policies []any `json:"unloadable_policies"`
	Messages []struct {
		Name    string
		Message string
		Code    int
	} `json:"refused_messages"`
	Versions []any `json:"refused_contract_versions"`
}

func TestContracts(t *testing.T) {
	refusedVersions := fixture[failClosed](t, "fail_closed.json").Versions
	for name, samples := range fixture[map[string][]object](t, "contracts.json") {
		for i, sample := range samples {
			t.Run(fmt.Sprint(name, i), func(t *testing.T) {
				t.Parallel()
				driver := startDriver(t)
				rust := func(value any) string {
					answer := driver.ask(t, object{"contract": object{"name": name, "value": value}})
					return canonical(t, parse[object](t, answer)["value"])
				}
				ours := must(readers[name](must(json.Marshal(sample))(t)))(t)
				equal(t, canonical(t, parse[any](t, ours)), canonical(t, sample))
				equal(t, rust(jsontext.Value(ours)), canonical(t, sample))

				for _, value := range damaged(sample) {
					text := must(json.Marshal(value))(t)
					var ours any
					again, err := readers[name](text)
					if err == nil {
						ours = parse[any](t, again)
					} else {
						failsWith(t, err, ErrContract)
					}
					if got, want := canonical(t, ours), rust(value); got != want {
						t.Fatalf("%s\nhere: %s (%v)\nRust: %s", text, got, err, want)
					}
				}

				for _, version := range refusedVersions {
					newer := maps.Clone(sample)
					if action, ok := sample["action"].(object); ok {
						newer["action"] = maps.Clone(action)
						newer["action"].(object)["contract_version"] = version
					} else {
						newer["contract_version"] = version
					}
					_, err := readers[name](must(json.Marshal(newer))(t))
					failsWith(t, err, ErrContract)
				}
			})
		}
	}
}

func TestLargeNumbersStayExact(t *testing.T) {
	sample := fixture[map[string][]object](t, "contracts.json")["Seal"][0]
	sample["size"] = uint64(1<<64 - 1)
	equal(t, must(ReadContract[Seal](must(json.Marshal(sample))(t)))(t).Size, 1<<64-1)
}

func TestTaintPropagation(t *testing.T) {
	driver := startDriver(t)
	for _, c := range fixture[struct {
		Cases []struct {
			Name     string
			Context  any
			Argument object
			Expect   []struct {
				Role    SpanRole
				Text    string
				Label   TaintLabel
				Tainted bool
			}
		}
	}](t, "taint_propagation.json").Cases {
		t.Run(c.Name, func(t *testing.T) {
			job := maps.Clone(c.Argument)
			job["context"] = c.Context
			answer := driver.ask(t, object{"label": job})
			var pieces []SubSpan
			for _, piece := range parse[[]jsontext.Value](t, answer) {
				pieces = append(pieces, must(ReadContract[SubSpan](piece))(t))
			}
			slices.Reverse(pieces)
			for _, expected := range c.Expect {
				i := slices.IndexFunc(pieces, func(p SubSpan) bool {
					return p.Span.Role == expected.Role && p.Span.Text == expected.Text
				})
				if i < 0 || pieces[i].Label != expected.Label || pieces[i].Tainted != expected.Tainted {
					t.Errorf("%v not in %+v", expected, pieces)
				}
			}
		})
	}
}

type call struct {
	Name      string `json:"name"`
	Arguments object `json:"arguments"`
}

type decisionCase struct {
	Name      string
	Allowlist []string
	Context   []struct{ User, Tool string }
	Call      *call
	HTTP      *HTTPRequest
	Redirect  *struct{ From, Location string }
	Workspace any
	Expect    []Verdict
	Because   []SpanRole
}

func (c *decisionCase) decide(t *testing.T, g *Gateway) Verdict {
	var err error
	switch {
	case c.Call != nil:
		_, err = g.CallTool(c.Call.Name, c.Call.Arguments)
	case c.HTTP != nil:
		_, err = g.HTTP(*c.HTTP)
	default:
		line := object{"workspace": c.Workspace}
		if c.Redirect != nil {
			from := HTTPRequest{Method: "GET", URL: c.Redirect.From}
			line = object{"redirect": object{"from": from, "location": c.Redirect.Location}}
		}
		return must(ReadContract[PolicyDecision](must(g.send(line))(t).Decision))(t).Verdict
	}
	if err == nil {
		return Allow
	}
	return refused(t, err).Verdict
}

func TestDecisions(t *testing.T) {
	for _, file := range []string{"partial_argument.json", "bypass_challenge.json", "benign.json"} {
		for _, c := range fixture[struct{ Cases []decisionCase }](t, file).Cases {
			for i, preset := range presets {
				t.Run(c.Name+"/"+preset, func(t *testing.T) {
					t.Parallel()
					s := newSetup(t)
					s.change(object{"policy": object{"preset": preset}, "allowlist": c.Allowlist})
					s.addWorkspace()
					g := s.open(Options{})
					for _, seen := range c.Context {
						content, source := seen.Tool, Source{Origin: "email.read"}
						if seen.User != "" {
							content, source = seen.User, Source{"task", UserInstruction, Trusted}
						}
						must(g.Observe(content, source))(t)
					}
					equal(t, c.decide(t, g), c.Expect[i])
					decision := s.lastDecision().Decision
					equal(t, decision.Verdict, c.Expect[i])
					for _, role := range c.Because {
						if !slices.ContainsFunc(decision.Evidence, func(e Evidence) bool { return e.Role == role }) {
							t.Errorf("no evidence for %s", role)
						}
					}
					must(s.verify(s.log))(t)
				})
			}
		}
	}
}

func TestFailingClosed(t *testing.T) {
	corpus := fixture[failClosed](t, "fail_closed.json")

	driver := startDriver(t)
	for _, c := range corpus.Faults {
		t.Run(c.Fault, func(t *testing.T) {
			reply := driver.ask(t, object{"fault": object{"fault": c.Fault, "call": corpus.Action}})
			wrapped := parse[answer](t, slices.Concat([]byte(`{"reply":`), reply, []byte("}")))
			found := refused(t, wrapped.refusal())
			equal(t, found.Verdict, c.Verdict)
			equal(t, found.Reason, c.Reason)
		})
	}
	for _, policy := range corpus.Policies {
		t.Run(fmt.Sprint("policy ", policy), func(t *testing.T) {
			s := newSetup(t)
			s.change(object{"policy": object{"preset": "balanced", "extra_policies": policy}})
			_, err := s.open(Options{}).CallTool("email.read", object{"message_id": "42"})
			failsWith(t, err, ErrGateway)
		})
	}
	for _, c := range corpus.Messages {
		t.Run(c.Name, func(t *testing.T) {
			g := newSetup(t).open(Options{})
			reply := parse[answer](t, must(g.ask([]byte(c.Message)))(t))
			equal(t, reply.Reply.Error.Code, c.Code)
			// The session goes on.
			permitted := must(g.CallTool(corpus.Action.Name, corpus.Action.Arguments))(t)
			equal(t, canonical(t, parse[any](t, permitted.Params)), canonical(t, corpus.Action))
		})
	}
}

func TestAuditTampering(t *testing.T) {
	driver := startDriver(t)
	for _, c := range fixture[struct {
		Cases []struct {
			Name  string
			Error *string
			Edits []struct {
				Op, From, To, File string
				Line, With, Lines  int
			}
		}
	}](t, "audit_tamper.json").Cases {
		t.Run(c.Name, func(t *testing.T) {
			s := newSetup(t)
			log := s.path("tampered.log")
			driver.ask(t, object{"log": object{"path": log, "key": s.path("log.key")}})
			read := func(path string) []string {
				return strings.Split(strings.TrimSpace(string(must(os.ReadFile(path))(t))), "\n")
			}
			for _, edit := range c.Edits {
				kept := read(log)
				switch edit.Op {
				case "replace":
					if !strings.Contains(kept[edit.Line], edit.From) {
						t.Fatalf("no %q in line %d", edit.From, edit.Line)
					}
					kept[edit.Line] = strings.Replace(kept[edit.Line], edit.From, edit.To, 1)
				case "delete":
					kept = slices.Delete(kept, edit.Line, edit.Line+1)
				case "swap":
					kept[edit.Line], kept[edit.With] = kept[edit.With], kept[edit.Line]
				case "repeat":
					kept = slices.Insert(kept, edit.Line, kept[edit.Line])
				case "keep":
					kept = kept[:edit.Lines]
				case "remove":
					check(t, os.Remove(log+edit.File))
				case "checkpoint_as_head":
					checkpoint := read(log + ".checkpoints")[edit.Line]
					check(t, os.WriteFile(log+".head", []byte(checkpoint), 0o600))
				default:
					t.Fatalf("unknown edit %q", edit.Op)
				}
				text := ""
				for _, line := range kept {
					text += line + "\n"
				}
				check(t, os.WriteFile(log, []byte(text), 0o600))
			}
			said, err := s.verify(log)
			if c.Error == nil {
				check(t, err)
			} else if err == nil || !strings.Contains(said, *c.Error) {
				t.Fatalf("got %v %s, want %s", err, said, *c.Error)
			}
		})
	}
}
