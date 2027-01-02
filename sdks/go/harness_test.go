package agenttaint

import (
	"bufio"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const root = "../.."

// TestMain builds the programs first. This binary is also the MCP server of the
// tests.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "mcp-server" {
		mcpServer(len(os.Args) > 2)
		return
	}
	for _, what := range [][]string{
		{"--workspace", "--bins"},
		{"--package", "agent-os-gateway", "--example", "conformance_driver"},
	} {
		build := exec.Command("cargo", append([]string{"build", "--quiet", "--locked"}, what...)...)
		build.Dir, build.Stderr = root, os.Stderr
		if err := build.Run(); err != nil {
			fmt.Fprintln(os.Stderr, "the programs were not built:", err)
			os.Exit(1)
		}
	}
	target := os.Getenv("CARGO_TARGET_DIR")
	if target == "" {
		target = "target"
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(root, target)
	}
	os.Setenv("AGENTTAINT_BIN", filepath.Join(target, "debug"))
	os.Exit(m.Run())
}

// mcpServer is a minimal MCP server, over stdio or over HTTP.
func mcpServer(overHTTP bool) {
	reply := func(line []byte) []byte {
		var asked struct {
			ID     jsontext.Value `json:"id"`
			Method string         `json:"method"`
			Params struct {
				Arguments jsontext.Value `json:"arguments"`
			} `json:"params"`
		}
		if json.Unmarshal(line, &asked) != nil || asked.ID == nil {
			return nil
		}
		result := any(struct{}{})
		if asked.Method == "tools/call" {
			result = textResult("did " + string(asked.Params.Arguments))
		}
		answer, _ := json.Marshal(object{"jsonrpc": "2.0", "id": asked.ID, "result": result})
		return answer
	}
	if !overHTTP {
		lines := bufio.NewScanner(os.Stdin)
		for lines.Scan() {
			if answer := reply(lines.Bytes()); answer != nil {
				fmt.Printf("%s\n", answer)
			}
		}
		return
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	fmt.Println(listener.Addr())
	panic(http.Serve(listener, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprint(w, "page "+r.URL.Path)
			return
		}
		body, _ := io.ReadAll(r.Body)
		answer := reply(body)
		w.Header().Set("Content-Type", "application/json")
		if answer == nil {
			w.WriteHeader(http.StatusAccepted)
		}
		w.Write(answer)
	})))
}

type object = map[string]any

func textResult(text string) object {
	return object{"content": []object{{"type": "text", "text": text}}}
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func must[T any](value T, err error) func(*testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		check(t, err)
		return value
	}
}

func equal[T comparable](t *testing.T, got, want T) {
	t.Helper()
	if got != want {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func failsWith(t *testing.T, err, kind error) {
	t.Helper()
	if !errors.Is(err, kind) {
		t.Fatalf("got %v, want %v", err, kind)
	}
}

func refused(t *testing.T, err error) *Refused {
	t.Helper()
	var found *Refused
	if !errors.As(err, &found) {
		t.Fatalf("not refused: %v", err)
	}
	return found
}

// parse reads JSON for a test. Numbers stay as written.
func parse[T any](t *testing.T, text []byte, options ...json.Options) T {
	t.Helper()
	var found T
	check(t, decode(text, &found, append(options, json.MatchCaseInsensitiveNames(true))...))
	return found
}

// fixture reads a file of the corpus. A field the test does not know is an error,
// so that no case is left out unnoticed.
func fixture[T any](t *testing.T, name string) T {
	t.Helper()
	text := must(os.ReadFile(filepath.Join(root, "conformance/fixtures", name)))(t)
	return parse[T](t, text, json.RejectUnknownMembers(true))
}

// setup is a directory as `agenttaint-gateway init` creates it.
type setup struct {
	t        *testing.T
	folder   string
	config   string
	log      string
	approver Approver
}

func newSetup(t *testing.T) *setup {
	t.Helper()
	s := &setup{t: t, folder: filepath.Join(t.TempDir(), "gateway")}
	s.run("init", s.folder)
	s.config, s.log = s.path("agenttaint.json"), s.path("audit.log")
	s.approver = Approver{s.config, s.path("approver.key"), s.path("log.pub"), "mara"}
	return s
}

func (s *setup) path(name string) string { return filepath.Join(s.folder, name) }

func (s *setup) run(arguments ...string) []byte {
	s.t.Helper()
	return must(exec.Command(must(FindProgram(gatewayProgram))(s.t), arguments...).Output())(s.t)
}

func (s *setup) change(settings object) {
	s.t.Helper()
	config := parse[object](s.t, must(os.ReadFile(s.config))(s.t))
	maps.Copy(config, settings)
	check(s.t, os.WriteFile(s.config, must(json.Marshal(config))(s.t), 0o600))
}

func (s *setup) open(options Options) *Gateway {
	s.t.Helper()
	g := must(Open(s.config, options))(s.t)
	s.t.Cleanup(func() { g.Close() })
	return g
}

var limits = ResourceLimits{
	MemoryBytes: 512 << 20, MaxProcesses: 16, CPUMillisPerSecond: 1000, WallClockMS: 20_000,
}

func (s *setup) addWorkspace() string {
	s.t.Helper()
	check(s.t, os.Mkdir(s.path("workspace"), 0o700))
	s.change(object{"workspace": object{"root": "workspace", "limits": limits}})
	return s.path("workspace")
}

// addAgents returns the capability of the agent the operator starts.
func (s *setup) addAgents(more ...string) []byte {
	s.t.Helper()
	s.run("capability", "init", s.folder)
	check(s.t, os.Mkdir(s.path("revoked"), 0o700))
	s.change(object{
		"capabilities": object{"issuer_public_key": "issuer.pub", "revocations_dir": "revoked"},
		"agents":       object{"issuer_key": "issuer.key"},
	})
	files := must(filepath.EvalSymlinks(s.folder))(s.t) + "/workspace/*"
	return s.run(append([]string{"capability", "issue", "--operation=ipc_send",
		"--operation=agent_spawn", "--operation=file_open", "--operation=file_write",
		"--operation=mcp_tool", "--resource=lead", "--resource=lead/*", "--resource=model.*",
		"--resource=" + files, "--agent=lead", "--session=s1", "--children=1",
		"--key=" + s.path("issuer.key")}, more...)...)
}

func (s *setup) lastDecision() DecisionRecord {
	s.t.Helper()
	lines := strings.Split(strings.TrimSpace(string(must(os.ReadFile(s.log))(s.t))), "\n")
	last := parse[struct {
		Payload jsontext.Value `json:"payload"`
	}](s.t, []byte(lines[len(lines)-1]))
	return must(ReadContract[DecisionRecord](last.Payload))(s.t)
}

func (s *setup) verify(log string) (string, error) {
	s.t.Helper()
	program := must(FindProgram(gatewayProgram))(s.t)
	said, err := exec.Command(program, "verify", "--public-key", s.path("log.pub"), log).CombinedOutput()
	return string(said), err
}

// lines is a program that answers every line with one.
type lines struct {
	input  io.Writer
	output *bufio.Reader
}

func startLines(t *testing.T, command ...string) *lines {
	t.Helper()
	process := exec.Command(command[0], command[1:]...)
	process.Stderr = os.Stderr
	l := &lines{must(process.StdinPipe())(t), bufio.NewReader(must(process.StdoutPipe())(t))}
	check(t, process.Start())
	t.Cleanup(func() {
		process.Process.Kill()
		process.Wait()
	})
	return l
}

func (l *lines) read(t *testing.T) []byte {
	t.Helper()
	return must(l.output.ReadBytes('\n'))(t)
}

func (l *lines) ask(t *testing.T, message any) []byte {
	t.Helper()
	line := must(json.Marshal(message))(t)
	must(l.input.Write(append(line, '\n')))(t)
	return l.read(t)
}

func startDriver(t *testing.T) *lines {
	t.Helper()
	return startLines(t, filepath.Join(os.Getenv("AGENTTAINT_BIN"), "examples/conformance_driver"))
}
