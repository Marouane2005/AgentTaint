package agenttaint

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
)

const anyPort = "127.0.0.1:0"

var address = regexp.MustCompile(`http://\S+`)

// ProxyCommand returns the command that runs a stdio MCP server behind the
// gateway. Give it to an MCP client in place of server. If egress is not empty,
// an egress proxy of the same session listens there.
func ProxyCommand(config string, server []string, egress string, options Options) ([]string, error) {
	program, err := FindProgram(gatewayProgram)
	if err != nil {
		return nil, err
	}
	command := append([]string{program, "proxy"}, options.arguments(config)...)
	if egress != "" {
		command = append(command, "--egress="+egress)
	}
	return append(append(command, "--"), server...), nil
}

// Listener is a gateway process that listens on this machine until Close.
type Listener struct {
	// URL is where it listens: an HTTP address, or the path of a socket.
	URL     string
	command *exec.Cmd
	ended   chan struct{}
}

// listen starts the gateway and waits until it says that it listens at ready.
func listen(ready *regexp.Regexp, arguments ...string) (*Listener, error) {
	program, err := FindProgram(gatewayProgram)
	if err != nil {
		return nil, err
	}
	command := exec.Command(program, arguments...)
	command.Stdout = os.Stdout
	output, err := command.StderrPipe()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrGateway, err)
	}
	if err := command.Start(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrGateway, err)
	}
	said := bufio.NewReader(output)
	first, _ := said.ReadString('\n')
	found := ready.FindString(first)
	if found == "" {
		command.Process.Kill()
		rest, _ := io.ReadAll(said)
		command.Wait()
		return nil, fmt.Errorf("%w: it did not start: %s", ErrGateway, strings.TrimSpace(first+string(rest)))
	}
	l := &Listener{URL: found, command: command, ended: make(chan struct{})}
	go func() {
		io.Copy(os.Stderr, said)
		command.Wait()
		close(l.ended)
	}()
	return l, nil
}

// Close stops the process. Its error is always nil.
func (l *Listener) Close() error {
	l.command.Process.Signal(syscall.SIGTERM)
	<-l.ended
	return nil
}

// ProxyEnvironment returns variables that point common HTTP clients at an
// egress proxy. Append them to the environment of a command.
func (l *Listener) ProxyEnvironment() []string {
	// An inherited exception list would let traffic go around the proxy.
	variables := []string{"NO_PROXY=", "no_proxy="}
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		variables = append(variables, name+"="+l.URL)
	}
	return variables
}

// EgressProxy starts the forward proxy for an agent's own HTTP and HTTPS
// traffic. If at is empty, it takes any free port of the loopback address.
func EgressProxy(config, at string, options Options) (*Listener, error) {
	return onAddress("egress", config, at, options)
}

// MCPServer puts the gateway in front of an MCP server that speaks Streamable
// HTTP at upstream. If at is empty, it takes any free port of the loopback
// address.
func MCPServer(config, upstream, at string, options Options) (*Listener, error) {
	return onAddress("serve-mcp", config, at, options, "--upstream="+upstream)
}

func onAddress(command, config, at string, options Options, more ...string) (*Listener, error) {
	if at == "" {
		at = anyPort
	}
	arguments := append([]string{command, "--listen=" + at}, options.arguments(config)...)
	return listen(address, append(arguments, more...)...)
}

// ServeWorkspace runs commands and opens files for an agent that has the
// socket. The agent uses it with a Workspace or with agenttaint-sh.
func ServeWorkspace(config, socket string, options Options) (*Listener, error) {
	return onSocket("workspace", config, socket, options)
}

// ServeAgents serves several agents that share a session, each as an Agent.
// Every agent has its own capability, so there is none in options.
func ServeAgents(config, socket string, options Options) (*Listener, error) {
	return onSocket("agents", config, socket, options)
}

// ServeInterceptors decides for programs that ask with an Interceptor.
func ServeInterceptors(config, socket string, options Options) (*Listener, error) {
	return onSocket("interceptors", config, socket, options)
}

func onSocket(command, config, socket string, options Options) (*Listener, error) {
	arguments := append([]string{command, "--listen=" + socket}, options.arguments(config)...)
	return listen(regexp.MustCompile(regexp.QuoteMeta(socket)), arguments...)
}
