package agenttaint

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"math"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// ContractVersion is the version of the contracts below.
const ContractVersion Version = "1.10"

// ErrContract says that a message is malformed or of a version this package
// does not know.
var ErrContract = errors.New("not a valid contract")

// Version is the version of a contract, as "major.minor".
type Version string

// Verdict is what a policy says about an action.
type Verdict string

const (
	Allow   Verdict = "ALLOW"
	Confirm Verdict = "CONFIRM"
	Block   Verdict = "BLOCK"
)

// TaintLabel says how well the origin of a value is known.
type TaintLabel string

const (
	Known    TaintLabel = "KNOWN"
	Inferred TaintLabel = "INFERRED"
	Unknown  TaintLabel = "UNKNOWN"
)

// OperationKind is a kind of action.
type OperationKind string

const (
	MCPTool    OperationKind = "mcp_tool"
	HTTPCall   OperationKind = "http_request"
	ShellExec  OperationKind = "shell_exec"
	FileOpen   OperationKind = "file_open"
	FileWrite  OperationKind = "file_write"
	IPCSend    OperationKind = "ipc_send"
	AgentSpawn OperationKind = "agent_spawn"
)

// Trust says whether content may decide where an action lands.
type Trust string

const (
	Trusted   Trust = "trusted"
	Untrusted Trust = "untrusted"
)

// SourceKind is where content came from.
type SourceKind string

const (
	UserInstruction   SourceKind = "user_instruction"
	TrustedConfig     SourceKind = "trusted_config"
	ToolResult        SourceKind = "tool_result"
	ToolMetadata      SourceKind = "tool_metadata"
	RetrievedDocument SourceKind = "retrieved_document"
	Email             SourceKind = "email"
	WebPage           SourceKind = "web_page"
	File              SourceKind = "file"
	FromAgent         SourceKind = "agent_message"
	Environment       SourceKind = "environment"
)

type (
	// RiskTier is "low", "medium" or "high".
	RiskTier string
	// ArgumentKind says how an argument is taken apart.
	ArgumentKind string
	// EvidenceKind is how an origin was found.
	EvidenceKind string
	// SpanRole is what a piece of an argument does in it.
	SpanRole string
	// EventKind is what an event of the audit log records.
	EventKind string
	// BudgetKind is "tokens", "cost_micros" or "network_bytes".
	BudgetKind string
	// SealKind is "head" or "checkpoint".
	SealKind string
)

// allowed holds the values of every enumeration, in the order Rust gives them.
var allowed = map[reflect.Type][]string{
	reflect.TypeFor[Verdict]():    {"ALLOW", "CONFIRM", "BLOCK"},
	reflect.TypeFor[TaintLabel](): {"KNOWN", "INFERRED", "UNKNOWN"},
	reflect.TypeFor[RiskTier]():   {"low", "medium", "high"},
	reflect.TypeFor[OperationKind](): {
		"mcp_tool", "http_request", "shell_exec", "file_open", "file_write", "ipc_send",
		"agent_spawn",
	},
	reflect.TypeFor[ArgumentKind](): {
		"url", "host", "path", "command", "recipient", "opaque", "content",
	},
	reflect.TypeFor[Trust](): {"trusted", "untrusted"},
	reflect.TypeFor[SourceKind](): {
		"user_instruction", "trusted_config", "tool_result", "tool_metadata",
		"retrieved_document", "email", "web_page", "file", "agent_message", "environment",
	},
	reflect.TypeFor[EvidenceKind](): {
		"declared", "observed", "trusted_scope", "lexical", "structural", "encoded", "semantic",
	},
	reflect.TypeFor[SpanRole](): {
		"scheme", "userinfo", "registrable_domain", "subdomain", "port", "path_segment",
		"query_key", "query_value", "fragment", "executable", "env_assignment", "flag",
		"operand", "redirect_file", "substitution", "path_root", "path_traversal", "recipient",
		"opaque", "text", "json_key", "ambiguous",
	},
	reflect.TypeFor[EventKind](): {
		"decision", "input_observed", "approval_consumed", "approval_granted",
		"approval_denied", "capability_revoked", "capability_presented", "agent_spawned",
		"sandbox_ran", "session_stopped", "role_changed", "control_action",
		"policy_activated", "call_journaled", "budget_charged", "log_recovered",
	},
	reflect.TypeFor[BudgetKind](): {"tokens", "cost_micros", "network_bytes"},
	reflect.TypeFor[SealKind]():   {"head", "checkpoint"},
}

// TypedArgument is one argument of an action. Value is any JSON value.
type TypedArgument struct {
	Kind  ArgumentKind   `json:"kind"`
	Value jsontext.Value `json:"value"`
}

// ActionRequest is the canonical form of every mediated action.
type ActionRequest struct {
	ContractVersion Version                  `json:"contract_version"`
	AgentID         string                   `json:"agent_id"`
	SessionID       string                   `json:"session_id"`
	Operation       OperationKind            `json:"operation"`
	Target          string                   `json:"target"`
	Arguments       map[string]TypedArgument `json:"arguments"`
	DeclaredLineage map[string][]string      `json:"declared_lineage" contract:"optional"`
	ObservedInputs  []string                 `json:"observed_inputs" contract:"optional"`
}

// ObservedInput is content that reached the agent and may influence it.
type ObservedInput struct {
	ContractVersion Version    `json:"contract_version"`
	SessionID       string     `json:"session_id"`
	Source          SourceKind `json:"source"`
	Trust           Trust      `json:"trust"`
	Origin          string     `json:"origin"`
	Content         string     `json:"content"`
}

// AgentMessage is what another agent sent. The text is untrusted either way;
// Tainted says that untrusted content is known to have influenced it.
type AgentMessage struct {
	ContractVersion Version    `json:"contract_version"`
	SessionID       string     `json:"session_id"`
	Sender          string     `json:"sender"`
	Recipient       string     `json:"recipient"`
	Text            string     `json:"text"`
	SpanID          string     `json:"span_id"`
	Label           TaintLabel `json:"label"`
	Tainted         bool       `json:"tainted"`
	SourceSpanIDs   []string   `json:"source_span_ids" contract:"set"`
}

// ArgumentSpan is one piece of an argument, such as the domain of a URL.
type ArgumentSpan struct {
	Pointer  string   `json:"pointer"`
	Role     SpanRole `json:"role"`
	Text     string   `json:"text"`
	Critical bool     `json:"critical"`
}

// SubSpan says where one piece of an argument came from.
type SubSpan struct {
	Span           ArgumentSpan   `json:"span"`
	Label          TaintLabel     `json:"label"`
	Tainted        bool           `json:"tainted"`
	Evidence       []EvidenceKind `json:"evidence" contract:"set"`
	SourceSpanIDs  []string       `json:"source_span_ids" contract:"set"`
	TrustedSpanIDs []string       `json:"trusted_span_ids" contract:"set"`
	Confidence     uint8          `json:"confidence"`
}

// Provenance says where one argument came from.
type Provenance struct {
	ContractVersion Version    `json:"contract_version"`
	Label           TaintLabel `json:"label"`
	Tainted         bool       `json:"tainted"`
	SubSpans        []SubSpan  `json:"sub_spans"`
}

// ProvenanceReport says where every argument came from.
type ProvenanceReport struct {
	Arguments            map[string]Provenance `json:"arguments"`
	SessionUntrustedSeen bool                  `json:"session_untrusted_seen"`
}

// PolicyInput is everything a decision may depend on.
type PolicyInput struct {
	ContractVersion   Version           `json:"contract_version"`
	Request           ActionRequest     `json:"request"`
	Risk              RiskTier          `json:"risk"`
	Provenance        *ProvenanceReport `json:"provenance"`
	ApprovalValidated bool              `json:"approval_validated"`
	Nonce             uint64            `json:"nonce"`
}

// Evidence says why one piece of an argument contributed to a decision.
type Evidence struct {
	Argument       string         `json:"argument"`
	Pointer        string         `json:"pointer"`
	Role           SpanRole       `json:"role"`
	Excerpt        string         `json:"excerpt"`
	Critical       bool           `json:"critical"`
	Label          TaintLabel     `json:"label"`
	Tainted        bool           `json:"tainted"`
	Kinds          []EvidenceKind `json:"kinds" contract:"set"`
	SourceSpanIDs  []string       `json:"source_span_ids" contract:"set"`
	TrustedSpanIDs []string       `json:"trusted_span_ids" contract:"set"`
}

// PolicyDecision is the answer to one action, with its reasons.
type PolicyDecision struct {
	ContractVersion Version               `json:"contract_version"`
	DecisionID      string                `json:"decision_id"`
	Verdict         Verdict               `json:"verdict"`
	ReasonCode      string                `json:"reason_code"`
	MatchedRules    []string              `json:"matched_rules"`
	Labels          map[string]TaintLabel `json:"labels"`
	Evidence        []Evidence            `json:"evidence"`
	ActionDigest    string                `json:"action_digest"`
	InputDigest     string                `json:"input_digest"`
	PolicyDigest    string                `json:"policy_digest"`
}

// ApprovalClaims is what a person approved or denied: one held decision, for
// one action.
type ApprovalClaims struct {
	ContractVersion Version `json:"contract_version"`
	DecisionID      string  `json:"decision_id"`
	ActionDigest    string  `json:"action_digest"`
	SessionID       string  `json:"session_id"`
	Approver        string  `json:"approver"`
	ExpiresAtMS     uint64  `json:"expires_at_ms"`
}

// AuditEvent is the envelope of one audit record.
type AuditEvent struct {
	ContractVersion Version   `json:"contract_version"`
	Sequence        uint64    `json:"sequence"`
	SessionID       string    `json:"session_id"`
	Kind            EventKind `json:"kind"`
	PayloadHash     string    `json:"payload_hash"`
	PreviousHash    string    `json:"previous_hash"`
	TimestampMS     uint64    `json:"timestamp_ms"`
	DecisionID      *string   `json:"decision_id"`
}

// Usage is an amount of everything that is counted against budgets.
type Usage struct {
	Tokens uint64 `json:"tokens"`
	// CostMicros is in millionths of the currency of the operator's price table.
	CostMicros   uint64 `json:"cost_micros"`
	NetworkBytes uint64 `json:"network_bytes"`
}

// BudgetShortage is a budget that is used up, or too small for an action.
type BudgetShortage struct {
	Capability string     `json:"capability"`
	Budget     BudgetKind `json:"budget"`
	Limit      uint64     `json:"limit"`
	Used       uint64     `json:"used"`
	Wanted     uint64     `json:"wanted"`
}

// DecisionRecord is the payload of a decision event. Capabilities holds the ids
// of those it was made under, the operator's first. DecidedInUS is how long the
// gateway took, in microseconds. Reserved was set aside for the action before it
// was released, and Shortages say why it was held as "budget-exhausted".
type DecisionRecord struct {
	Decision     PolicyDecision   `json:"decision"`
	Action       ActionRequest    `json:"action"`
	Approval     *ApprovalClaims  `json:"approval"`
	Capabilities []string         `json:"capabilities,omitempty" contract:"optional"`
	DecidedInUS  *uint64          `json:"decided_in_us,omitempty"`
	Reserved     *Usage           `json:"reserved,omitempty"`
	Shortages    []BudgetShortage `json:"shortages,omitempty" contract:"optional"`
}

// Seal is a signed statement about the first Size events of a log.
type Seal struct {
	ContractVersion Version  `json:"contract_version"`
	Kind            SealKind `json:"kind"`
	Size            uint64   `json:"size"`
	HeadHash        string   `json:"head_hash"`
	MerkleRoot      string   `json:"merkle_root"`
	TimestampMS     uint64   `json:"timestamp_ms"`
}

// CapabilityBudget limits what is done with a capability. There is no limit of
// a kind that is nil.
type CapabilityBudget struct {
	MaxCalls    uint64  `json:"max_calls"`
	MaxChildren uint32  `json:"max_children"`
	MaxTokens   *uint64 `json:"max_tokens,omitempty"`
	// MaxCostMicros is in millionths of the currency of the operator's price table.
	MaxCostMicros   *uint64 `json:"max_cost_micros,omitempty"`
	MaxNetworkBytes *uint64 `json:"max_network_bytes,omitempty"`
}

// CapabilityClaims is what a capability grants.
type CapabilityClaims struct {
	ContractVersion Version          `json:"contract_version"`
	Issuer          string           `json:"issuer"`
	SubjectAgent    string           `json:"subject_agent"`
	SessionID       string           `json:"session_id"`
	Operations      []OperationKind  `json:"operations"`
	Resources       []string         `json:"resources" contract:"set"`
	Budget          CapabilityBudget `json:"budget"`
	ExpiresAtMS     uint64           `json:"expires_at_ms"`
	RevocationID    string           `json:"revocation_id"`
	Parents         []string         `json:"parents"`
}

// ProxyOnly allows connections to the mediating proxy at Address.
type ProxyOnly struct {
	Address string `json:"address"`
}

// NetworkPolicy is no network at all, or only a proxy if one is given.
type NetworkPolicy struct {
	ProxyOnly *ProxyOnly `json:"proxy_only"`
}

// MarshalJSON writes "deny_all" if there is no proxy.
func (n NetworkPolicy) MarshalJSON() ([]byte, error) {
	if n.ProxyOnly == nil {
		return []byte(`"deny_all"`), nil
	}
	type plain NetworkPolicy
	return json.Marshal(plain(n))
}

// ResourceLimits bounds a sandboxed program. 1000 CPUMillisPerSecond is one
// processor; the process sandbox needs a multiple of that.
type ResourceLimits struct {
	MemoryBytes        uint64 `json:"memory_bytes"`
	MaxProcesses       uint32 `json:"max_processes"`
	CPUMillisPerSecond uint32 `json:"cpu_millis_per_second"`
	WallClockMS        uint64 `json:"wall_clock_ms"`
}

// SandboxSpec is what a sandboxed program may reach. Every grant is explicit.
type SandboxSpec struct {
	ContractVersion Version        `json:"contract_version"`
	AgentID         string         `json:"agent_id"`
	SessionID       string         `json:"session_id"`
	Command         []string       `json:"command"`
	WorkingDir      string         `json:"working_dir"`
	Environment     [][2]string    `json:"environment" contract:"optional"`
	ReadOnlyPaths   []string       `json:"read_only_paths" contract:"optional"`
	WritablePaths   []string       `json:"writable_paths" contract:"optional"`
	Network         NetworkPolicy  `json:"network" contract:"optional"`
	Limits          ResourceLimits `json:"limits"`
}

// closed lists the contracts in which an unknown field is an error.
var closed = map[reflect.Type]bool{
	reflect.TypeFor[AgentMessage]():     true,
	reflect.TypeFor[ApprovalClaims]():   true,
	reflect.TypeFor[AuditEvent]():       true,
	reflect.TypeFor[CapabilityBudget](): true,
	reflect.TypeFor[CapabilityClaims](): true,
	reflect.TypeFor[NetworkPolicy]():    true,
	reflect.TypeFor[ProxyOnly]():        true,
	reflect.TypeFor[ResourceLimits]():   true,
	reflect.TypeFor[SandboxSpec]():      true,
	reflect.TypeFor[Seal]():             true,
}

// Contract is any of the contracts that are messages of their own.
type Contract interface {
	ActionRequest | AgentMessage | ApprovalClaims | AuditEvent | CapabilityClaims |
		DecisionRecord | Evidence | ObservedInput | PolicyDecision | PolicyInput |
		Provenance | ProvenanceReport | SandboxSpec | Seal | SubSpan
}

// ReadContract reads one contract from JSON.
//
// It accepts what the Rust types accept, which is stricter than encoding/json:
// a missing field, a null, a value no enumeration has and another major version
// are errors. Sets are sorted, and missing optional fields stay empty.
//
// Write contracts with encoding/json/v2: the older package turns an empty list
// into null, which no reader accepts.
func ReadContract[T Contract](data []byte) (T, error) {
	var found T
	err := read(data, reflect.ValueOf(&found).Elem(), reflect.TypeFor[T]().Name(), false)
	return found, err
}

func read(data jsontext.Value, into reflect.Value, where string, isSet bool) error {
	wrong := func(expected string) error {
		return fmt.Errorf("%w: %s is not %s", ErrContract, where, expected)
	}
	switch into.Interface().(type) {
	case jsontext.Value:
		into.SetBytes(data.Clone())
		return nil
	case NetworkPolicy:
		if string(data) == `"deny_all"` {
			return nil
		}
		if err := readStruct(data, into, where); err != nil {
			return err
		}
		if into.Field(0).IsNil() {
			return wrong("a known network policy")
		}
		return nil
	}

	switch into.Kind() {
	case reflect.Pointer:
		if data.Kind() == 'n' {
			return nil
		}
		into.Set(reflect.New(into.Type().Elem()))
		return read(data, into.Elem(), where, false)
	case reflect.Struct:
		return readStruct(data, into, where)
	case reflect.Map:
		var items map[string]jsontext.Value
		if data.Kind() != '{' || json.Unmarshal(data, &items) != nil {
			return wrong("an object")
		}
		into.Set(reflect.MakeMapWithSize(into.Type(), len(items)))
		for _, name := range slices.Sorted(maps.Keys(items)) {
			item := reflect.New(into.Type().Elem()).Elem()
			if err := read(items[name], item, where+"."+name, false); err != nil {
				return err
			}
			into.SetMapIndex(reflect.ValueOf(name), item)
		}
		return nil
	case reflect.Slice, reflect.Array:
		var items []jsontext.Value
		if data.Kind() != '[' || json.Unmarshal(data, &items) != nil {
			return wrong("a list")
		}
		if into.Kind() == reflect.Slice {
			into.Set(reflect.MakeSlice(into.Type(), len(items), len(items)))
		} else if len(items) != into.Len() {
			return wrong(fmt.Sprintf("a list of %d", into.Len()))
		}
		for i, item := range items {
			if err := read(item, into.Index(i), fmt.Sprintf("%s[%d]", where, i), false); err != nil {
				return err
			}
		}
		if isSet {
			sortSet(into)
		}
		return nil
	}

	if data.Kind() == 'n' || json.Unmarshal(data, into.Addr().Interface()) != nil {
		return wrong(map[reflect.Kind]string{
			reflect.String: "text",
			reflect.Bool:   "true or false",
			reflect.Uint8:  "a whole number of 8 bits",
			reflect.Uint32: "a whole number of 32 bits",
			reflect.Uint64: "a whole number of 64 bits",
		}[into.Kind()])
	}
	if version, ok := into.Interface().(Version); ok {
		known, err := CheckVersion(string(version))
		into.SetString(string(known))
		return err
	}
	if values, ok := allowed[into.Type()]; ok && !slices.Contains(values, into.String()) {
		return fmt.Errorf("%w: %s: unknown value %q", ErrContract, where, into.String())
	}
	return nil
}

func readStruct(data jsontext.Value, into reflect.Value, where string) error {
	var given map[string]jsontext.Value
	if data.Kind() != '{' || json.Unmarshal(data, &given) != nil {
		return fmt.Errorf("%w: %s is not an object", ErrContract, where)
	}
	name := into.Type().Name()
	for i := range into.NumField() {
		field := into.Type().Field(i)
		key, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		rule := field.Tag.Get("contract")
		value, ok := given[key]
		delete(given, key)
		if ok {
			if err := read(value, into.Field(i), name+"."+key, rule == "set"); err != nil {
				return err
			}
		} else if rule != "optional" && field.Type.Kind() != reflect.Pointer {
			return fmt.Errorf("%w: %s.%s is missing", ErrContract, name, key)
		}
	}
	if closed[into.Type()] && len(given) > 0 {
		unknown := strings.Join(slices.Sorted(maps.Keys(given)), ", ")
		return fmt.Errorf("%w: %s has unknown fields: %s", ErrContract, name, unknown)
	}
	return nil
}

// sortSet puts a list in the order Rust gives a set, without duplicates.
func sortSet(list reflect.Value) {
	switch items := list.Addr().Interface().(type) {
	case *[]string:
		slices.Sort(*items)
		*items = slices.Compact(*items)
	case *[]EvidenceKind:
		order := allowed[reflect.TypeFor[EvidenceKind]()]
		slices.SortFunc(*items, func(a, b EvidenceKind) int {
			return slices.Index(order, string(a)) - slices.Index(order, string(b))
		})
		*items = slices.Compact(*items)
	}
}

var versionForm = regexp.MustCompile(`^([0-9]{1,5})\.([0-9]{1,5})$`)

// CheckVersion returns the version if its major version is known.
func CheckVersion(version string) (Version, error) {
	parts := versionForm.FindStringSubmatch(version)
	if parts == nil {
		return "", fmt.Errorf("%w: malformed contract version %q", ErrContract, version)
	}
	// The form leaves nothing that could fail here.
	major, _ := strconv.Atoi(parts[1])
	minor, _ := strconv.Atoi(parts[2])
	if max(major, minor) > math.MaxUint16 {
		return "", fmt.Errorf("%w: malformed contract version %q", ErrContract, version)
	}
	known, _, _ := strings.Cut(string(ContractVersion), ".")
	if strconv.Itoa(major) != known {
		return "", fmt.Errorf("%w: unsupported contract major version %d (this package speaks %s)", ErrContract, major, ContractVersion)
	}
	return Version(fmt.Sprintf("%d.%d", major, minor)), nil
}
