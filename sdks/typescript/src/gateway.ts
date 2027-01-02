import { type ChildProcess, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { connect } from "node:net";
import { text as readAll } from "node:stream/consumers";
import {
  type AgentMessage,
  type ArgumentKind,
  type CapabilityBudget,
  CONTRACT_VERSION,
  checkVersion,
  ContractError,
  type OperationKind,
  type PolicyDecision,
  type SourceKind,
  type Trust,
  type Usage,
  type Verdict,
  readContract,
} from "./contracts.ts";
import { GATEWAY, findProgram } from "./programs.ts";

/**
 * The gateway failed or gave an answer that makes no sense.
 *
 * Treat it as a refusal: nothing was allowed.
 */
export class GatewayError extends Error {
  override name = "GatewayError";
}

/** The gateway did not let something through. */
export class Refused extends Error {
  override name = "Refused";
  readonly verdict: Verdict;
  readonly reason: string;
  readonly decisionId: string | undefined;

  constructor(explanation: string, verdict: Verdict = "BLOCK", reason = "", decisionId?: string) {
    super(explanation);
    this.verdict = verdict;
    this.reason = reason;
    this.decisionId = decisionId;
  }

  /** A person can still approve it; then repeat exactly the same call. */
  get isHeld(): boolean {
    return this.verdict === "CONFIRM";
  }
}

export type Json = Record<string, unknown>;

/** A request the gateway let through. Send `params`, not the original. */
export interface Permitted {
  readonly id: number;
  readonly method: string;
  readonly params: Json;
}

export interface SessionOptions {
  /**
   * What the user asked for. It is trusted, so it must be what the user typed
   * and never text a model wrote.
   */
  task?: string;
  session?: string;
  /** A file with the agent's capability, issued for `session`. */
  capability?: string;
}

function sessionArguments(config: string, options: SessionOptions): string[] {
  // One argument each: a task may begin with a dash.
  const given = (["task", "session", "capability"] as const).flatMap((name) =>
    options[name] === undefined ? [] : [`--${name}=${options[name]}`],
  );
  return [`--config=${config}`, ...given];
}

/**
 * The command that runs a stdio MCP server behind the gateway. Give it to an
 * MCP client in place of `server`.
 */
export function proxyCommand(
  config: string,
  server: readonly string[],
  options: SessionOptions & { egress?: string } = {},
): [string, ...string[]] {
  const egress = options.egress === undefined ? [] : [`--egress=${options.egress}`];
  const session = sessionArguments(config, options);
  return [findProgram(GATEWAY), "proxy", ...session, ...egress, "--", ...server];
}

function asObject(value: unknown): Json | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Json)
    : undefined;
}

function parse(answer: string): Json {
  let value: unknown;
  try {
    value = JSON.parse(answer);
  } catch {
    // Reported below.
  }
  const found = asObject(value);
  if (!found) throw new GatewayError(`unexpected answer: ${answer}`);
  return found;
}

/**
 * One session with the gateway, for code that carries out calls itself.
 *
 * For every call: ask with `callTool`, carry out what it returns, and pass the
 * outcome through `result` before the model sees it. Calls that are not allowed
 * throw `Refused`.
 *
 * A session cannot be continued by a new process once it has read something, so
 * keep the object for as long as the conversation lasts.
 */
export class Gateway implements AsyncDisposable {
  readonly session: string;
  readonly #process: ChildProcess;
  readonly #ended: Promise<void>;
  /** Answers come in the order of the questions. */
  readonly #waiting: { resolve: (answer: string) => void; reject: (e: Error) => void }[] = [];
  #received = "";
  #errors = "";
  #closed: string | undefined;
  #lastId = 0;

  constructor(config: string, options: SessionOptions = {}) {
    this.session = options.session ?? randomBytes(8).toString("hex");
    const session = sessionArguments(config, { ...options, session: this.session });
    const child = spawn(findProgram(GATEWAY), ["evaluate", ...session]);
    this.#process = child;
    child.stdout.setEncoding("utf8").on("data", (text: string) => this.#receive(text));
    child.stderr.setEncoding("utf8").on("data", (text: string) => {
      this.#errors = (this.#errors + text).slice(-10_000);
    });
    // The end of the process says the same with a better message.
    child.stdin.on("error", () => {});
    this.#ended = new Promise((resolve) => {
      const end = (reason: string) => {
        this.#closed ??= `the gateway stopped: ${reason}`;
        for (const { reject } of this.#waiting.splice(0)) reject(new GatewayError(this.#closed));
        resolve();
      };
      child.on("error", (error) => end(error.message));
      child.on("close", (code) => end(this.#errors.trim() || `exit code ${code}`));
    });
  }

  /** Ends the session. */
  async close(): Promise<void> {
    this.#closed ??= "the session is closed";
    this.#process.stdin?.end();
    const timer = setTimeout(() => this.#process.kill("SIGKILL"), 10_000);
    await this.#ended;
    clearTimeout(timer);
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }

  #receive(text: string): void {
    // Only at line feeds: an answer can contain other line separators.
    const lines = (this.#received + text).split("\n");
    this.#received = lines.pop() ?? "";
    for (const line of lines) this.#waiting.shift()?.resolve(line);
  }

  /** Sends one line to `evaluate` and returns its answer. */
  async ask(line: string): Promise<Json> {
    if (/[\r\n]/.test(line) || line.trim() === "")
      throw new TypeError("a message is one non-empty line");
    if (this.#closed !== undefined) throw new GatewayError(this.#closed);
    const answer = new Promise<string>((resolve, reject) => {
      this.#waiting.push({ resolve, reject });
    });
    this.#process.stdin?.write(`${line}\n`);
    return parse(await answer);
  }

  /**
   * Registers something the model is about to read and returns its id. If this
   * throws, the model must not get to see the content.
   */
  async observe(
    content: string,
    about: { origin: string; source?: SourceKind; trust?: Trust },
  ): Promise<string> {
    const { origin, source = "tool_result", trust = "untrusted" } = about;
    const answer = await this.ask(JSON.stringify({ observe: { source, trust, origin, content } }));
    if (typeof answer["span"] !== "string")
      throw new GatewayError(`content was not registered: ${JSON.stringify(answer)}`);
    return answer["span"];
  }

  /** Asks whether an MCP request may be sent. */
  async request(method: string, params: Json = {}): Promise<Permitted> {
    const id = ++this.#lastId;
    const answer = await this.ask(JSON.stringify({ jsonrpc: "2.0", id, method, params }));
    const forward = asObject(answer["forward"]);
    if (forward?.["id"] === id && typeof forward["method"] === "string")
      return { id, method: forward["method"], params: asObject(forward["params"]) ?? {} };
    throw refusal(answer);
  }

  /**
   * Asks whether a tool may be called with these arguments.
   *
   * `capability` is the chain of another agent that shares the session, as
   * `capability delegate` printed it. The call is then that agent's.
   */
  async callTool(
    name: string,
    args: Json = {},
    options: { capability?: readonly unknown[] } = {},
  ): Promise<Permitted> {
    const meta = options.capability && { "agenttaint/capability": options.capability };
    return this.request("tools/call", { name, arguments: args, ...(meta && { _meta: meta }) });
  }

  /** Registers the MCP result of a request and returns what to show the model. */
  async result(permitted: Permitted, result: Json): Promise<Json> {
    const message = JSON.stringify({ jsonrpc: "2.0", id: permitted.id, result });
    const shown = asObject(asObject((await this.ask(message))["forward"])?.["result"]);
    if (!shown) throw new GatewayError("the result is withheld: it could not be recorded");
    return shown;
  }

  /** Registers that a request failed. The message may reach the model too. */
  async failure(permitted: Permitted, message: string): Promise<void> {
    const error = { code: -32000, message };
    await this.ask(JSON.stringify({ jsonrpc: "2.0", id: permitted.id, error }));
  }

  /**
   * Asks whether an HTTP request may be sent, and returns the decision.
   *
   * Do not follow redirects on your own, and check the address the name
   * resolves to. The egress proxy does both.
   */
  async http(
    method: string,
    url: string,
    options: { headers?: Record<string, string>; body?: string } = {},
  ): Promise<PolicyDecision> {
    const { headers = {}, body = null } = options;
    const answer = await this.ask(JSON.stringify({ http: { method, url, headers, body } }));
    if (!("decision" in answer))
      throw new GatewayError(`the request was not understood: ${JSON.stringify(answer)}`);
    const decision = readContract("PolicyDecision", answer["decision"]);
    if (decision.verdict !== "ALLOW")
      throw new Refused(
        `${method} ${url}: ${decision.verdict} (${decision.reason_code})`,
        decision.verdict,
        decision.reason_code,
        decision.decision_id,
      );
    return decision;
  }
}

function refusal(answer: Json): Error {
  const reply = asObject(answer["reply"]);
  const error = asObject(reply?.["error"]);
  const result = asObject(reply?.["result"]);
  if (error) return refused(String(error["message"]), asObject(error["data"]));
  if (!result) return new GatewayError(`unexpected answer: ${JSON.stringify(answer)}`);
  const content = Array.isArray(result["content"]) ? result["content"] : [];
  const parts = content.map((part: unknown) => asObject(part)?.["text"] ?? "");
  return refused(parts.join("\n"), asObject(result["_meta"]));
}

function refused(explanation: string, meta: Json | undefined): Error {
  const decision = asObject(meta?.["agenttaint/decision"]);
  if (!decision) return new Refused(explanation);
  return withVerdict(explanation, decision);
}

function withVerdict(explanation: string, decision: Json): Error {
  try {
    const verdict = readContract("Verdict", decision["verdict"]);
    return new Refused(explanation, verdict, String(decision["reason"]), String(decision["id"]));
  } catch (error) {
    if (error instanceof ContractError) return new GatewayError(error.message);
    throw error;
  }
}

/** A gateway process that listens on this machine. Stops with `close`. */
export class Listener implements AsyncDisposable {
  /** Where it listens. */
  readonly url: string;
  readonly #process: ChildProcess;

  private constructor(child: ChildProcess, url: string) {
    this.#process = child;
    this.url = url;
  }

  /** Starts the gateway and waits until it says that it listens at `ready`. */
  static async start(args: readonly string[], ready: RegExp = /http:\/\/\S+/): Promise<Listener> {
    const child = spawn(findProgram(GATEWAY), args, { stdio: ["ignore", "inherit", "pipe"] });
    const url = await new Promise<string>((resolve, reject) => {
      let said = "";
      const listen = (text: string) => {
        said += text;
        if (!said.includes("\n")) return;
        const found = ready.exec(said.slice(0, said.indexOf("\n")));
        // Without the line it waited for, the process ends or is ended here.
        if (!found) return void child.kill();
        child.stderr.off("data", listen);
        child.stderr.on("data", (more: string) => process.stderr.write(more));
        resolve(found[0]);
      };
      child.stderr.setEncoding("utf8").on("data", listen);
      child.on("error", reject);
      child.on("close", () => reject(new GatewayError(`the gateway did not start: ${said.trim()}`)));
    });
    return new Listener(child, url);
  }

  async close(): Promise<void> {
    if (this.#process.exitCode !== null || this.#process.signalCode !== null) return;
    const closed = once(this.#process, "close");
    this.#process.kill();
    await closed;
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }

  /** Variables that point common HTTP clients at an egress proxy. */
  proxyEnvironment(): Record<string, string> {
    const names = ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"];
    // An inherited exception list would let traffic go around the proxy.
    return { ...Object.fromEntries(names.map((n) => [n, this.url])), NO_PROXY: "", no_proxy: "" };
  }
}

const ANY_PORT = "127.0.0.1:0";

/** Starts the forward proxy for an agent's own HTTP and HTTPS traffic. */
export function egressProxy(
  config: string,
  options: SessionOptions & { listen?: string } = {},
): Promise<Listener> {
  const listen = `--listen=${options.listen ?? ANY_PORT}`;
  return Listener.start(["egress", ...sessionArguments(config, options), listen]);
}

/** Puts the gateway in front of an MCP server that speaks Streamable HTTP. */
export function mcpHttp(
  config: string,
  upstream: string,
  options: SessionOptions & { listen?: string } = {},
): Promise<Listener> {
  const where = [`--listen=${options.listen ?? ANY_PORT}`, `--upstream=${upstream}`];
  return Listener.start(["serve-mcp", ...sessionArguments(config, options), ...where]);
}

/**
 * Runs commands and opens files for an agent that has the socket. The agent
 * uses it with `Workspace` or with `agenttaint-sh`.
 */
export function workspace(
  config: string,
  socketPath: string,
  options: SessionOptions = {},
): Promise<Listener> {
  return onSocket("workspace", config, socketPath, options);
}

/** Serves several agents that share a session, each as an `Agent`. */
export function agents(
  config: string,
  socketPath: string,
  options: Omit<SessionOptions, "capability"> = {},
): Promise<Listener> {
  return onSocket("agents", config, socketPath, options);
}

/** Decides for programs that ask with an `Interceptor`. */
export function interceptors(
  config: string,
  socketPath: string,
  options: SessionOptions = {},
): Promise<Listener> {
  return onSocket("interceptors", config, socketPath, options);
}

function onSocket(
  command: string,
  config: string,
  socketPath: string,
  options: SessionOptions,
): Promise<Listener> {
  const session = sessionArguments(config, options);
  const ready = new RegExp(socketPath.replace(/[\\^$.*+?()[\]{}|]/g, "\\$&"));
  return Listener.start([command, ...session, `--listen=${socketPath}`], ready);
}

export interface Finished {
  exitCode: number;
  stdout: string;
  stderr: string;
}

/**
 * Commands and files in the workspace of a gateway, from the agent's side.
 *
 * Everything throws `Refused` if the gateway does not allow it, and
 * `GatewayError` if it cannot be done.
 */
export class Workspace {
  protected readonly path: string;

  constructor(socketPath: string) {
    this.path = socketPath;
  }

  /** Runs a shell command in the sandbox. */
  async run(command: string, options: { workingDir?: string } = {}): Promise<Finished> {
    const request = { shell: { command, working_dir: options.workingDir ?? "" } };
    const answer = await this.ask(request, "exit");
    return {
      exitCode: Number(answer["exit"]),
      stdout: String(answer["stdout"]),
      stderr: String(answer["stderr"]),
    };
  }

  /** The text of a file. */
  async read(path: string): Promise<string> {
    return String((await this.ask({ read: { path } }, "content"))["content"]);
  }

  /** Creates or replaces a file. */
  async write(path: string, content: string): Promise<void> {
    await this.ask({ write: { path, content } }, "written");
  }

  protected ask(request: Json, expected: string): Promise<Json> {
    return askSocket(this.path, request, expected);
  }
}

async function askSocket(path: string, request: Json, expected: string): Promise<Json> {
  const connection = connect(path);
  let received: string;
  try {
    connection.write(`${JSON.stringify(request)}\n`);
    received = await readAll(connection);
  } catch (error) {
    throw new GatewayError(`the gateway does not answer: ${error}`);
  } finally {
    connection.destroy();
  }
  const answer = parse(received);
  // Gateways before 1.8 do not say which version they speak.
  if ("contract_version" in answer) {
    try {
      checkVersion(answer["contract_version"]);
    } catch (error) {
      throw new GatewayError(`the gateway answers in another version: ${error}`);
    }
  }
  if (expected in answer) return answer;
  const decision = asObject(answer["refused"]);
  if (decision) throw withVerdict(String(decision["explanation"]), decision);
  throw new GatewayError(String(answer["error"] ?? received));
}

/** Something an agent is about to do. */
export interface Action {
  operation: OperationKind;
  /** What is used, like `sql.query`. */
  target: string;
  arguments: Json;
  /** Arguments that are more sensitive than they look, for example `opaque`. */
  kinds?: Record<string, ArgumentKind>;
  /** The capability of who acts, if agents have their own. */
  capability?: unknown;
}

/**
 * Asks the gateway on behalf of something else that agents act on, such as a
 * database or a mail server. Carry out what `decide` returns, and hand out only
 * what went through `observe`. After an error, let nothing pass.
 */
export class Interceptor {
  readonly #path: string;
  readonly #secret: string | undefined;

  /** `reporterSecret` is for {@link reserve} and {@link report} only. */
  constructor(socketPath: string, { reporterSecret }: { reporterSecret?: string } = {}) {
    this.#path = socketPath;
    this.#secret = reporterSecret;
  }

  /** The session that everything counts for. */
  async session(): Promise<string> {
    const { hello } = await this.#ask({ hello: {} }, "hello");
    return String(asObject(hello)?.["session"]);
  }

  /** The arguments to use, if the action is allowed. */
  async decide(action: Action): Promise<Json> {
    const { capability, kinds = {}, ...rest } = action;
    const who = capability === undefined ? {} : { capability };
    const { allowed } = await this.#ask({ decide: { ...rest, kinds }, ...who }, "allowed");
    const checked = asObject(asObject(allowed)?.["arguments"]);
    if (!checked) throw new GatewayError("the answer has no arguments");
    return checked;
  }

  /** Registers what the agent is about to read, as untrusted. Returns its id. */
  async observe(origin: string, content: string): Promise<string> {
    return String((await this.#ask({ observe: { origin, content } }, "span"))["span"]);
  }

  /**
   * Sets aside what a request to a model may use, before it is sent. The model
   * has to be in the operator's price table.
   */
  async reserve(request: ModelRequest): Promise<Reservation> {
    const { model, inputTokens, maxOutputTokens, capability } = request;
    const most = maxOutputTokens === undefined ? {} : { max_output_tokens: maxOutputTokens };
    const who = capability === undefined ? {} : { capability };
    const reserve = { model, input_tokens: inputTokens, ...most };
    const asked = { reserve, reporter_secret: this.#secret, ...who };
    const found = asObject((await this.#ask(asked, "reserved"))["reserved"]);
    return { id: String(found?.["id"]), ...amounts(found) };
  }

  /**
   * Replaces what was reserved by what the request came to. Without a report,
   * all of it stays counted.
   */
  async report(id: string, used: ModelUsage): Promise<ModelAmounts> {
    const { model, inputTokens, outputTokens } = used;
    const usage = { id, model, input_tokens: inputTokens, output_tokens: outputTokens };
    const { counted } = await this.#ask({ usage, reporter_secret: this.#secret }, "counted");
    return amounts(asObject(counted));
  }

  #ask(request: Json, expected: string): Promise<Json> {
    return askSocket(this.#path, { contract_version: CONTRACT_VERSION, ...request }, expected);
  }
}

function amounts(found: Json | undefined): ModelAmounts {
  return { tokens: Number(found?.["tokens"]), costMicros: Number(found?.["cost_micros"]) };
}

export interface ModelRequest {
  model: string;
  inputTokens: number;
  /** What the price table says if left out. */
  maxOutputTokens?: number;
  /** That of who asks, if agents have their own. */
  capability?: unknown;
}

export interface ModelUsage {
  model: string;
  inputTokens: number;
  outputTokens: number;
}

export interface ModelAmounts {
  tokens: number;
  /** Millionths of the currency of the operator's price table. */
  costMicros: number;
}

export interface Reservation extends ModelAmounts {
  id: string;
}

/** What an agent may use, has used and has left. */
export interface Budget {
  limits: CapabilityBudget;
  used: Usage & { calls: number; children: number };
  /** Counts what those who started it have used too. `null` is no limit. */
  left: { calls: number } & { [K in keyof Usage]: number | null };
}

export interface Grant {
  operations: readonly OperationKind[];
  resources: readonly string[];
  calls: number;
  /** How many agents it may start itself. */
  children?: number;
  /** An hour if left out. */
  minutes?: number;
  /** This and the next two are the starter's own limits if left out. */
  tokens?: number;
  /** Millionths of the currency of the operator's price table. */
  cost_micros?: number;
  network_bytes?: number;
}

/**
 * One of several agents that share a session, told apart by capability. Its
 * files and commands are those of the workspace, if there is one.
 */
export class Agent extends Workspace {
  /** Who holds it can act as this agent. */
  readonly capability: unknown;

  constructor(socketPath: string, capability: unknown) {
    super(socketPath);
    this.capability = capability;
  }

  /**
   * Starts an agent that may do part of what this one may. It is called
   * `<this agent>/<name>`. Give its program the `capability`.
   */
  async spawn(name: string, grant: Grant): Promise<Agent> {
    const { children = 0, minutes = 60, ...rest } = grant;
    const spawn = { name, children, minutes, ...rest };
    return new Agent(this.path, (await this.ask({ spawn }, "capability"))["capability"]);
  }

  /** Leaves a message for another agent, or for this one. */
  async send(recipient: string, message: string): Promise<void> {
    await this.ask({ send: { to: recipient, message } }, "sent");
  }

  /** The oldest unread message. Waits up to `waitMs`, at most 30 seconds. */
  async receive(waitMs = 0): Promise<AgentMessage | undefined> {
    const { message } = await this.ask({ receive: { wait_ms: waitMs } }, "message");
    return message === null ? undefined : readContract("AgentMessage", message);
  }

  /** What this agent may use, has used and has left. */
  async budget(): Promise<Budget> {
    return (await this.ask({ budget: {} }, "budget"))["budget"] as Budget;
  }

  protected override ask(request: Json, expected: string): Promise<Json> {
    return super.ask({ ...request, capability: this.capability }, expected);
  }
}
