/** What both test files need. `npm test` builds the programs first. */

import { type ChildProcess, execFileSync, spawn, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import type { TestContext } from "node:test";
import { Approver, type Json, findProgram } from "../src/index.ts";

export const ROOT = resolve(import.meta.dirname, "../../..");
export const FIXTURES = join(ROOT, "conformance/fixtures");
export const PRESETS = ["strict", "balanced", "permissive"] as const;

process.env["AGENTTAINT_BIN"] = resolve(ROOT, process.env["CARGO_TARGET_DIR"] ?? "target", "debug");

// The corpus is checked by the tests that use it.
export type Any = any;

export function fixture(name: string): Any {
  return JSON.parse(readFileSync(join(FIXTURES, name), "utf8"));
}

export function temporaryFolder(t: TestContext): string {
  const folder = mkdtempSync(join(tmpdir(), "agenttaint-test-"));
  t.after(() => rmSync(folder, { recursive: true }));
  return folder;
}

/** A directory as `agenttaint-gateway init` creates it. */
export class Setup {
  readonly folder: string;
  readonly config: string;
  readonly log: string;
  readonly approver: Approver;

  constructor(t: TestContext) {
    this.folder = join(temporaryFolder(t), "gateway");
    execFileSync(findProgram("agenttaint-gateway"), ["init", this.folder], { stdio: "pipe" });
    this.config = this.path("agenttaint.json");
    this.log = this.path("audit.log");
    this.approver = new Approver({
      config: this.config,
      key: this.path("approver.key"),
      logPublicKey: this.path("log.pub"),
      name: "mara",
    });
  }

  path(name: string): string {
    return join(this.folder, name);
  }

  change(settings: Json): void {
    const config = JSON.parse(readFileSync(this.config, "utf8"));
    writeFileSync(this.config, JSON.stringify({ ...config, ...settings }));
  }

  addWorkspace(): string {
    mkdirSync(this.path("workspace"));
    const limits = {
      memory_bytes: 512 * 2 ** 20,
      max_processes: 16,
      cpu_millis_per_second: 1000,
      wall_clock_ms: 20_000,
    };
    this.change({ workspace: { root: "workspace", limits } });
    return this.path("workspace");
  }

  /** Returns the capability of the agent the operator starts. */
  addAgents(...more: string[]): Any {
    const gateway = findProgram("agenttaint-gateway");
    execFileSync(gateway, ["capability", "init", this.folder], { stdio: "pipe" });
    mkdirSync(this.path("revoked"));
    this.change({
      capabilities: { issuer_public_key: "issuer.pub", revocations_dir: "revoked" },
      agents: { issuer_key: "issuer.key" },
    });
    const operations = ["ipc_send", "agent_spawn", "file_open", "file_write", "mcp_tool"];
    const resources = ["lead", "lead/*", "model.*", `${realpathSync(this.folder)}/workspace/*`];
    const grant = [
      ...operations.map((o) => `--operation=${o}`),
      ...resources.map((r) => `--resource=${r}`),
      ...["--agent=lead", "--session=s1", "--children=1", `--key=${this.path("issuer.key")}`],
      ...more,
    ];
    return JSON.parse(execFileSync(gateway, ["capability", "issue", ...grant], { encoding: "utf8" }));
  }

  lastDecision(): Any {
    const lines = readFileSync(this.log, "utf8").trimEnd().split("\n");
    return JSON.parse(lines.at(-1) ?? "").payload;
  }

  verify(log = this.log): { code: number | null; said: string } {
    const args = ["verify", "--public-key", this.path("log.pub"), log];
    const done = spawnSync(findProgram("agenttaint-gateway"), args, { encoding: "utf8" });
    return { code: done.status, said: done.stderr };
  }
}

/** Sends lines to a program and reads one line for each. */
export class Lines {
  readonly process: ChildProcess;
  readonly #answers: AsyncIterator<string>;

  constructor(t: TestContext | undefined, command: string, args: readonly string[] = []) {
    const child = spawn(command, args, { stdio: ["pipe", "pipe", "inherit"] });
    this.process = child;
    t?.after(() => child.kill());
    this.#answers = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  }

  async read(): Promise<string> {
    return (await this.#answers.next()).value;
  }

  async ask(message: unknown): Promise<Any> {
    this.process.stdin?.write(`${JSON.stringify(message)}\n`);
    return JSON.parse(await this.read());
  }
}
