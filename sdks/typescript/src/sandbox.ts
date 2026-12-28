import { execFile } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CONTRACT_VERSION, type SandboxSpec, readContract } from "./contracts.ts";
import type { Finished } from "./gateway.ts";
import { SANDBOX, findProgram } from "./programs.ts";

/** This host cannot enforce the spec, so the program was not run. */
export class SandboxUnavailable extends Error {
  override name = "SandboxUnavailable";
}

type Needed = "agent_id" | "session_id" | "command" | "working_dir" | "limits";
/** A `SandboxSpec` in which everything that grants nothing may be left out. */
export type SandboxRequest = Pick<SandboxSpec, Needed> & Partial<SandboxSpec>;

/**
 * Passes on the command that runs `spec.command` in the sandbox, for programs
 * someone else starts, such as an MCP server started by its client. The command
 * works until `use` is done.
 */
export async function withSandboxCommand<T>(
  spec: SandboxRequest,
  use: (command: [string, ...string[]]) => Promise<T>,
): Promise<T> {
  const checked = readContract("SandboxSpec", { contract_version: CONTRACT_VERSION, ...spec });
  const program = findProgram(SANDBOX);
  // Nobody else can enter this folder; the spec may hold secrets.
  const folder = await mkdtemp(join(tmpdir(), "agenttaint-"));
  try {
    const path = join(folder, "spec.json");
    await writeFile(path, JSON.stringify(checked), { mode: 0o600 });
    return await use([program, "run", `--spec=${path}`]);
  } finally {
    await rm(folder, { recursive: true });
  }
}

/** Throws `SandboxUnavailable` if this host cannot enforce `spec`. */
export async function checkSandbox(spec: SandboxRequest): Promise<void> {
  await withSandboxCommand(spec, async ([program, , path]) => {
    const done = await execute([program, "check", path ?? ""], {});
    if (done.exitCode !== 0) throw new SandboxUnavailable(done.stderr.trim());
  });
}

export interface RunOptions {
  /** Standard input of the program. */
  input?: string;
  /** The program is killed if it writes more bytes than this. 64 MiB by default. */
  maxBuffer?: number;
}

/**
 * Runs the command in `spec` and returns what it wrote. The exit code is 124
 * after a timeout and 137 if the program was killed.
 */
export async function runSandboxed(
  spec: SandboxRequest,
  options: RunOptions = {},
): Promise<Finished> {
  await checkSandbox(spec);
  return withSandboxCommand(spec, (command) => execute(command, options));
}

function execute([program, ...args]: [string, ...string[]], options: RunOptions): Promise<Finished> {
  const { input = "", maxBuffer = 64 << 20 } = options;
  return new Promise((resolve, reject) => {
    const child = execFile(program, args, { maxBuffer }, (error, stdout, stderr) => {
      // Without an exit code it was not started, or was killed from here.
      if (typeof child.exitCode === "number" && child.exitCode >= 0)
        resolve({ exitCode: child.exitCode, stdout, stderr });
      else reject(error ?? new Error(`${program} was killed`));
    });
    // The program may end without reading its input.
    child.stdin?.on("error", () => {});
    child.stdin?.end(input);
  });
}
