import { accessSync, constants, statSync } from "node:fs";
import { delimiter, resolve } from "node:path";

export const GATEWAY = "agenttaint-gateway";
export const SANDBOX = "agenttaint-sandbox";

/** An AgentTaint program is not installed. Nothing runs without it. */
export class ProgramNotFound extends Error {
  override name = "ProgramNotFound";
}

/**
 * Absolute path of an AgentTaint program.
 *
 * `AGENTTAINT_BIN` names the directory to look in; without it, `PATH` is
 * searched. If the variable is set, `PATH` is not a fallback: running some
 * other version than the one asked for would be a silent change.
 */
export function findProgram(name: string): string {
  const folder = process.env["AGENTTAINT_BIN"];
  const folders = folder ? [folder] : (process.env["PATH"] ?? "").split(delimiter).filter(Boolean);
  const found = folders.map((f) => resolve(f, name)).find(isProgram);
  if (found === undefined)
    throw new ProgramNotFound(
      `${name} is not in ${folder || "PATH"}; build it with \`cargo build --release\``,
    );
  return found;
}

function isProgram(path: string): boolean {
  try {
    accessSync(path, constants.X_OK);
    return statSync(path).isFile();
  } catch {
    return false;
  }
}
