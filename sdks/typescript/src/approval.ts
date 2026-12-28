import { execFile } from "node:child_process";
import { GatewayError } from "./gateway.ts";
import { GATEWAY, findProgram } from "./programs.ts";

/**
 * Approves or denies held decisions with the approver's private key.
 *
 * Use it in the program a person sits in front of, never in the agent's:
 * whoever can read `key` can approve anything.
 */
export class Approver {
  readonly #arguments: string[];

  /** `name` is recorded with every answer. */
  constructor(options: { config: string; key: string; logPublicKey: string; name: string }) {
    this.#arguments = [
      `--config=${options.config}`,
      `--key=${options.key}`,
      `--log-public-key=${options.logPublicKey}`,
      `--approver=${options.name}`,
    ];
  }

  /** The action and why it is held, to show before asking. */
  async describe(decisionId: string): Promise<string> {
    // 1 means: shown, and waiting for an answer.
    return this.#run(decisionId, [], 1);
  }

  /** Lets the exact action through once, if it is repeated in time. */
  async approve(decisionId: string, options: { minutes?: number } = {}): Promise<void> {
    await this.#run(decisionId, ["--yes", `--minutes=${options.minutes ?? 10}`], 0);
  }

  /** Refuses the action for the rest of its session. */
  async deny(decisionId: string): Promise<void> {
    await this.#run(decisionId, ["--deny"], 0);
  }

  #run(decisionId: string, answer: string[], expected: number): Promise<string> {
    const args = ["approve", ...this.#arguments, ...answer, "--", decisionId];
    return new Promise((resolve, reject) => {
      const child = execFile(findProgram(GATEWAY), args, (error, _, said) => {
        if (child.exitCode === expected) resolve(said.trim());
        else reject(new GatewayError(said.trim() || String(error)));
      });
    });
  }
}
