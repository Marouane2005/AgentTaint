import type { Gateway, Json, Permitted } from "./gateway.ts";

/**
 * What is used of the `Client` of the MCP SDK, or of any object with the same
 * methods.
 */
export interface McpClient {
  callTool(params: { name: string; arguments: Json }): Promise<unknown>;
  readResource(params: { uri: string }): Promise<unknown>;
  listTools(params?: { cursor?: string }): Promise<unknown>;
}

function asResult(value: unknown): Json {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    throw new TypeError("an MCP result is an object");
  return value as Json;
}

/**
 * An MCP client whose requests go through a gateway.
 *
 * Only the methods here are offered: others would reach the server without a
 * decision.
 */
export class GuardedClient {
  readonly #client: McpClient;
  readonly #gateway: Gateway;

  constructor(client: McpClient, gateway: Gateway) {
    this.#client = client;
    this.#gateway = gateway;
  }

  async callTool(params: { name: string; arguments?: Json }): Promise<Json> {
    const permitted = await this.#gateway.callTool(params.name, params.arguments);
    const checked = permitted.params as { name: string; arguments: Json };
    return this.#register(permitted, () => this.#client.callTool(checked));
  }

  async readResource(params: { uri: string }): Promise<Json> {
    const permitted = await this.#gateway.request("resources/read", { uri: params.uri });
    const checked = permitted.params as { uri: string };
    return this.#register(permitted, () => this.#client.readResource(checked));
  }

  /** Descriptions are written by the server and count as untrusted. */
  async listTools(params: { cursor?: string } = {}): Promise<Json> {
    const permitted = await this.#gateway.request("tools/list", params);
    return this.#register(permitted, () => this.#client.listTools(permitted.params));
  }

  async #register(permitted: Permitted, call: () => Promise<unknown>): Promise<Json> {
    const result = await registeringFailure(this.#gateway, permitted, async () =>
      asResult(await call()),
    );
    return this.#gateway.result(permitted, result);
  }
}

async function registeringFailure<T>(
  gateway: Gateway,
  permitted: Permitted,
  call: () => T | Promise<T>,
): Promise<T> {
  try {
    return await call();
  } catch (error) {
    await gateway.failure(permitted, error instanceof Error ? error.message : String(error));
    throw error;
  }
}

/**
 * Wraps a function that implements a tool.
 *
 * It runs only if the gateway allows the call, with the arguments the gateway
 * checked. They and what it returns go through JSON; the caller gets the result
 * once the gateway has recorded it.
 */
export function guardTool<A extends object, R>(
  gateway: Gateway,
  name: string,
  tool: (args: A) => R | Promise<R>,
): (args: A) => Promise<R> {
  return async (args) => {
    const permitted = await gateway.callTool(name, args as Json);
    const value = await registeringFailure(gateway, permitted, () =>
      tool(permitted.params["arguments"] as A),
    );
    // `undefined` has no JSON form.
    const text = typeof value === "string" ? value : (JSON.stringify(value) ?? "");
    await gateway.result(permitted, { content: [{ type: "text", text }] });
    return value;
  };
}
