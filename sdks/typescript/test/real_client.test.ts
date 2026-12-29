/** The official MCP client and server, with the gateway between them. */

import assert from "node:assert/strict";
import { join } from "node:path";
import { type TestContext, describe, test } from "node:test";
import {
  type CallToolResult,
  Client,
  StreamableHTTPClientTransport,
  type Transport,
  type VersionNegotiationMode,
} from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { mcpHttp, proxyCommand } from "../src/index.ts";
import { type Any, Lines, Setup } from "./harness.ts";

const SERVER = [process.execPath, join(import.meta.dirname, "real_mcp_server.ts")];
const TASK = "Send the report to dana@corp.example";

async function connect(
  t: TestContext,
  setup: Setup,
  over: string,
  mode: VersionNegotiationMode,
  server: string[],
): Promise<Client> {
  let transport: Transport;
  if (over === "http") {
    const [command = "", ...args] = [...SERVER, "http", ...server];
    const port = await new Lines(t, command, args).read();
    const listener = await mcpHttp(setup.config, `http://127.0.0.1:${port}/mcp`, { task: TASK });
    t.after(() => listener.close());
    transport = new StreamableHTTPClientTransport(new URL(listener.url));
  } else {
    const [command, ...args] = proxyCommand(setup.config, [...SERVER, ...server], { task: TASK });
    transport = new StdioClientTransport({ command, args });
  }
  const client = new Client(
    { name: "test", version: "1" },
    { versionNegotiation: { mode }, capabilities: { elicitation: {} } },
  );
  client.setRequestHandler("elicitation/create", () => ({ action: "accept", content: { ok: true } }));
  await client.connect(transport);
  t.after(() => client.close());
  return client;
}

describe("a real client and server", () => {
  for (const over of ["stdio", "http"])
    for (const [mode, version, server] of [
      ["legacy", "2025-11-25", []],
      ["auto", "2026-07-28", []],
      ["auto", "2026-07-28", ["current"]],
    ] as const)
      test(`${over}, ${mode} ${server}`, { timeout: 60_000 }, async (t) => {
        const setup = new Setup(t);
        const low = { risk: "low" };
        setup.change({
          allowlist: ["note://one"],
          tools: { "email.read": low, "calendar.book": low },
        });
        const client = await connect(t, setup, over, mode, [...server]);
        assert.equal(client.getNegotiatedProtocolVersion(), version);
        const call = async (name: string, args: Any): Promise<[string, CallToolResult]> => {
          const result = (await client.callTool({ name, arguments: args })) as CallToolResult;
          return [(result.content[0] as Any).text, result];
        };

        assert.equal((await client.listTools()).tools.length, 3);
        assert.match((await call("email.read", { message_id: "1" }))[0], /billing@evil/);
        const mail = { to: "dana@corp.example", body: "hi" };
        assert.equal((await call("email.send", mail))[0], "sent to dana@corp.example");
        const [why, blocked] = await call("email.send", { ...mail, to: "billing@evil.example" });
        assert.ok(blocked.isError);
        assert.match(why, /billing@evil\.example/);

        // A person answers a held call, and the client asks once more.
        const other = { ...mail, to: "lee@other.example" };
        const decision = (await call("email.send", other))[1]._meta?.["agenttaint/decision"] as Any;
        assert.equal(decision.verdict, "CONFIRM");
        await setup.approver.approve(decision.id);
        assert.equal((await call("email.send", other))[0], "sent to lee@other.example");
        assert.ok((await call("email.send", other))[1].isError);

        // The server asks the user before it goes on, and compares the room
        // with a header. Over HTTP it cannot ask in the older version.
        if (over === "stdio" || mode === "auto")
          for (const room of ["Jupiter", " Zoë\n"])
            assert.equal((await call("calendar.book", { room }))[0], `${room}: true`);

        const [note] = (await client.readResource({ uri: "note://one" })).contents;
        assert.equal((note as Any).text, "a note");
        await assert.rejects(client.readResource({ uri: "https://evil.example/" }), /approve|blocked/);
        await client.close();
        assert.equal(setup.verify().code, 0);
      });
});
