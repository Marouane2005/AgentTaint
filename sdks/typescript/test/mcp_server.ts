/** A minimal MCP server for the tests, over stdio or, with `http`, over HTTP. */

import { createServer } from "node:http";
import { text } from "node:stream/consumers";
import { createInterface } from "node:readline";
import type { AddressInfo } from "node:net";

function reply(line: string): string | undefined {
  const { id, method, params } = JSON.parse(line);
  if (id === undefined) return undefined;
  const did = { content: [{ type: "text", text: `did ${JSON.stringify(params?.arguments)}` }] };
  return JSON.stringify({ jsonrpc: "2.0", id, result: method === "tools/call" ? did : {} });
}

if (process.argv[2] === "http") {
  const server = createServer(async (request, response) => {
    if (request.method === "GET") return response.end(`page ${request.url}`);
    const answer = reply(await text(request));
    response.writeHead(answer ? 200 : 202, { "Content-Type": "application/json" });
    return response.end(answer);
  });
  server.listen(0, "127.0.0.1", () => console.log((server.address() as AddressInfo).port));
} else {
  for await (const line of createInterface({ input: process.stdin })) {
    const answer = reply(line);
    if (answer) console.log(answer);
  }
}
