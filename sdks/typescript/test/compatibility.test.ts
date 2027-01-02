/** What this SDK says to gateways of its own and of other versions. */

import assert from "node:assert/strict";
import { createServer } from "node:net";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { type TestContext, test } from "node:test";
import {
  Agent,
  CONTRACT_VERSION,
  GatewayError,
  Interceptor,
  Refused,
  Workspace,
} from "../src/index.ts";
import { type Any, fixture, temporaryFolder } from "./harness.ts";

const corpus = fixture("compatibility.json");
const exchanges = new Map<string, Any>(corpus.exchanges.map((e: Any) => [e.name, e]));

const pay = (path: string, account: string) =>
  new Interceptor(path).decide({
    operation: "mcp_tool",
    target: "sql.pay",
    arguments: { account },
    kinds: { account: "opaque" },
  });
const calls: Record<string, (path: string) => Promise<unknown>> = {
  hello: (path) => new Interceptor(path).session(),
  decide: (path) => pay(path, "DE99GOOD"),
  held: (path) => pay(path, "DE11NEW"),
  observe: (path) => new Interceptor(path).observe("sql", "a row"),
  write: (path) => new Workspace(path).write("note.txt", "hi"),
  read: (path) => new Workspace(path).read("note.txt"),
  shell: async (path) => (await new Workspace(path).run("cat note.txt")).stdout,
  spawn: async (path) => {
    const grant = { operations: ["ipc_send"], resources: ["lead"], calls: 5 } as const;
    return (await new Agent(path, "*").spawn("helper", grant)).capability;
  },
  send: (path) => new Agent(path, "*").send("lead", "done"),
  receive: async (path) => (await new Agent(path, "*").receive())?.text,
  budget: (path) => new Agent(path, "*").budget(),
};
const results: Record<string, unknown> = {
  hello: "s",
  decide: { account: "DE99GOOD" },
  observe: "*",
  write: undefined,
  read: "hi",
  shell: "hi",
  spawn: "*",
  send: undefined,
  receive: "done",
  budget: exchanges.get("budget").answer.budget,
};

/** One call against a gateway that gives the recorded answer, with `change`. */
async function play(t: TestContext, name: string, change: object = {}) {
  const path = join(temporaryFolder(t), "s");
  const answer = JSON.stringify({ ...exchanges.get(name).answer, ...change });
  let asked: unknown;
  const server = createServer((connection) => {
    createInterface({ input: connection }).once("line", (line) => {
      asked = JSON.parse(line);
      connection.end(answer);
    });
  });
  await new Promise<void>((ready) => server.listen(path, ready));
  try {
    const result = await calls[name]?.(path);
    return { asked, result };
  } finally {
    server.close();
  }
}

test("the corpus is for this version", () => {
  assert.equal(corpus.contract_version, CONTRACT_VERSION);
  assert.deepEqual([...exchanges.keys()].sort(), Object.keys(calls).sort());
});

for (const [name, result] of Object.entries(results)) {
  test(`${name} is as recorded, with every gateway of this major version`, async (t) => {
    // Gateways before 1.8 do not say their version.
    for (const contract_version of [undefined, ...corpus.accepted_versions]) {
      const found = await play(t, name, { contract_version });
      assert.deepEqual(found.asked, exchanges.get(name).send);
      assert.deepEqual(found.result, result);
    }
  });
}

test("a refusal is as recorded", async (t) => {
  await assert.rejects(play(t, "held"), (error: unknown) => {
    assert.ok(error instanceof Refused);
    return error.isHeld && error.decisionId === "*";
  });
});

for (const name of exchanges.keys()) {
  test(`${name} fails with a gateway of another major version`, async (t) => {
    const refused = { ...corpus.refused_versions } as Record<string, string>;
    for (const [contract_version, why] of [
      ...Object.entries(refused),
      [null, "malformed contract version"],
      [2, "malformed contract version"],
    ] as const) {
      await assert.rejects(play(t, name, { contract_version }), (error: unknown) => {
        assert.ok(error instanceof GatewayError, String(error));
        return error.message.includes(why);
      });
    }
  });
}
