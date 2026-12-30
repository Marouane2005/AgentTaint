/** Runs the shared corpus against the Rust gateway, through this package. */

import assert from "node:assert/strict";
import { readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { after, describe, test } from "node:test";
import {
  type ContractName,
  ContractError,
  Gateway,
  GatewayError,
  Refused,
  type Verdict,
  readContract,
} from "../src/index.ts";
import { type Any, FIXTURES, Lines, PRESETS, Setup, fixture } from "./harness.ts";

/** Asks the Rust types and components directly. */
const driver = new Lines(
  undefined,
  `${process.env["AGENTTAINT_BIN"]}/examples/conformance_driver`,
);
after(() => driver.process.stdin?.end());

const samples = Object.entries(fixture("contracts.json") as Record<string, Any[]>).flatMap(
  ([name, all]) => all.map((sample, i) => ({ name: name as ContractName, sample, i })),
);

/** The same text for the same value, whatever the order of its keys. */
function canonical(value: Any): string {
  return JSON.stringify(value, (_, inner) =>
    typeof inner === "object" && inner !== null && !Array.isArray(inner)
      ? Object.fromEntries(Object.entries(inner).sort(([a], [b]) => (a < b ? -1 : 1)))
      : inner,
  );
}

/** Every copy of `value` with one thing wrong, at any depth. */
function* damaged(value: Any): Generator<Any> {
  if (Array.isArray(value)) {
    for (const [i, inner] of value.entries()) {
      yield value.toSpliced(i, 1);
      for (const wrong of damaged(inner)) yield value.with(i, wrong);
    }
  } else if (typeof value === "object" && value !== null) {
    for (const [key, inner] of Object.entries(value)) {
      const { [key]: _, ...rest } = value;
      yield rest;
      for (const wrong of damaged(inner)) yield { ...value, [key]: wrong };
    }
    yield { ...value, surplus: 1 };
  }
  yield* [null, true, -1, 1.5, 300, 2 ** 32, 2 ** 64, "?", "", [], [7], {}, { a: "b" }];
}

test("the whole corpus is covered", () => {
  assert.deepEqual(readdirSync(FIXTURES).sort(), [
    "audit_tamper.json",
    "benign.json",
    "bypass_challenge.json",
    "compatibility.json",
    "contracts.json",
    "fail_closed.json",
    "partial_argument.json",
    "taint_propagation.json",
  ]);
});

describe("contracts", () => {
  for (const { name, sample, i } of samples) {
    test(`${name} ${i} round-trips like in Rust`, async () => {
      const ours = readContract(name, sample);
      const theirs = await driver.ask({ contract: { name, value: ours } });
      assert.equal(canonical(ours), canonical(sample));
      assert.equal(canonical(theirs.value), canonical(sample));
    });

    test(`both sides refuse the same damage to ${name} ${i}`, async () => {
      for (const value of damaged(sample)) {
        let ours: Any;
        try {
          ours = readContract(name, value);
        } catch (error) {
          assert.ok(error instanceof ContractError, String(error));
        }
        const theirs = await driver.ask({ contract: { name, value } });
        assert.equal(canonical(ours), canonical(theirs.value), JSON.stringify(value));
      }
    });
  }

  for (const version of fixture("fail_closed.json").refused_contract_versions) {
    test(`version ${JSON.stringify(version)} is refused`, () => {
      for (const { name, sample } of samples) {
        const newer =
          name === "DecisionRecord"
            ? { ...sample, action: { ...sample.action, contract_version: version } }
            : { ...sample, contract_version: version };
        assert.throws(() => readContract(name, newer), ContractError);
      }
    });
  }

  test("a number JavaScript cannot hold is refused, not changed", () => {
    const sample = samples.find(({ name }) => name === "Seal")?.sample;
    const text = JSON.stringify({ ...sample, size: 0 }).replace('"size":0', '"size":9007199254740993');
    assert.throws(() => readContract("Seal", JSON.parse(text)), ContractError);
  });
});

describe("taint propagation", () => {
  for (const { name, context, argument, expect } of fixture("taint_propagation.json").cases) {
    test(name, async () => {
      const found = await driver.ask({ label: { context, ...argument } });
      const pieces = found.map((piece: unknown) => readContract("SubSpan", piece));
      for (const { role, text, label, tainted } of expect) {
        const piece = pieces.findLast((p: Any) => p.span.role === role && p.span.text === text);
        assert.deepEqual([piece?.label, piece?.tainted], [label, tainted], `${role} ${text}`);
      }
    });
  }
});

async function decide(gateway: Gateway, action: Any): Promise<Verdict> {
  try {
    if (action.call) await gateway.callTool(action.call.name, action.call.arguments);
    else if (action.http) {
      const { method, url, headers, body } = action.http;
      await gateway.http(method, url, { ...(headers && { headers }), ...(body && { body }) });
    } else {
      let line: Any = { workspace: action.workspace };
      if (action.redirect) {
        const from = { method: "GET", url: action.redirect.from, headers: {}, body: null };
        line = { redirect: { from, location: action.redirect.location } };
      }
      const answer = (await gateway.ask(JSON.stringify(line))) as Any;
      return answer.decision.verdict;
    }
    return "ALLOW";
  } catch (error) {
    if (error instanceof Refused) return error.verdict;
    throw error;
  }
}

describe("decisions", { concurrency: 4 }, () => {
  const files = ["partial_argument.json", "bypass_challenge.json", "benign.json"];
  const cases = files.flatMap((name) => fixture(name).cases);
  for (const action of cases)
    for (const [i, preset] of PRESETS.entries())
      test(`${action.name} (${preset})`, async (t) => {
        const setup = new Setup(t);
        setup.change({ policy: { preset }, allowlist: action.allowlist ?? [] });
        setup.addWorkspace();
        await using gateway = new Gateway(setup.config);
        for (const seen of action.context)
          if ("user" in seen)
            await gateway.observe(seen.user, {
              origin: "task",
              source: "user_instruction",
              trust: "trusted",
            });
          else await gateway.observe(seen.tool, { origin: "email.read" });

        const verdict = await decide(gateway, action);
        const { decision } = readContract("DecisionRecord", setup.lastDecision());
        assert.deepEqual([verdict, decision.verdict], [action.expect[i], action.expect[i]]);
        const roles = new Set<string>(decision.evidence.map((e) => e.role));
        for (const role of action.because ?? []) assert.ok(roles.has(role), role);
        assert.equal(setup.verify().code, 0);
      });
});

describe("failing closed", () => {
  const corpus = fixture("fail_closed.json");
  for (const { fault, verdict, reason } of corpus.faults)
    test(fault, async () => {
      const reply = await driver.ask({ fault: { fault, call: corpus.allowed_action } });
      const decision = reply.result._meta["agenttaint/decision"];
      assert.deepEqual([decision.verdict, decision.reason], [verdict, reason]);
    });

  for (const policy of corpus.unloadable_policies)
    test(`no gateway with the policy ${JSON.stringify(policy)}`, async (t) => {
      const setup = new Setup(t);
      setup.change({ policy: { preset: "balanced", extra_policies: policy } });
      await using gateway = new Gateway(setup.config);
      await assert.rejects(gateway.callTool("email.read", { message_id: "42" }), GatewayError);
    });

  for (const { name, message, code } of corpus.refused_messages)
    test(name, async (t) => {
      await using gateway = new Gateway(new Setup(t).config);
      const answer = (await gateway.ask(message)) as Any;
      assert.equal(answer.reply.error.code, code);
      // The session goes on.
      const action = corpus.allowed_action;
      const permitted = await gateway.callTool(action.name, action.arguments);
      assert.deepEqual(permitted.params, action);
    });
});

describe("audit tampering", () => {
  for (const { name, edits, error } of fixture("audit_tamper.json").cases)
    test(name, async (t) => {
      const setup = new Setup(t);
      const log = setup.path("tampered.log");
      await driver.ask({ log: { path: log, key: setup.path("log.key") } });
      const read = (path: string) => readFileSync(path, "utf8").trimEnd().split("\n");
      for (const edit of edits) {
        let lines = read(log);
        const line = lines[edit.line] ?? "";
        if (edit.op === "replace") {
          assert.ok(line.includes(edit.from));
          lines[edit.line] = line.replace(edit.from, () => edit.to);
        } else if (edit.op === "delete") lines.splice(edit.line, 1);
        else if (edit.op === "swap")
          [lines[edit.line], lines[edit.with]] = [lines[edit.with] ?? "", line];
        else if (edit.op === "repeat") lines.splice(edit.line, 0, line);
        else if (edit.op === "keep") lines = lines.slice(0, edit.lines);
        else if (edit.op === "remove") rmSync(log + edit.file);
        else if (edit.op === "checkpoint_as_head")
          writeFileSync(`${log}.head`, read(`${log}.checkpoints`)[edit.line] ?? "");
        else assert.fail(`unknown edit ${JSON.stringify(edit)}`);
        writeFileSync(log, lines.map((kept) => `${kept}\n`).join(""));
      }
      const { code, said } = setup.verify(log);
      if (error === null) assert.equal(code, 0, said);
      else {
        assert.notEqual(code, 0);
        assert.ok(said.includes(error), said);
      }
    });
});
