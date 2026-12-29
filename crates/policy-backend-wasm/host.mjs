// A complete host: answers questions with a compiled policy, in any JavaScript
// runtime. As a program: node host.mjs MODULE < questions.jsonl

export function load(bytes) {
  const module = new WebAssembly.Module(bytes);
  const [section] = WebAssembly.Module.customSections(module, "agenttaint.question");
  const layout = JSON.parse(new TextDecoder().decode(section));
  // Another major version lays out its questions in another way.
  if (!/^1\.\d+$/.test(layout.contract_version))
    throw new Error(`unsupported contract version ${layout.contract_version} (this host speaks 1)`);
  // It gets nothing from here, so there is nothing it could reach.
  const { memory, question, answer, decide } = new WebAssembly.Instance(module, {}).exports;

  const number = (value) => new Uint8Array(Uint32Array.of(value).buffer);
  const text = (value) => {
    if (typeof value !== "string") throw new TypeError("a fact is missing or not a text");
    const bytes = new TextEncoder().encode(value);
    return [number(bytes.length), bytes];
  };
  const list = (values) => [number(values.length), ...values.flatMap(text)];

  // Throws if a fact is missing. Then the action must not happen.
  return ({ facts, ...rest }) => {
    const known = { ...facts, ...rest };
    let flags = 0;
    layout.flags.forEach((name, index) => {
      if (typeof known[name] !== "boolean") throw new TypeError(`${name} is not a boolean`);
      if (known[name]) flags |= 1 << index;
    });
    const start = 4 * (1 + layout.fields.length);
    const [offsets, data] = [[], []];
    let length = start;
    for (const name of layout.fields) {
      const pieces = Array.isArray(known[name]) ? list(known[name]) : text(known[name]);
      offsets.push(number(length));
      data.push(...pieces);
      length = pieces.reduce((sum, piece) => sum + piece.length, length);
    }
    const missing = question.value + length - memory.buffer.byteLength;
    if (missing > 0) memory.grow(Math.ceil(missing / 65536));
    let at = question.value;
    for (const piece of [number(flags), ...offsets, ...data]) {
      new Uint8Array(memory.buffer).set(piece, at);
      at += piece.length;
    }
    const allowed = decide() === 1;
    const view = new DataView(memory.buffer);
    const rules = Array.from({ length: view.getUint32(answer.value, true) }, (_, index) => {
      const name = view.getUint32(answer.value + 4 * (index + 1), true);
      return new TextDecoder().decode(new Uint8Array(memory.buffer, name + 4, view.getUint32(name, true)));
    });
    return { allowed, rules };
  };
}

if (globalThis.process?.argv[1]?.endsWith("host.mjs")) {
  const { readFileSync } = await import("node:fs");
  const ask = load(readFileSync(process.argv[2]));
  for (const line of readFileSync(0, "utf8").split("\n").filter(Boolean)) {
    console.log(JSON.stringify(ask(JSON.parse(line))));
  }
}
