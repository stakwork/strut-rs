// Writes cases.json: what strut itself answers, for conformance.rs to match.
//
//   STRUT=<a checkout of stakwork/strut>
//   STRUT=$STRUT $STRUT/node_modules/.bin/tsx generate.mts > cases.json
//
// RANDOM=20000 SEED=7 makes a bigger random set, to try and throw away.
const strut = process.env.STRUT!;
const { resolveConfig } = await import(`${strut}/src/expr.ts`);
const { flowFromYaml } = await import(`${strut}/src/workspace.ts`);
const { runWorkflow } = await import(`${strut}/src/runner.ts`);
const { defineStep } = await import(`${strut}/src/core.ts`);
const { z } = await import(`${strut}/node_modules/zod/index.js`);
const yaml = (await import(`${strut}/node_modules/js-yaml/index.js`)).default;
const core = async (n: string) => (await import(`${strut}/src/steps/core/${n}.ts`)).default;

class Refused extends Error {}

/** A value as JSON, with what JSON can't say as `{ "$": "NaN" }`. */
function encode(v: any): any {
  if (v === undefined) return { $: "undefined" };
  if (typeof v === "number" && (!Number.isFinite(v) || Object.is(v, -0))) return { $: Object.is(v, -0) ? "-0" : String(v) };
  if (typeof v === "string" && !(v as any).isWellFormed()) throw new Refused();
  if (Array.isArray(v)) return Array.from(v, encode);
  if (v !== null && typeof v === "object") {
    if (Object.getPrototypeOf(v) !== Object.prototype) throw new Refused();
    // As pairs, so the order of the fields is part of the answer.
    return { $: "object", fields: Object.entries(v).map(([k, x]) => [k, encode(x)]) };
  }
  if (typeof v === "function") throw new Refused();
  return v;
}
const attempt = (f: () => any) => {
  try {
    return { ok: encode(f()) };
  } catch (e: any) {
    return e instanceof Refused ? { refused: true } : { error: e.message };
  }
};

// ── Expressions ────────────────────────────────────────────────────────────

const shared = { id: 1 };
const scope: Record<string, any> = {
  v: [undefined, null, true, false, 0, -0, 1, -3, 1.5, NaN, Infinity, 1e21, "", "0", "1", " 12\n", "abc", "B", "0x1f", "-0x1f", "1e3", ".5", "5.", "1_0", "Infinity", "inf", "nan", "+7", "-", "\ufeff8\u00a0", "\u0085", [], [1], [[2]], [1, 2], [null, undefined, 3], ["abc"], {}, { a: 1 }],
  nums: [0.1, 0.2, 0.1 + 0.2, 1 / 3, 100, 1e20, 123456789012345680000, 1e21, 1.5e300, 1e-6, 1e-7, 1.23e-7, 0.000123, 5e-324, 1.7976931348623157e308, 2 ** 53, 2 ** 53 + 2, -1234.5678, 4.35, 0.5, 1e2, 12e18],
  input: { name: "Ann", n: 3, zero: 0, empty: "", no: null, yes: true, list: [3, 1, 2], text: 'a "quoted"\n\ttab \\ / é 😀 \u0001\u2028', big: "0x" + "f".repeat(40) },
  rows: [{ id: "a", n: 1, tags: ["x", "y"] }, { id: "b", n: 20, tags: [] }, { id: "c", n: null }],
  keys: { b: 1, 10: "ten", 2: "two", a: { z: [undefined, NaN, -0, { u: undefined }] }, "01": "x", "odd key": 5 },
  shadow: { toString: 1, length: 9, constructor: "mine" },
  shared, pair: [shared, { id: 1 }],
  skipped: undefined, nothing: null, words: ["b", "a", "é", "😀", "\uffff"], smile: "a😀b",
};
const whole = [
  // What reads and what is missing
  "input.name", "input.nope", "input.nope.deep", "input.no.x", "skipped", "skipped.x", "skipped?.x", "skipped?.x.y", "skipped?.x?.y", "nothing?.x", "nothing[0]", "skipped[0]", "nope", "nope?.x", "input?.list?.length",
  "rows[0].id", "rows[9]", "rows[9].id", "rows[9]?.id", "rows[-1]", "rows[1.5]", "rows['1'].id", "rows['01']", "rows.length", "rows[true]", "input['name']", "input[\"n\"]", "input['na' + 'me']", "keys[10]", "keys['10']", "keys[' 10']", "keys['odd key']", "keys[[2]]", "keys[keys]", "input.name[0]", "input.name[9]", "input.name.length", "input.n.x", "input.yes.x", "smile.length", "smile[0]", "smile[1]", "smile[3]", "smile[4]",
  // Built-ins we refuse, and data that shadows them
  "input.toString", "input.constructor", "rows.map", "input.name.trim", "input.n.toFixed", "toString", "constructor", "rows.nothing", "shadow.toString", "shadow.length", "shadow.constructor", "shadow + ''", "-shadow", "shadow == 1", "shadow === shadow", "[shadow]", "input[shadow]", "input.__proto__",
  // Literals and the odd corners of the tokenizer
  "1", "1.5", "1.", "1.2.3", "1..2", "00012", ".5", "1e3", "'a\\nb'", "'it\\'s'", "\"d'q\"", "'open", "'end\\", "true", "null", "undefined", "TRUE", "-1", "--1", "- 1", "!0", "!!'a'", "-'3'", "-null", "-undefined", "+1", "$x", "a b", "1 2", "1 +", "* 2", "(1", "1)", "()", "", "  ", "a = 1", "a & b", "#", "x => x", "[1,2]", "{a: 1}", "`a`", "1;", "input.", "input..name", "input.1", "input.'x'", "input[", "input[]", "input[0", "true.x", "true ? 1", "true ? 1 :", "? 1 : 2", "\u00a01\ufeff",
  // Order of operations
  "1 + 2 * 3", "(1 + 2) * 3", "10 - 2 - 3", "2 * 3 % 4", "7 / 2", "1 / 0", "-1 / 0", "0 / 0", "5 % 0", "-5 % 3", "5.5 % 2", "1 + 2 + 'x'", "'x' + 1 + 2", "1 < 2 < 3", "3 > 2 > 1", "1 == 1 == 1", "!1 == 0", "-2 + 3", "2 - -2", "1 < 2 == true", "true || false && false", "null ?? 1 || 2", "false || null ?? 3", "0 ?? 1", "'' || 'd'", "1 && 2", "0 && 2",
  // Short circuits: nothing in the part not taken is looked at, but it must parse
  "true ? 1 : nope", "false ? nope.x : 2", "true ? 1 : nope.x[0].map(3)", "false && nope", "true || nope.x", "1 ?? nope", "rows.length > 9 ? rows[9].id : 'none'", "true ? 1 : (", "true ? 1 : 2 +", "false ? 1 2 : 3", "false && (1", "true || #", "false ? 1 : true ? 2 : 3", "true ? false ? 1 : 2 : 3", "true || nope && nope2", "null ?? nope", "false || nope", "true ? nope : 1", "false && rows.nope(3)", "true ? 1 : rows.map(x => +)", "nothing && nothing.x", "true ? 1 : nope ? 2 : 3", "skipped?.x ?? 'gone'", "(skipped ?? input).name", "false ? x => x : 1",
  // Array methods
  "rows.map(r => r.id)", "rows.map(r => r.n + 1)", "rows.map(r => r.tags.length)", "rows.map(r => r.tags?.length)", "rows.filter(r => r.n)", "rows.filter(r => r.n > 1).map(r => r.id)", "rows.find(r => r.id === 'b').n", "rows.find(r => r.id === 'q')", "rows.find(r => r.id === 'q').n", "rows.map(r => r.id).join()", "rows.map(r => r.id).join(', ')", "rows.join('-')", "v.join('|')", "input.list.join(null)", "input.list.join(undefined)", "input.list.join(1 + 1)", "input.list.includes(1)", "input.list.includes('1')", "v.includes(0 / 0)", "v.includes()", "pair.includes(shared)", "pair.includes(pair[1])", "pair[0] === shared", "pair[1] === shared", "pair[1] == shared", "pair.map(p => p === shared)", "rows === rows", "rows.slice(0) === rows", "rows.slice(0)[0] === rows[0]",
  "input.list.slice()", "input.list.slice(1)", "input.list.slice(-1)", "input.list.slice(1, 2)", "input.list.slice(0, -1)", "input.list.slice('1')", "input.list.slice(null, 2)", "input.list.slice(1, null)", "input.list.slice(1.9)", "input.list.slice(-99, 99)", "input.list.slice(2, 1)", "input.list.slice(0 / 0)", "input.list.slice(1 / 0)", "input.list.slice(-1 / 0)", "input.list.slice(1, undefined)", "input.list.slice(-1.5)",
  "input.list.map(x => x * 2)", "input.list.map(x => input.list.map(y => x * y))", "input.list.map(input => input)", "input.list.map(x => x, 5)", "input.list.map(5)", "input.list.map()", "input.list.map(x)", "input.list.find(1, x => x)", "input.list.filter(x => nope)", "input.list.map(x => )", "input.list.map(x => x", "input.list.map(x => (x)", "input.list.map(x => x])", "input.list.map(x => x +)", "rows[1].tags.map(x => x +)", "rows[1].tags.map(x => nope)", "input.list.map((x) => x)", "input.list.map((x, y) => x)", "input.list.map(x => y => x)", "input.list.join(x => x)", "input.list.includes(x => x)", "input.list.slice(1, x => x)", "input.list.sort()", "input.list.reduce(x => x)", "input.list.length()", "input.name.map(x => x)", "input.name.split(',')", "input.n.toFixed(2)", "input.yes.map(x => x)", "input.map(x => x)", "nothing.map(x => x)", "skipped.map(x => x)", "skipped?.map(x => x)", "skipped?.map(nope)", "nope.map(x => x)", "input.list.map(x => x > 1 ? 'big' : 'small')", "input.list.map(x => 'a, b)').length", "input.list.join(',',)", "input.list.join(, )", "input.list.map (x => x)", "input.list.filter(true => 1)", "input.list.map(true => true)", "input.list[0](1)",
  "words.map(a => words.map(b => a < b))", "nums", "nums.map(n => '' + n)", "nums.map(n => -n + '')", "nums.map(n => n * 3)", "v.map(a => '' + a)", "v.map(a => !a)", "v.map(a => -a)", "v.map(a => a ? 1 : 2)", "v.map(a => a ?? 'none')", "v.map(a => a || 'none')", "input.big * 1", "input.big - 1",
  "keys", "keys.a", "keys.a.z",
  ...["+", "-", "*", "/", "%", "==", "!=", "===", "!==", "<", "<=", ">", ">="].map((op) => `v.map(a => v.map(b => a ${op} b))`),
].map((e) => `{{ ${e} }}`);
const texts = [
  "plain", "", "{{", "}}", "{{}}", "{{ }}", "{{}", "{{{}}}", "{{{ input.n }}}", "{ {{ input.n }} }", "a {{ input.n }}", " {{ input.n }} ", "\n{{ input.n }}\n", "{{ input.n }}{{ input.n }}", "{{ input.n }} and }}", "{{ input.n", "{{ input\n.n }}", "{{ input\n.n }} {{ input.n }}", "a {{ input\n.n }} {{ input.n }}", "{{ '}}' }}", "a {{ '}}' }}", "{{ '{{' }}", "a {{ '{{' }}", "a{{ input.no }}b{{ skipped }}c", "a {{ input.empty }}", "a {{ input.zero }}", "a {{ false }}", "a {{ nope }}", "a {{ skipped.x }}", "a {{ }}", "a {{ 1 + }}",
  "x{{ keys }}", "x{{ rows }}", "x{{ nums }}", "x{{ v }}", "x{{ input }}", "x{{ shadow }}", "x{{ words }}", "x{{ 0 / 0 }}", "x{{ -1 / 0 }}", "x{{ -0 }}", "x{{ 1 / 3 }}", "x{{ input.text }}", "$& {{ input.name }} $1", "{{ input.name }}: {{ rows.map(r => r.id).join(', ') }}!", "\u2028{{ input.n }}", "a{{ input.n\u2028}}", "{{ input.name }} {{ input.text }}",
];
const configs = [
  { a: "{{ input.n }}", b: ["{{ skipped }}", "x{{ skipped }}", 1, null, true], c: { d: "{{ rows[0] }}" }, 3: "three", "{{ input.n }}": 1 },
  { a: { name: "{{ input.n }}", steps: "{{ nope }}" }, b: { _def: "{{ nope }}" }, c: { name: "{{ input.n }}" } },
  { a: { steps: 1, name: null, other: "{{ nope }}" } }, { a: 1, b: "{{ nope }}" }, [], {}, null, 5,
];

/** Small random expressions: the mixes nobody thinks to write down. */
function random(count: number, seed: number): string[] {
  const next = () => ((seed = (seed * 1103515245 + 12345) & 0x7fffffff) >> 8) / 0x800000;
  const pick = <T,>(a: T[]): T => a[Math.floor(next() * a.length)]!;
  const expr = (d: number): string => {
    if (d <= 0 || next() < 0.15) return pick(["0", "1", "2.5", "'a'", "'1'", "''", "null", "undefined", "true", "false", "input", "input.n", "input.list", "input.name", "rows", "rows[1]", "skipped", "nothing", "nope", "keys", "keys.a", "v", `v[${Math.floor(next() * 39)}]`, "words", "pair"]);
    const e = () => expr(d - 1);
    return pick([
      () => `${e()} ${pick(["+", "-", "*", "/", "%", "==", "!=", "===", "!==", "<", "<=", ">", ">=", "&&", "||", "??"])} ${e()}`,
      () => `${e()} ${pick(["+", "&&", "||", "??", "==="])} ${e()}`,
      () => `(${e()})`, () => `!${e()}`, () => `-${e()}`, () => `${e()} ? ${e()} : ${e()}`,
      () => `(${e()})${pick([".", "?."])}${pick(["id", "n", "length", "x", "list"])}`,
      () => `(${e()})[${e()}]`,
      () => `(${e()})${pick([".", "?."])}${pick(["map", "filter", "find"])}(x => ${e().replaceAll("input.n", "x")})`,
      () => `(${e()}).${pick(["join", "includes", "slice"])}(${pick(["", e(), `${e()}, ${e()}`])})`,
      () => e() + pick([" )", " +", " ?", "]", " 1", "."]),
    ])();
  };
  return Array.from({ length: count }, () => `${pick(["", "", "", "t"])}{{ ${expr(4)} }}`);
}

const cases = [...whole, ...texts, ...configs, ...random(Number(process.env.RANDOM ?? 400), Number(process.env.SEED ?? 1))].map((config) => ({
  config: encode(config),
  ...attempt(() => resolveConfig(config, scope)),
}));

// ── YAML ───────────────────────────────────────────────────────────────────

const scalars = ["", "~", "null", "Null", "nULL", "true", "True", "TRUE", "tRUE", "yes", "no", "on", "off", "0", "-0", "+0", "00", "-00", "012", "0o17", "0O17", "0x1F", "0X1F", "-0x1f", "0b101", "0b2", "0x", "0o8", "1_000", "1.5", "1.", ".5", "+.5", "-.5", "1e3", "1E+3", "1e", "e1", ".e1", "1.e2", "-1.5e-3", "1e400", "9007199254740993", "123456789012345678901234567890", ".inf", "-.Inf", "+.INF", ".nan", "-.nan", "inf", "NaN", "12:30", "12:30:45", "1.2.3", "a: b: c", "a #b", "a#b", "2026-12", "2026-1-2", "2026-12-21x", "12026-12-21", "'x'", '"\\u00e9\\n\\t\\x41"', "'it''s'", "'~'", '"1"', "[1, a, null, ]", "{a: 1, b: [x, y]}", "{a, b: }", "a b  c", "- 1", "@x", "%x", "!x", "x!", "é😀", "=", "<<x", "-", "?", "a?b"];
const docs = [
  "", "# only a comment\n", "a: 1\na: 2\n", "1: a\n0x10: b\ntrue: c\nnull: d\n1.50: e\n~x: f\n", "b: 1\n2: x\n1: y\na: 2\n", "- a\n- - b\n  - c\n-\n- d: 1\n  e: 2\n", "a:\n- 1\n- 2\nb: 3\n",
  "a: |\n  one\n   two\n\n  three\n\nb: 1\n", "a: |-\n  one\n  two\n\n", "a: |+\n  one\n\nb: 1\n", "a: >\n  one\n  two\n\n  three\n    four\n  five\n", "a: >-\n  one\n  two\n", "a: |2\n    x\n   y\n", "a: one\n  two\n\n  three\n", "a: 'one\n  two\n\n  three'\n", 'a: "one\\\n  two\n  three"\n', "a: \"x # y\" # c\nb: x # y\n",
  "a: 1\n b: 2\n", "a:\n\t- 1\n", "a: [1, 2\n", "a: 'x\n", "---\na: 1\n", "---\na: 1\n...\n", "a: 1\n---\nb: 2\n", "%YAML 1.2\n---\na: 1\n", "a: {{ x }}\n", "a: \"{{ x }}\"\n", "a: x {{ y }}\n", "a: b\n\n\n# c\n\nd:   e   \n", "\ufeffa: 1\n", "a: 1\r\nb: |\r\n  x\r\n  y\r\n", "? a\n: b\n", "a: &x 1\nb: 2\n", "'a b': 1\n\"c\\td\": 2\n", "a : 1\n", "a:1\n", "a:\n  b:\n    c: 1\n  d: 2\n", "a: -1\nb: - 1\n", "a: |\n\n  x\n", "a: >\n\n  x\n  y\n\n\n  z\n",
];
const yamls = [...scalars.flatMap((s) => [`k: ${s}\n`]), ...docs].map((text) => ({ text, ...attempt(() => yaml.load(text)) }));

// ── Whole runs ─────────────────────────────────────────────────────────────

const registry = {
  if: await core("if"), foreach: await core("foreach"), log: await core("log"), wait: await core("wait"),
  value: defineStep({ type: "value", input: z.object({ result: z.any() }), output: z.any(), run: async (c: any) => c.result ?? null }),
  fail: defineStep({ type: "fail", input: z.object({ message: z.string().default("step failed") }), output: z.any(), run: async (c: any) => { throw new Error(c.message); } }),
};
const v = (id: string, result: string, more = "") => `  - { id: ${id}, type: value, config: { result: ${result} }${more} }\n`;
const gate = (cond: string) => `  - { id: g, type: if, config: { cond: ${cond} } }\n`;
const flows: string[] = [
  v("a", "1") + v("b", '"{{ a + 1 }}"') + v("c", '"{{ [a, b] }}"'),
  v("a", "1") + v("b", '"{{ a + 1 }}"'),
  gate('"{{ input.n > 2 }}"') + v("yes", "big", ", depends: g, when: true") + v("no", "small", ", depends: g, when: false") + v("end", '"{{ yes ?? no }}"', ", depends: [yes, no]"),
  gate('"{{ input.n > 5 }}"') + v("yes", "big", ", depends: g, when: true") + v("no", "small", ", depends: g, when: false") + v("end", '"{{ yes ?? no }}"', ", depends: [yes, no]"),
  gate("false") + v("a", "1", ", when: true") + v("b", "2") + v("c", "3"),
  gate("false") + v("a", "1", ", when: true") + v("b", "2", ", when: true") + v("c", "3", ", depends: [a, g]"),
  gate("false") + v("a", "1", ", when: true") + v("b", '"{{ a.x }}"', ", depends: [a, g]"),
  gate("''") + v("a", "1", ", when: false") + v("b", "2", ", depends: g, when: null"),
  v("a", "yes") + v("b", "1", ", when: true"), v("a", "true") + v("b", "1", ", when: true"),
  `  - { id: g, type: if }\n` + v("a", "1", ", when: false"),
  gate("true") + `  - { id: h, type: if, config: { cond: false }, depends: [] }\n` + v("a", "1", ", depends: [g, h], when: true") + v("b", "1", ", depends: [g, h], when: false"),
  v("a", "1", ", depends: []") + `  - { id: f, type: fail, depends: [] }\n` + v("b", "2", ", depends: a") + v("c", "3", ", depends: f") + v("d", "4", ", depends: [b, c]"),
  `  - { id: f, type: fail, config: { message: first } }\n  - { id: h, type: fail, depends: [], config: { message: second } }\n`,
  v("a", '"{{ input.no.x }}"') + v("b", "1"),
  `  - { id: l, type: log, config: { message: "Hi {{ input.name }}" } }\n`, `  - { id: l, type: log, config: { message: "{{ input.n }}" } }\n`, `  - { id: l, type: log, config: { message: x, level: "{{ input.name }}" } }\n`,
  `  - { id: w, type: wait, config: { durationMs: 1, message: "{{ input.name }}" } }\n`, `  - { id: w, type: wait, config: { durationMs: "{{ input.n }}" } }\n`, `  - { id: w, type: wait, config: { durationMs: "{{ 1.5 }}" } }\n`, `  - { id: w, type: wait, config: { durationMs: "{{ -1 }}" } }\n`, `  - { id: w, type: wait, config: { durationMs: "{{ '1' }}" } }\n`,
  ...['"{{ input.list }}"', '"{{ input.n }}"', "0", "[]", "[a, \"{{ input.n }}\"]", '"{{ input.no }}"', '"{{ input.name }}"', '"{{ 1.5 }}"', '"{{ -1 }}"', '"{{ input }}"'].map((items) => `  - { id: e, type: foreach, config: { items: ${items}, body: { type: value, config: { result: ["{{ $index }}", "{{ $current }}"] } } } }\n`) ,
  ...["1", "3", '"3"', '"{{ input.n }}"', '"{{ input.name }}"', "null"].map((max) => `  - { id: e, type: foreach, config: { items: "{{ input.list }}", maxIterations: ${max}, body: { id: x, type: value, config: { result: "{{ $current * 2 }}" } } } }\n`),
  ...["2", "99", "0", "-1", "x", "1.9"].map((c) => `  - { id: e, type: foreach, config: { items: "{{ input.list }}", concurrency: ${c}, body: { id: x, type: value, config: { result: "{{ $current }}" } } } }\n` + v("j", '"{{ e.join() }}"')),
  `  - { id: e, type: foreach, config: { items: "{{ input.list }}", body: { type: value, config: { result: "{{ $current === 1 ? input.no.x : 5 }}" } } } }\n`,
  `  - { id: e, type: foreach, config: { items: 2, body: { type: if, config: { cond: "{{ $index }}" } } } }\n`,
  v("a", '"{{ params }}"') + "params:\n  host: example.com\n  url: \"https://{{ params.host }}/{{ params.port }}\"\n  port: 80\n  chain: \"{{ params.url }}\"\n  teach: \"{{ params.nope }} {{ input.x }} {{ params.host + 1 }} {{params.list[0]}}\"\n  none: \"<{{ params.empty }}>\"\n  empty: null\n  list: [\"{{ params.host }}\", 2]\n  obj: \"{{{ params.list }}}\"\n",
  v("a", '"{{ params.x }}"'),
];
const input = { name: "Ann", n: 3, list: [3, 1, 2], no: null };
const runs = [];
console.log = console.warn = console.error = () => {};
for (const steps of flows) {
  const text = `name: t\nsteps:\n${steps}`;
  const events: any[] = [];
  const onRunEvent = (_: string, e: any) => {
    if (["step.end", "step.error", "step.skipped"].includes(e.type)) events.push([e.path, e.type, encode(e.type === "step.end" ? e.output : null)]);
  };
  const r = await runWorkflow(flowFromYaml("t", "v1", text), input, registry, { services: { onRunEvent } });
  events.sort((a, b) => (a[0] < b[0] ? -1 : 1));
  runs.push({ text, events, ...(r.status === "success" ? { ok: encode(r.output) } : { error: r.error.message }) });
}

const lines = (a: any[]) => a.map((c) => JSON.stringify(c)).join(",\n");
process.stdout.write(`{"scope": ${JSON.stringify(encode(scope))},\n"input": ${JSON.stringify(encode(input))},\n"exprs": [\n${lines(cases)}\n],\n"yaml": [\n${lines(yamls)}\n],\n"runs": [\n${lines(runs)}\n]}\n`);
process.exit(0);
