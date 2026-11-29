import { anyEvent, scenarios } from "../events.js";
import { exposures } from "../exposure.js";
import { parseExpression } from "../expr.js";
import type { Expr } from "../expr.js";
import type { Finding } from "../types.js";
import { positionIn } from "../workflow.js";
import type { Workflow } from "../workflow.js";
import { envName, scripts } from "./injection.js";

/** Triggers that fill the inputs context. */
const inputEvents = ["workflow_dispatch", "workflow_call"] as const;
type InputEvent = (typeof inputEvents)[number];

/** Input types whose values cannot carry free text. */
const closedTypes = new Set(["choice", "boolean", "number"]);

interface Definition {
  event: InputEvent;
  /** The declared type; workflow_dispatch inputs without one are strings. */
  type: string;
}

/** The declared inputs by lower-cased name (input names are case-insensitive). */
export function inputDefinitions(wf: Workflow): Map<string, Definition[]> {
  const out = new Map<string, Definition[]>();
  for (const event of inputEvents) {
    const config = wf.on[event];
    const inputs = config && typeof config === "object" ? (config as { inputs?: unknown }).inputs : undefined;
    if (!inputs || typeof inputs !== "object" || Array.isArray(inputs)) continue;
    for (const [name, def] of Object.entries(inputs as Record<string, unknown>)) {
      const declared = def && typeof def === "object" ? (def as { type?: unknown }).type : undefined;
      const type = typeof declared === "string" ? declared.toLowerCase() : "string";
      const key = name.toLowerCase();
      out.set(key, [...(out.get(key) ?? []), { event, type }]);
    }
  }
  return out;
}

/** Functions whose result is a boolean or a hash, never the text of their arguments. */
const closedFunctions = new Set([
  "contains",
  "startswith",
  "endswith",
  "hashfiles",
  "success",
  "always",
  "failure",
  "cancelled",
]);

/**
 * The context paths whose value can end up in the expression's result: a
 * comparison yields a boolean, but `a || b` yields a or b. Returns null when
 * the expression is not modelled (then every reference counts).
 */
function carried(e: Expr): string[] | null {
  switch (e.type) {
    case "literal":
    case "not":
      return [];
    case "ref":
      return [e.path];
    case "binary": {
      if (e.op !== "||" && e.op !== "&&") return [];
      const left = carried(e.left);
      const right = carried(e.right);
      return left && right ? [...left, ...right] : null;
    }
    case "call": {
      if (closedFunctions.has(e.name)) return [];
      const out: string[] = [];
      for (const arg of e.args) {
        const c = carried(arg);
        if (!c) return null;
        out.push(...c);
      }
      return out;
    }
    default:
      return null;
  }
}

const inputRefRE = /\b(?:github\s*\.\s*event\s*\.\s*)?inputs\s*\.\s*([A-Za-z_][\w-]*)/gi;
const expressionRE = /\$\{\{\s*(.*?)\s*\}\}/g;

export interface InputInjection {
  /** The full `${{ ... }}` text. */
  text: string;
  /** The input reference as written, e.g. inputs.target or github.event.inputs.target. */
  context: string;
  /** Why the value is free text: its declared type, or "undeclared". */
  type: string;
  /** The triggers that set it with that type. */
  events: InputEvent[];
}

/**
 * Finds workflow_dispatch / workflow_call inputs that can hold free text and
 * are interpolated into a script. Inputs of type choice, boolean or number are
 * left out. With `javascript`, `toJSON(...)` is safe: it yields a string literal.
 */
export function findInputInjections(wf: Workflow, script: string, javascript = false): InputInjection[] {
  const triggers = inputEvents.filter((e) => wf.triggers.includes(e));
  if (wf.kind !== "workflow" || triggers.length === 0) return [];
  const defs = inputDefinitions(wf);
  const found: InputInjection[] = [];
  for (const m of script.matchAll(expressionRE)) {
    const expression = m[1] ?? "";
    const parsed = parseExpression(expression);
    if (javascript && parsed?.type === "call" && parsed.name === "tojson") continue;
    const paths = parsed ? carried(parsed) : null;
    for (const ref of expression.matchAll(inputRefRE)) {
      const name = (ref[1] ?? "").toLowerCase();
      if (paths && !paths.some((p) => p === `inputs.${name}` || p === `github.event.inputs.${name}`))
        continue;
      const own = defs.get(name);
      let hit: Pick<InputInjection, "type" | "events"> | undefined;
      if (!own) {
        hit = { type: "undeclared", events: triggers };
      } else {
        const open = own.filter((d) => !closedTypes.has(d.type));
        const first = open[0];
        if (first) hit = { type: first.type, events: open.map((d) => d.event) };
      }
      if (!hit) continue;
      found.push({ text: m[0], context: ref[0].replace(/\s+/g, ""), ...hit });
      break; // one finding per expression; the fix moves the whole expression.
    }
  }
  return found;
}

function describe(inj: InputInjection): string {
  const events = inj.events.join(" / ");
  const kind =
    inj.type === "undeclared"
      ? `not declared as an input of ${events}, so treated as free text`
      : `a ${inj.type} input of ${events}`;
  const who = inj.events.includes("workflow_dispatch")
    ? "only someone with write access can run the workflow and choose it"
    : "the calling workflow chooses it, possibly from values it got elsewhere";
  return `${inj.context} (${kind}) is interpolated into a script; ${who}, but a value with quotes or shell syntax changes what the script runs`;
}

/** GHA012: free-text inputs of workflow_dispatch / workflow_call interpolated into scripts. */
export function checkInputs(wf: Workflow): Finding[] {
  const findings: Finding[] = [];
  const events = scenarios(wf).filter((e) => e === "workflow_dispatch" || e === anyEvent);
  for (const job of wf.jobs) {
    job.steps.forEach((step, index) => {
      for (const { text, node, fixable } of scripts(step)) {
        const injections = findInputInjections(wf, text, !fixable);
        if (injections.length === 0 || exposures(wf, job, index, events).length === 0) continue;
        const seen = new Map<string, number>();
        for (const inj of injections) {
          const n = seen.get(inj.text) ?? 0;
          seen.set(inj.text, n + 1);
          const name = envName(inj.context);
          findings.push({
            ruleId: "GHA012",
            severity: "low",
            file: wf.file,
            ...positionIn(wf, node, inj.text, n),
            message: describe(inj),
            help: fixable
              ? `Pass it through an environment variable: env: { ${name}: ${inj.text} } and use "$${name}" in the script, or declare it as type: choice.`
              : `Pass it through env: { ${name}: ${inj.text} } and read process.env.${name}, or embed it with toJSON().`,
            fixable,
          });
        }
      }
    });
  }
  return findings;
}
