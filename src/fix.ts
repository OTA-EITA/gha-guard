import { isMap, isScalar, YAMLMap } from "yaml";
import { envName, findInjections } from "./rules/injection.js";
import { findInputInjections } from "./rules/inputs.js";
import type { Step, Workflow } from "./workflow.js";

export interface FixResult {
  /** The rewritten file, or null when nothing changed. */
  source: string | null;
  fixed: string[];
}

function shellOf(step: Step, wf: Workflow): string {
  if (step.shell) return step.shell;
  const defaults = wf.doc.getIn(["defaults", "run", "shell"]);
  return typeof defaults === "string" ? defaults : "bash";
}

/** How a shell reads an environment variable. */
function reference(shell: string, name: string): string {
  if (/^(pwsh|powershell)/.test(shell)) return `$env:${name}`;
  if (shell === "cmd") return `%${name}%`;
  return `\${${name}}`;
}

function fixInjections(wf: Workflow): string[] {
  const fixed: string[] = [];
  for (const job of wf.jobs) {
    for (const step of job.steps) {
      if (step.run === undefined) continue;
      // Untrusted contexts (GHA001) and free-text inputs (GHA012) move to env the same way.
      const injections = [
        ...findInjections(step.run).map((inj) => ({ ...inj, ruleId: "GHA001" })),
        ...findInputInjections(wf, step.run).map((inj) => ({ ...inj, ruleId: "GHA012" })),
      ];
      if (injections.length === 0) continue;
      const runNode = step.node.get("run", true);
      if (!isScalar(runNode)) continue;

      const existing: unknown = step.node.get("env", true);
      let env: YAMLMap;
      if (isMap(existing)) {
        env = existing;
      } else {
        env = new YAMLMap();
        step.node.set("env", env);
      }
      const shell = shellOf(step, wf);
      let script = step.run;
      for (const inj of injections) {
        let name = envName(inj.context);
        // Reuse a variable that already holds this expression; avoid clobbering others.
        for (let n = 2; env.has(name) && String(env.get(name)) !== inj.text; n++) {
          name = `${envName(inj.context)}_${String(n)}`;
        }
        env.set(name, inj.text);
        const ref = reference(shell, name);
        const result = ref.startsWith("${")
          ? replaceQuoted(script, inj.text, ref)
          : { script: script.split(inj.text).join(ref), interpreter: null, note: null };
        script = result.script;
        let note = "";
        if (result.interpreter) {
          note = ` (the value is still expanded inside ${result.interpreter} code; read it from the environment there, e.g. os.environ / process.env)`;
        } else if (result.note) {
          note = ` (it sits in ${result.note})`;
        }
        fixed.push(`${inj.ruleId} ${wf.file}:${String(step.line)} ${inj.context} -> $${name}${note}`);
      }
      runNode.value = script;
    }
  }
  return fixed;
}

/** Interpreters whose inline code (-c / -e) is a second language inside the shell string. */
const inlineInterpreter =
  /\b(python3?|node|deno|bun|ruby|perl|php|pwsh|bash|sh|zsh)\b[^\n]*?\s(?:-c|-e|--eval|-Command|-r)\s+["']?[^\n]*$/;

/**
 * Replaces every occurrence of `text` with a POSIX shell variable reference, quoting it for
 * the quote context it appears in: bare text gets "${X}", text inside double quotes stays
 * ${X} (adding quotes there would close the string), and text inside single quotes becomes
 * '"${X}"' so the variable is expanded at all.
 */
function replaceQuoted(
  script: string,
  text: string,
  ref: string,
): { script: string; interpreter: string | null; note: string | null } {
  let out = "";
  let state: "none" | "single" | "double" = "none";
  let interpreter: string | null = null;
  let lineStart = 0;
  // Where the open quote began: inline code (python -c "...") often spans several lines.
  let quoteLineStart = 0;
  let quoteAt = 0;
  let heredoc: { delimiter: string; quoted: boolean } | null = null;
  const notes: string[] = [];
  for (let i = 0; i < script.length;) {
    if (script.startsWith(text, i)) {
      if (state === "none") out += `"${ref}"`;
      else if (state === "double") out += ref;
      else out += `'"${ref}"'`;
      if (state !== "none") {
        const m = inlineInterpreter.exec(script.slice(quoteLineStart, quoteAt + 1));
        if (m) interpreter ??= m[1] ?? null;
      }
      i += text.length;
      continue;
    }
    const c = script[i] ?? "";
    if (c === "\n") {
      lineStart = i + 1;
      // The body of a heredoc started on the previous line: quotes there are plain text.
      if (heredoc) {
        const end = bodyEnd(script, i + 1, heredoc.delimiter);
        out += c + replaceInBody(script.slice(i + 1, end), text, ref, heredoc.quoted, notes);
        i = end;
        heredoc = null;
        continue;
      }
    }
    if (state === "none" && c === "#" && /(^|\s)$/.test(script.slice(lineStart, i))) {
      const end = script.indexOf("\n", i);
      const stop = end < 0 ? script.length : end;
      out += script.slice(i, stop);
      i = stop;
      continue;
    }
    if (state === "none" && script.startsWith("<<", i)) {
      const m = /^<<-?\s*(['"]?)([A-Za-z_][\w-]*)\1/.exec(script.slice(i));
      if (m) heredoc = { delimiter: m[2] ?? "", quoted: m[1] !== "" };
    }
    if (c === "\\" && state !== "single") {
      out += script.slice(i, i + 2);
      i += 2;
      continue;
    }
    if ((c === "'" && state !== "double") || (c === '"' && state !== "single")) {
      if (state === "none") {
        quoteLineStart = lineStart;
        quoteAt = i;
        state = c === "'" ? "single" : "double";
      } else {
        state = "none";
      }
    }
    out += c;
    i++;
  }
  return { script: out, interpreter, note: notes[0] ?? null };
}

/** Index just past the heredoc body: the line that holds only the delimiter, or the end. */
function bodyEnd(script: string, from: number, delimiter: string): number {
  const re = new RegExp(`^[\\t ]*${delimiter}[\\t ]*$`, "m");
  const m = re.exec(script.slice(from));
  return m ? from + m.index : script.length;
}

/**
 * Inside an unquoted heredoc the shell expands ${X} and quotes are literal, so the reference
 * goes in bare. A quoted heredoc (<<'EOF') expands nothing; the reference is still the safest
 * rewrite, but the value would no longer appear, so say so.
 */
function replaceInBody(body: string, text: string, ref: string, quoted: boolean, notes: string[]): string {
  if (!body.includes(text)) return body;
  if (quoted)
    notes.push(
      "a quoted heredoc, where it is not expanded; unquote the delimiter or pass the value another way",
    );
  return body.split(text).join(ref);
}

function fixPermissions(wf: Workflow): string[] {
  const root = wf.doc.contents;
  if (wf.kind !== "workflow" || wf.hasPermissions || !isMap(root)) return [];
  if (wf.jobs.every((j) => j.hasPermissions || j.uses !== undefined)) return [];
  const pair = wf.doc.createPair("permissions", { contents: "read" });
  const onIndex = root.items.findIndex(
    (p) => isScalar(p.key) && (p.key.value === "on" || p.key.value === true),
  );
  root.items.splice(onIndex >= 0 ? onIndex + 1 : root.items.length, 0, pair);
  return [`GHA003 ${wf.file}: added permissions: { contents: read }; grant more per job if a job needs it`];
}

/** Applies every automatic fix to a parsed workflow. */
export function fix(wf: Workflow): FixResult {
  const fixed = [...fixInjections(wf), ...fixPermissions(wf)];
  if (fixed.length === 0) return { source: null, fixed };
  return { source: wf.doc.toString({ lineWidth: 0, flowCollectionPadding: false }), fixed };
}
