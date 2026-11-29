import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { fix } from "../src/fix.js";
import { analyze } from "../src/rules/index.js";
import { findInputInjections, inputDefinitions } from "../src/rules/inputs.js";
import { parseWorkflow } from "../src/workflow.js";

function load(path: string, source?: string) {
  const text = source ?? readFileSync(new URL(`./fixtures/${path}`, import.meta.url), "utf8");
  const wf = parseWorkflow(path, text);
  if (!wf) throw new Error(`${path} is not a workflow`);
  return wf;
}

const gha012 = (path: string, source?: string) =>
  analyze(load(path, source))
    .filter((f) => f.ruleId === "GHA012")
    .map((f) => `${String(f.line)}:${String(f.column)}${f.fixable ? " fixable" : ""}`);

describe("inputDefinitions", () => {
  it("reads the types of workflow_dispatch and workflow_call inputs, defaulting to string", () => {
    const defs = inputDefinitions(load("inputs/.github/workflows/dispatch.yml"));
    expect(Object.fromEntries([...defs].map(([k, v]) => [k, v.map((d) => d.type)]))).toEqual({
      target: ["string"],
      note: ["string"],
      env: ["choice"],
      dry_run: ["boolean"],
      count: ["number"],
    });
  });
});

describe("findInputInjections", () => {
  const wf = load("inputs/.github/workflows/dispatch.yml");
  const contexts = (script: string, js = false) => findInputInjections(wf, script, js).map((i) => i.context);

  it("finds free-text inputs, also behind || defaults and in format()", () => {
    expect(
      contexts(
        "echo ${{ inputs.target }} ${{ github.event.inputs.note || 'x' }} ${{ format('{0}!', inputs.Target) }}",
      ),
    ).toEqual(["inputs.target", "github.event.inputs.note", "inputs.Target"]);
  });

  it("skips choice, boolean and number inputs and expressions that yield a boolean", () => {
    expect(
      contexts(
        "${{ inputs.env }} ${{ inputs.dry_run }} ${{ inputs.count }} ${{ inputs.target == 'x' }} ${{ contains(inputs.note, 'a') }} ${{ !inputs.note }}",
      ),
    ).toEqual([]);
  });

  it("treats undeclared inputs as free text", () => {
    expect(findInputInjections(wf, "${{ inputs.typo }}")[0]?.type).toBe("undeclared");
  });

  it("accepts toJSON() only in JavaScript", () => {
    expect(contexts("${{ toJSON(inputs.note) }}", true)).toEqual([]);
    expect(contexts("${{ toJSON(inputs.note) }}")).toEqual(["inputs.note"]);
  });

  it("ignores workflows that no trigger gives inputs to", () => {
    expect(findInputInjections(load("inputs/.github/workflows/push.yml"), "${{ inputs.target }}")).toEqual(
      [],
    );
  });
});

describe("GHA012", () => {
  it("dispatch.yml: string inputs in run: (fixable) and github-script", () => {
    expect(gha012("inputs/.github/workflows/dispatch.yml")).toEqual([
      "24:32 fixable",
      "25:17 fixable",
      "38:26",
    ]);
  });

  it("reusable.yml: string and undeclared inputs of workflow_call", () => {
    const found = analyze(load("inputs/.github/workflows/reusable.yml")).filter((f) => f.ruleId === "GHA012");
    expect(found.map((f) => `${String(f.line)}:${String(f.column)}`)).toEqual(["16:27", "16:75"]);
    expect(found.every((f) => f.severity === "low")).toBe(true);
    expect(found[0]?.message).toContain("(a string input of workflow_call)");
    expect(found[1]?.message).toContain("not declared as an input of workflow_call");
  });

  it("push.yml: nothing, as inputs is empty", () => {
    expect(gha012("inputs/.github/workflows/push.yml")).toEqual([]);
  });

  it("does not report steps that never run", () => {
    const src = [
      "on: workflow_dispatch",
      "permissions: {}",
      "jobs:",
      "  a:",
      "    if: false",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - run: echo ${{ inputs.name }}",
      "",
    ].join("\n");
    expect(gha012("x.yml", src)).toEqual([]);
  });
});

describe("fix GHA012", () => {
  it("moves free-text inputs to env like GHA001 and leaves the others", () => {
    const result = fix(load("inputs/.github/workflows/dispatch.yml"));
    const out = result.source ?? "";
    expect(out).toContain('./deploy.sh --target "${INPUTS_TARGET}"');
    expect(out).toContain('echo "${INPUTS_NOTE}"');
    expect(out).toContain("INPUTS_TARGET: ${{ inputs.target }}");
    expect(out).toContain("INPUTS_NOTE: ${{ github.event.inputs.note || 'none' }}");
    expect(out).toContain("./deploy.sh --env ${{ inputs.env }} --count ${{ inputs.count }}");
    expect(result.fixed).toEqual([
      "GHA012 inputs/.github/workflows/dispatch.yml:23 inputs.target -> $INPUTS_TARGET",
      "GHA012 inputs/.github/workflows/dispatch.yml:23 github.event.inputs.note -> $INPUTS_NOTE",
    ]);
    // Only github-script remains, and a second run changes nothing.
    expect(gha012("dispatch.yml", out)).toEqual(["41:26"]);
    expect(fix(load("dispatch.yml", out)).source).toBeNull();
  });

  it("fixes GHA001 and GHA012 in the same step without clashing names", () => {
    const src = [
      "on: [issues, workflow_dispatch]",
      "permissions: {}",
      "jobs:",
      "  a:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      '      - run: echo "${{ github.event.issue.title }}" ${{ inputs.title }}',
      "",
    ].join("\n");
    const result = fix(load("x.yml", src));
    expect(result.source).toContain('run: echo "${ISSUE_TITLE}" "${INPUTS_TITLE}"');
    expect(result.fixed.map((l) => l.split(" ")[0])).toEqual(["GHA001", "GHA012"]);
  });
});
