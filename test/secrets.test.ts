import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { analyze } from "../src/rules/index.js";
import { wholeSecrets } from "../src/rules/secrets.js";
import { parseWorkflow } from "../src/workflow.js";

describe("wholeSecrets", () => {
  it.each([
    ["toJSON(secrets)", "context"],
    ["tojson( secrets )", "context"],
    ["secrets", "context"],
    ["format('{0}', secrets)", "context"],
    ["secrets[matrix.secret_key]", "dynamic"],
    ["secrets[format('{0}_TOKEN', matrix.env)]", "dynamic"],
    ["secrets.*", "dynamic"],
  ])("%s -> %s", (expression, kind) => {
    expect(wholeSecrets(expression)).toBe(kind);
  });

  it.each([
    "secrets.DEPLOY_TOKEN",
    "secrets['DEPLOY_TOKEN']",
    "secrets.A || secrets.B",
    "toJSON(github)",
    "github.event.inputs.secrets",
  ])("%s is fine", (expression) => {
    expect(wholeSecrets(expression)).toBeUndefined();
  });

  it("falls back to the text when the expression cannot be parsed", () => {
    expect(wholeSecrets("toJSON(secrets) ||")).toBe("context");
    expect(wholeSecrets("secrets.TOKEN ||")).toBeUndefined();
  });
});

describe("GHA011", () => {
  const path = "secrets/.github/workflows/overprovisioned.yml";
  const wf = parseWorkflow(path, readFileSync(new URL(`./fixtures/${path}`, import.meta.url), "utf8"));

  it("reports toJSON(secrets), a bare secrets and a computed secret name, with positions", () => {
    const found = wf ? analyze(wf).filter((f) => f.ruleId === "GHA011") : [];
    expect(found.map((f) => `${String(f.line)}:${String(f.column)}`)).toEqual(["15:16", "19:22", "23:20"]);
    expect(found.every((f) => f.severity === "medium" && !f.fixable)).toBe(true);
    expect(found[0]?.message).toContain("${{ toJSON(secrets) }} hands every secret");
    expect(found[1]?.message).toContain("picks a secret by a computed name");
  });

  it("reports nothing else in the fixture", () => {
    expect(wf && analyze(wf).filter((f) => f.ruleId !== "GHA011")).toEqual([]);
  });

  it("finds the context in any key, also inside a block scalar", () => {
    const src = [
      "on: push",
      "permissions: {}",
      "jobs:",
      "  a:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - run: |",
      "          echo start",
      "          echo '${{ toJSON(secrets) }}' > all.json",
      "",
    ].join("\n");
    const found = analyze(parseWorkflow("x.yml", src) ?? fail()).filter((f) => f.ruleId === "GHA011");
    expect(found.map((f) => `${String(f.line)}:${String(f.column)}`)).toEqual(["9:17"]);
  });
});

function fail(): never {
  throw new Error("not a workflow");
}
