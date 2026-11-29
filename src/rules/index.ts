import type { Finding, Rule } from "../types.js";
import { severityRank } from "../types.js";
import type { Context } from "../exposure.js";
import type { Workflow } from "../workflow.js";
import { checkAgents } from "./agents.js";
import { checkHygiene } from "./hygiene.js";
import { checkInjection } from "./injection.js";
import { checkInputs } from "./inputs.js";
import { checkPermissions } from "./permissions.js";
import { checkPinning } from "./pinning.js";
import { checkPwnRequest } from "./pwn-request.js";
import { checkSecrets } from "./secrets.js";

export const rules: Rule[] = [
  {
    id: "GHA000",
    severity: "low",
    title: "Unparsable file",
    description: "The file is not valid YAML, so it was skipped; the other files are still checked.",
  },
  {
    id: "GHA001",
    severity: "high",
    title: "Script injection",
    description: "Untrusted input such as an issue title is interpolated into run: or github-script.",
  },
  {
    id: "GHA002",
    severity: "high",
    title: "Pwn request",
    description:
      "pull_request_target, workflow_run or issue_comment checks out and runs pull request code with secrets.",
  },
  {
    id: "GHA003",
    severity: "medium",
    title: "Missing permissions",
    description: "No permissions block, so jobs get the repository's default token permissions.",
  },
  {
    id: "GHA004",
    severity: "high",
    title: "write-all permissions",
    description: "The token can write to everything the repository allows.",
  },
  {
    id: "GHA005",
    severity: "medium",
    title: "Unpinned action",
    description: "Actions or images referenced by a mutable tag instead of a commit SHA or digest.",
  },
  {
    id: "GHA006",
    severity: "low",
    title: "Persisted checkout credentials",
    description: "actions/checkout leaves the token in .git/config for later steps.",
  },
  {
    id: "GHA007",
    severity: "high",
    title: "Insecure commands",
    description: "ACTIONS_ALLOW_UNSECURE_COMMANDS re-enables deprecated, injectable workflow commands.",
  },
  {
    id: "GHA008",
    severity: "medium",
    title: "Self-hosted runner on pull requests",
    description: "Untrusted pull request code runs on a persistent self-hosted runner.",
  },
  {
    id: "GHA009",
    severity: "low",
    title: "secrets: inherit",
    description: "Every secret is passed to a reusable workflow.",
  },
  {
    id: "GHA010",
    severity: "high",
    title: "AI agent open to outsiders",
    description:
      "An AI agent action (claude-code-action, codex-action) accepts users without write access on events outsiders trigger.",
  },
  {
    id: "GHA011",
    severity: "medium",
    title: "Overprovisioned secrets",
    description:
      "toJSON(secrets), a bare secrets or secrets[<computed name>] hands every secret to one step or input.",
  },
  {
    id: "GHA012",
    severity: "low",
    title: "Free-text input in a script",
    description:
      "A workflow_dispatch / workflow_call input that is not a choice, boolean or number is interpolated into run: or github-script.",
  },
];

const checks: ((wf: Workflow, ctx: Context) => Finding[])[] = [
  checkInjection,
  checkPwnRequest,
  checkPermissions,
  checkPinning,
  checkHygiene,
  checkAgents,
  checkSecrets,
  checkInputs,
];

/** Drops repeats of the same problem on the same line, keeping the first (leftmost) one. */
function dedupe(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  return findings.filter((f) => {
    const key = [f.ruleId, f.file, String(f.line), f.message].join("\0");
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/**
 * Runs every rule and sorts findings by severity, then position. `ctx.workflows`
 * holds the other workflows of the repository, for rules that follow
 * workflow_run back to its upstream workflow.
 */
export function analyze(wf: Workflow, ctx: Context = { workflows: [wf] }): Finding[] {
  return dedupe(checks.flatMap((check) => check(wf, ctx))).sort(
    (a, b) =>
      severityRank[b.severity] - severityRank[a.severity] ||
      a.line - b.line ||
      (a.column ?? 0) - (b.column ?? 0),
  );
}
