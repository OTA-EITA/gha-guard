import { readdir, stat } from "node:fs/promises";
import path from "node:path";

// Test fixtures often contain deliberately insecure workflows.
const skipDirs = new Set(["node_modules", ".git", "dist", "vendor", "testdata", "fixtures"]);

const isYaml = (name: string) => /\.ya?ml$/.test(name);
const isAction = (name: string) => name === "action.yml" || name === "action.yaml";

/**
 * Finds workflow files (.github/workflows/*.yml|yaml) and action metadata
 * (action.yml|yaml) anywhere below root, so a directory holding several
 * repositories (or a monorepo) is searched as a whole. Workflows come first,
 * then actions, each in path order. A file path is returned as is.
 */
export async function findFiles(root: string): Promise<string[]> {
  const info = await stat(root);
  if (info.isFile()) return [root];
  const workflows: string[] = [];
  const actions: string[] = [];
  const walk = async (dir: string): Promise<void> => {
    const entries = (await readdir(dir, { withFileTypes: true })).sort((a, b) =>
      a.name.localeCompare(b.name),
    );
    // GitHub reads only the files directly inside .github/workflows.
    const abs = path.resolve(dir);
    const inWorkflows = path.basename(abs) === "workflows" && path.basename(path.dirname(abs)) === ".github";
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!skipDirs.has(entry.name)) await walk(full);
      } else if (inWorkflows && isYaml(entry.name)) {
        workflows.push(full);
      } else if (isAction(entry.name)) {
        actions.push(full);
      }
    }
  };
  await walk(root);
  return [...workflows, ...actions];
}
