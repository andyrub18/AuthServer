// Claude Code's PostToolUse hook (.claude/settings.json): formats the .cs file that Edit or Write just changed,
// with `dotnet format whitespace` in folder mode. It reads .editorconfig as the solution does but doesn't load
// the projects, so it takes about 2 s instead of 10.
//
// Other files are left as they are. It reads the hook's JSON on stdin and never blocks the edit. A file that doesn't
// parse yet, in the middle of a change, is left unformatted without a word: `dotnet build` and `dotnet format` report it.
// It complains (exit 1, shown to the user, not to Claude) only when dotnet can't start.
//
//   echo '{"tool_input":{"file_path":"/abs/path/src/AuthServer.Core/AdminResult.cs"}}' | node .claude/hooks/format-edited-file.mjs

import { spawnSync } from "node:child_process";
import path from "node:path";

const root = process.env.CLAUDE_PROJECT_DIR || path.resolve(import.meta.dirname, "../..");

let input = "";
for await (const chunk of process.stdin) input += chunk;
const filePath = JSON.parse(input).tool_input?.file_path;
if (typeof filePath !== "string" || !filePath.endsWith(".cs")) process.exit(0);

const relative = path.relative(root, path.resolve(root, filePath));
const [area] = relative.split(path.sep);
if (area !== "src" && area !== "tests") process.exit(0);

const result = spawnSync("dotnet", ["format", "whitespace", root, "--folder", "--include", relative], {
  cwd: root,
  encoding: "utf8",
});
if (result.error) {
  process.stderr.write(`Format hook: dotnet could not start: ${result.error.message}\n`);
  process.exit(1);
}
