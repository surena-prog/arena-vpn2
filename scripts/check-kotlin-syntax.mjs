#!/usr/bin/env node
/**
 * Kotlin syntax gate — no JVM, no Android SDK, no network.
 *
 * Parses every `.kt` file under the given roots with tree-sitter-kotlin (WASM)
 * and fails if any file contains a parse error. This exists because the rest of
 * the local gates are string/regex based: `verify-contracts.py` reads Kotlin
 * sources with regular expressions, and `sync-kotlin-inventory.py` only checks
 * file *names*. Neither one notices a missing brace, a truncated string or a
 * botched refactor — they keep passing on code that no compiler would accept.
 *
 * Dependencies (only needed to run this gate, never to build the app):
 *     npm install --no-save web-tree-sitter @tree-sitter-grammars/tree-sitter-kotlin
 *
 * Usage:
 *     node scripts/check-kotlin-syntax.mjs [root ...]
 *     node scripts/check-kotlin-syntax.mjs --verbose app/src
 *
 * Exit status: 0 when every file parses, 1 on any syntax error, 2 on usage or
 * a missing dependency.
 */
import { readdirSync, statSync, readFileSync } from "node:fs";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "..");

async function loadParser() {
  const candidates = [
    join(repoRoot, "node_modules"),
    "/tmp/ktsyn/node_modules",
    join(here, "..", "node_modules"),
  ];
  let base = null;
  let mainFile = null;
  for (const dir of candidates) {
    for (const name of ["web-tree-sitter.js", "tree-sitter.js"]) {
      try {
        await import(pathToFileURL(join(dir, "web-tree-sitter", name)).href);
        base = dir;
        mainFile = name;
        break;
      } catch {
        /* try next file / dir */
      }
    }
    if (base) break;
  }
  if (!base) {
    console.error(
      "check-kotlin-syntax: web-tree-sitter not found.\n" +
        "Install with:  npm install --no-save web-tree-sitter @tree-sitter-grammars/tree-sitter-kotlin"
    );
    process.exit(2);
  }
  const { Parser, Language } = await import(
    pathToFileURL(join(base, "web-tree-sitter", mainFile)).href
  );
  await Parser.init({
    locateFile: () =>
      join(
        base,
        "web-tree-sitter",
        mainFile === "tree-sitter.js" ? "tree-sitter.wasm" : "web-tree-sitter.wasm"
      ),
  });
  // Prefer the maintained grammar (@tree-sitter-grammars/tree-sitter-kotlin):
  // the older tree-sitter-kotlin 0.3.x bundled by tree-sitter-wasms rejects
  // valid code — notably `when { cond -> if (...) ... }` — and would report
  // every bilingual `when` branch in this codebase as a syntax error.
  const grammarCandidates = [
    join(base, "@tree-sitter-grammars", "tree-sitter-kotlin", "tree-sitter-kotlin.wasm"),
    join(base, "tree-sitter-wasms", "out", "tree-sitter-kotlin.wasm"),
    "/tmp/ktgram/package/tree-sitter-kotlin.wasm",
  ];
  let wasmPath = null;
  for (const candidate of grammarCandidates) {
    try {
      statSync(candidate);
      wasmPath = candidate;
      break;
    } catch {
      /* try next */
    }
  }
  if (!wasmPath) {
    console.error(
      "check-kotlin-syntax: tree-sitter-kotlin.wasm not found.\n" +
        "Install with:  npm install --no-save @tree-sitter-grammars/tree-sitter-kotlin"
    );
    process.exit(2);
  }
  const language = await Language.load(wasmPath);
  const parser = new Parser();
  parser.setLanguage(language);
  return parser;
}

function collectKtFiles(root, out) {
  let st;
  try {
    st = statSync(root);
  } catch {
    return;
  }
  if (st.isFile()) {
    if (root.endsWith(".kt")) out.push(root);
    return;
  }
  for (const entry of readdirSync(root)) {
    if (entry === "node_modules" || entry === ".git" || entry === "build") continue;
    collectKtFiles(join(root, entry), out);
  }
}

function firstError(node) {
  // Depth-first: report the innermost ERROR/MISSING node, which is the one a
  // human needs, not the file-wide ancestor the parser wraps around it.
  if (node.type === "ERROR" || node.isMissing) return node;
  for (let i = 0; i < node.childCount; i++) {
    const child = node.child(i);
    if (!child) continue;
    const found = firstError(child);
    if (found) return found;
  }
  return null;
}

const args = process.argv.slice(2);
const verbose = args.includes("--verbose");
const roots = args.filter((a) => !a.startsWith("--"));
const searchRoots = roots.length ? roots : ["app/src"];

const parser = await loadParser();
const files = [];
for (const r of searchRoots) collectKtFiles(resolve(repoRoot, r), files);
files.sort();

if (files.length === 0) {
  console.error(`check-kotlin-syntax: no .kt files found under ${searchRoots.join(", ")}`);
  process.exit(2);
}

let failed = 0;
for (const file of files) {
  const source = readFileSync(file, "utf8");
  const tree = parser.parse(source);
  const err = tree.rootNode.hasError ? firstError(tree.rootNode) : null;
  const rel = file.startsWith(repoRoot) ? file.slice(repoRoot.length + 1) : file;
  if (err) {
    failed++;
    const { startPosition } = err;
    console.error(
      `FAIL ${rel}:${startPosition.row + 1}:${startPosition.column + 1}: ` +
        `unexpected ${JSON.stringify(err.text.slice(0, 60))}`
    );
  } else if (verbose) {
    console.log(`ok   ${rel}`);
  }
  tree.delete?.();
}

if (failed) {
  console.error(`\ncheck-kotlin-syntax: ${failed}/${files.length} file(s) failed to parse`);
  process.exit(1);
}
console.log(`check-kotlin-syntax: ${files.length} file(s) parsed clean`);
