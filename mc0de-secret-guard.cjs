#!/usr/bin/env node
"use strict";

/**
 * mC0de Secret Guard v1.0.0
 * Local secret and credential exposure scanner.
 * Zero runtime dependencies. Read-only. Offline. Never prints secret values.
 */

const fs = require("fs");
const path = require("path");
const os = require("os");
const readline = require("readline");
const { performance } = require("perf_hooks");
const crypto = require("crypto");

const VERSION = "1.0.4";
const PRODUCT = "mC0de Secret Guard";
const HOMEPAGE = "https://mc0de.com/";
const JSON_SCHEMA = "mc0de-secret-guard-report/v1";
const RULE_REGISTRY_VERSION = "1.0.4";

const DEFAULTS = {
  maxFiles: 50000,
  maxDirs: 20000,
  maxDepth: 30,
  maxEntries: 100000,
  maxFileRead: 2 * 1024 * 1024,
  maxTotalRead: 100 * 1024 * 1024,
  timeoutSec: 120,
  failOn: "medium",
  maxFindings: 10000,
};

const SEVERITY_RANK = { HIGH: 4, MEDIUM: 3, LOW: 2, INFO: 1 };
const FAIL_ON_RANK = { high: 4, medium: 3, low: 2, none: 0 };

const ANSI = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  green: "\x1b[32m",
  yellow: "\x1b[33m",
  red: "\x1b[31m",
  cyan: "\x1b[36m",
};

function colorEnabled(flags) {
  if (flags && flags.noColor) return false;
  if (process.env.NO_COLOR) return false;
  if (flags && flags.json) return false;
  return !!(process.stdout.isTTY && process.env.TERM !== "dumb");
}

function colorize(text, code, enabled = true) {
  return enabled ? `${code}${text}${ANSI.reset}` : text;
}

// One String.raw template; backtick via interpolation.
const ASCII_BANNER = String.raw`
  __  __  ____ ___      _
 |  \/  |/ ___/ _ \  __| | ___
 | |\/| | |  | | | |/ _${"`"} |/ _ \
 | |  | | |__| |_| | (_| |  __/
 |_|  |_|\____\___/ \__,_|\___|
`;

function printBanner(useColor = true) {
  console.log(colorize(ASCII_BANNER, ANSI.green + ANSI.bold, useColor));
  console.log(
    colorize(`${PRODUCT} v${VERSION}`, ANSI.bold, useColor) +
      colorize(" | Local secret & credential exposure scanner", ANSI.dim, useColor)
  );
  console.log(colorize(HOMEPAGE, ANSI.cyan, useColor));
  console.log("");
}

function stripControlChars(s) {
  return String(s ?? "").replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "");
}

function redactAbsolutePaths(text, projectRoot) {
  let s = stripControlChars(String(text ?? ""));
  const home = os.homedir();
  if (home && home.length > 1) {
    const esc = home.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    s = s.replace(new RegExp(esc, "gi"), "~");
  }
  if (projectRoot) {
    const root = path.resolve(projectRoot);
    if (root.length > 1) {
      const esc = root.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      s = s.replace(new RegExp(esc, "gi"), "<project>");
    }
  }
  s = s.replace(/(^|[\s"'(=])(\/(?:home|Users|tmp|var|private)\/[^\s"')]+)/gi, "$1<path>");
  s = s.replace(/(^|[\s"'(=])([A-Za-z]:\\[^\s"')]+)/g, "$1<path>");
  return s;
}

function sanitizeCliMessage(message, projectRoot) {
  return redactAbsolutePaths(message, projectRoot);
}

function relativeDisplayPath(absPath, projectRoot) {
  if (!absPath) return "";
  const root = path.resolve(projectRoot);
  const resolved = path.resolve(absPath);
  if (resolved === root) return ".";
  if (resolved.startsWith(root + path.sep)) {
    return resolved.slice(root.length + 1).split(path.sep).join("/");
  }
  return "<outside-project>";
}

function isPathInside(parent, child) {
  const p = path.resolve(parent);
  const c = path.resolve(child);
  if (process.platform === "win32") {
    return c.toLowerCase() === p.toLowerCase() || c.toLowerCase().startsWith(p.toLowerCase() + path.sep);
  }
  return c === p || c.startsWith(p + path.sep);
}

function requireInt(name, value, { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new Error(`Invalid integer for ${name}: ${sanitizeCliMessage(String(value))}`);
  }
  return value;
}

function formatBytes(n) {
  const v = Number(n) || 0;
  if (v < 1024) return `${v} B`;
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KiB`;
  if (v < 1024 * 1024 * 1024) return `${(v / (1024 * 1024)).toFixed(1)} MiB`;
  return `${(v / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

function escapeHtml(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function escapeJsonForScript(obj) {
  return JSON.stringify(obj)
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}

function csvProtect(value) {
  let s = String(value ?? "");
  if (/^[\s\u0000-\u001F]*[=+\-@]/.test(s)) s = "'" + s;
  if (/[",\r\n]/.test(s)) s = '"' + s.replace(/"/g, '""') + '"';
  return s;
}

function opaqueFileId(relPath) {
  return crypto.createHash("sha256").update(String(relPath || "")).digest("hex").slice(0, 12);
}

function isPlaceholderValue(val) {
  const v = String(val || "");
  if (!v) return true;
  if (/^(null|undefined|true|false|none|nil)$/i.test(v)) return true;
  if (/^(changeme|change.?me|placeholder|example|sample|dummy|todo|fixme|your[_-]?|xxx+|<.*>|\$\{|process\.env|os\.environ|ENV\[)/i.test(v)) return true;
  if (/^\$[A-Z_][A-Z0-9_]*$/.test(v)) return true;
  if (/^\*+$/.test(v) || /^\.+$/.test(v)) return true;
  return false;
}

function isUuidOrHashOrPublicNoise(val) {
  const v = String(val || "");
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(v)) return true;
  if (/^[0-9a-f]{32}$/i.test(v) || /^[0-9a-f]{40}$/i.test(v) || /^[0-9a-f]{64}$/i.test(v)) return true;
  if (/^pk_(?:live|test)_/i.test(v)) return true;
  return false;
}


/** Credential-ish key: keyword as a _/- bounded segment (or compound), excluding config suffixes. */
function keyHasCredentialKeyword(keyName) {
  const key = String(keyName || "");
  if (!key) return false;
  // R1: identifiers / *_id keys are not secret assignments
  if (/(?:^|_)(?:access_key_id|key_id|id)$/i.test(key)) return false;
  if (/_(url|uri|path|host|endpoint|count|length|min|max|size|timeout|ttl|port)$/i.test(key)) return false;
  const segs = key.toLowerCase().split(/[_-]+/).filter(Boolean);
  if (!segs.length) return false;
  const single = new Set(["password", "passwd", "pwd", "passphrase", "secret", "token"]);
  for (let i = 0; i < segs.length; i++) {
    if (single.has(segs[i])) return true;
    if (i + 1 < segs.length) {
      const a = segs[i];
      const b = segs[i + 1];
      if (a === "api" && b === "key") return true;
      if (a === "access" && b === "key") return true;
      if (a === "auth" && b === "token") return true;
      if (a === "client" && b === "secret") return true;
      if (a === "private" && b === "key") return true;
      if (a === "secret" && b === "key") return true;
    }
  }
  return false;
}

/** Plain lowercase words joined only by _ or - (no digits, mixed case, or symbols). */
function isPlainLowercaseWordsValue(val) {
  return /^[a-z]+(?:[_-][a-z]+)*$/.test(String(val ?? "").trim());
}

function isAwsAccessKeyIdValue(val) {
  return /^(?:AKIA|ASIA)[0-9A-Z]{16}$/.test(String(val ?? "").trim());
}

function isSuppressedAssignmentValue(val) {
  const v = String(val ?? "").trim();
  if (!v) return true;
  if (v.length < 8) return true;
  if (isPlaceholderValue(v) || isUuidOrHashOrPublicNoise(v)) return true;
  if (/^https?:\/\//i.test(v)) return true;
  // R1: AWS access key identifiers are not secret values for CTX
  if (isAwsAccessKeyIdValue(v)) return true;
  // R3: dictionary-like lowercase snake/kebab words are not secrets
  if (isPlainLowercaseWordsValue(v)) {
    // Keep short configuration labels quiet while retaining long passphrases.
    return v.length < 16 || v.split(/[_-]/).length < 4;
  }
  return false;
}


function pathLooksUnsafe(relPath) {
  const base = path.basename(String(relPath || ""));
  if (/[\u0000-\u001F\u007F]/.test(base)) return true;
  if (/\b(AKIA|ASIA)[0-9A-Z]{16}\b/.test(base)) return true;
  if (/\b(?:gh[pousr]_|github_pat_|glpat-|xox[baprs]-|sk_live_|sk_test_|rk_live_|rk_test_|npm_|AIza)/.test(base)) return true;
  return false;
}

function safePathLabel(relPath) {
  if (!relPath) return null;
  const posix = String(relPath).split(path.sep).join("/");
  const cleaned = stripControlChars(posix);
  if (cleaned.split("/").some(pathLooksUnsafe) || cleaned !== posix) {
    return { path: null, fileId: opaqueFileId(posix), pathRedacted: true };
  }
  return { path: cleaned, fileId: opaqueFileId(posix), pathRedacted: false };
}



/* ---------------- Sensitive path helpers ---------------- */

const SENSITIVE_BASENAMES = new Set([
  ".env",
  ".env.local",
  ".env.development",
  ".env.production",
  ".env.staging",
  "id_rsa",
  "id_dsa",
  "id_ecdsa",
  "id_ed25519",
  "private.key",
  "private-key.pem",
  "server.key",
  "credentials.json",
  "service-account.json",
  ".npmrc",
  ".pypirc",
  "secrets.json",
  "secret.json",
]);

function isSensitiveBasename(name) {
  const base = path.basename(String(name || "")).toLowerCase();
  if (SENSITIVE_BASENAMES.has(base)) return true;
  if (base.endsWith(".pem") || base.endsWith(".p12") || base.endsWith(".pfx") || base.endsWith(".key")) return true;
  if (base.startsWith(".env.") && !/\.example$|\.sample$|\.template$|\.dist$/i.test(base)) return true;
  if (/^id_(rsa|dsa|ecdsa|ed25519)$/i.test(base)) return true;
  if (/credential|secret|private.?key/i.test(base) && !/\.example$|\.sample$|\.template$/i.test(base)) return true;
  return false;
}

function isExampleEnvName(name) {
  return /\.env\.(example|sample|template|dist)$/i.test(name) || /^(env\.example|\.env\.example)$/i.test(name);
}

const DEFAULT_EXCLUDE_DIRS = new Set([
  "node_modules",
  ".git",
  ".svn",
  ".hg",
  ".bzr",
  "vendor",
  "dist",
  "build",
  "coverage",
  ".next",
  ".nuxt",
  ".cache",
  ".turbo",
  ".parcel-cache",
  "__pycache__",
  ".pytest_cache",
  ".tox",
  ".venv",
  "venv",
  "target",
  "Pods",
  ".idea",
  ".vscode",
]);

const TEXT_EXT = new Set([
  ".js", ".cjs", ".mjs", ".ts", ".tsx", ".jsx", ".json", ".jsonc", ".yml", ".yaml", ".toml",
  ".env", ".ini", ".cfg", ".conf", ".config", ".properties", ".xml", ".html", ".htm", ".css",
  ".scss", ".less", ".md", ".mdx", ".txt", ".csv", ".tsv", ".sh", ".bash", ".zsh", ".ps1",
  ".bat", ".cmd", ".php", ".py", ".rb", ".go", ".rs", ".java", ".kt", ".swift", ".cs", ".sql",
  ".graphql", ".gql", ".vue", ".svelte", ".tf", ".hcl", ".dockerfile", ".gitignore", ".npmrc",
  ".pypirc", ".pem", ".key", ".crt", ".cer", ".pub",
]);

function looksLikeTextFile(relPath, basename) {
  const base = String(basename || path.basename(relPath));
  const lower = base.toLowerCase();
  if (lower.startsWith(".env")) return true;
  if (isSensitiveBasename(base)) return true;
  if (lower === "dockerfile" || lower === "makefile" || lower === "procfile") return true;
  const ext = path.extname(lower);
  if (!ext) return /^(readme|license|changelog|authors|gemfile|rakefile)$/i.test(lower);
  return TEXT_EXT.has(ext);
}

/* ---------------- Ignore patterns (documented subset) ---------------- */

function globToRegExp(pattern) {
  let p = String(pattern || "");
  let anchored = false;
  if (p.startsWith("/")) {
    anchored = true;
    p = p.slice(1);
  }
  let dirOnly = false;
  if (p.endsWith("/")) {
    dirOnly = true;
    p = p.slice(0, -1);
  }
  let out = "";
  for (let i = 0; i < p.length; i++) {
    const ch = p[i];
    if (ch === "*" && p[i + 1] === "*") {
      if (p[i + 2] === "/") {
        out += "(?:.*/)?";
        i += 2;
      } else {
        out += ".*";
        i += 1;
      }
      continue;
    }
    if (ch === "*") {
      out += "[^/]*";
      continue;
    }
    if (ch === "?") {
      out += "[^/]";
      continue;
    }
    if (".+^${}()|[]\\".includes(ch)) out += "\\" + ch;
    else out += ch;
  }
  const body = anchored ? `^${out}(?:/.*)?$` : `(?:^|/)${out}(?:/.*)?$`;
  return { re: new RegExp(body), dirOnly, anchored, source: pattern };
}

function parseIgnoreContent(text, baseRel) {
  const rules = [];
  const lines = String(text || "").split(/\r?\n/);
  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    let neg = false;
    let pat = line;
    if (pat.startsWith("!")) {
      neg = true;
      pat = pat.slice(1);
    }
    if (baseRel && pat.startsWith("/")) {
      pat = "/" + baseRel.replace(/\\/g, "/").replace(/\/?$/, "/") + pat.slice(1);
    } else if (baseRel && !pat.includes("/")) {
      /* basename match anywhere under base — keep as-is for subset matcher */
    } else if (baseRel && !pat.startsWith("/")) {
      pat = baseRel.replace(/\\/g, "/").replace(/\/?$/, "/") + pat;
    }
    const g = globToRegExp(pat);
    rules.push({ ...g, neg, pattern: line });
  }
  return rules;
}

function matchIgnoreRules(relPosix, isDir, rules) {
  let ignored = false;
  for (const rule of rules) {
    if (rule.dirOnly && !isDir) continue;
    if (rule.re.test(relPosix)) ignored = !rule.neg;
  }
  return ignored;
}

/* ---------------- Path containment / safe IO ---------------- */

function openNoFollow(absPath) {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  try {
    return fs.openSync(absPath, flags);
  } catch (err) {
    if (err && (err.code === "ELOOP" || err.code === "EMLINK")) {
      const e = new Error("Refusing to follow symbolic link");
      e.code = "ERR_SYMLINK";
      throw e;
    }
    throw err;
  }
}

function assertContainedComponents(projectRoot, absPath) {
  const root = path.resolve(projectRoot);
  const target = path.resolve(absPath);
  if (!isPathInside(root, target)) {
    const e = new Error("Path escapes project root");
    e.code = "ERR_ESCAPE";
    throw e;
  }
  const rel = path.relative(root, target);
  if (!rel || rel === "") return { root, target, finalStat: fs.lstatSync(target) };
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    const e = new Error("Path escapes project root");
    e.code = "ERR_ESCAPE";
    throw e;
  }
  let cur = root;
  const parts = rel.split(path.sep).filter(Boolean);
  let finalStat = null;
  for (let i = 0; i < parts.length; i++) {
    cur = path.join(cur, parts[i]);
    let st;
    try {
      st = fs.lstatSync(cur);
    } catch (err) {
      const e = new Error(sanitizeCliMessage(err.message, projectRoot));
      e.code = err.code || "ERR_STAT";
      throw e;
    }
    if (st.isSymbolicLink()) {
      const e = new Error(i === parts.length - 1 ? "Refusing to follow symbolic link" : "Refusing path via intermediate symbolic link directory");
      e.code = "ERR_SYMLINK";
      throw e;
    }
    if (i < parts.length - 1 && !st.isDirectory()) {
      const e = new Error("Intermediate path component is not a directory");
      e.code = "ERR_NOT_DIR";
      throw e;
    }
    finalStat = st;
  }
  return { root, target, finalStat };
}

function verifyOpenedFdInside(fd, projectRoot) {
  if (process.platform !== "linux") return;
  try {
    const link = fs.readlinkSync(`/proc/self/fd/${fd}`);
    const cleaned = String(link).replace(/ \(deleted\)$/, "");
    if (cleaned.startsWith("/") && !isPathInside(projectRoot, cleaned)) {
      const e = new Error("Opened file escaped project root");
      e.code = "ERR_ESCAPE";
      throw e;
    }
  } catch (err) {
    if (err && err.code === "ERR_ESCAPE") throw err;
  }
}

function createBudget(options) {
  return {
    maxFiles: options.maxFiles,
    maxDirs: options.maxDirs,
    maxDepth: options.maxDepth,
    maxEntries: options.maxEntries,
    maxFileRead: options.maxFileRead,
    maxTotalRead: options.maxTotalRead,
    deadlineMs: options.deadlineMs,
    startedAt: performance.now(),
    totalRead: 0,
    filesSeen: 0,
    dirsSeen: 0,
    entriesSeen: 0,
    incomplete: false,
    incompleteReasons: [],
    cancelled: false,
    maxFindings: options.maxFindings || DEFAULTS.maxFindings,
  };
}

function checkDeadline(budget) {
  if (budget.cancelled) {
    budget.incomplete = true;
    if (!budget.incompleteReasons.includes("cancelled")) budget.incompleteReasons.push("cancelled");
    return false;
  }
  if (performance.now() - budget.startedAt > budget.deadlineMs) {
    budget.incomplete = true;
    if (!budget.incompleteReasons.includes("deadline")) budget.incompleteReasons.push("deadline");
    return false;
  }
  return true;
}

function markLimit(budget, reason) {
  budget.incomplete = true;
  if (!budget.incompleteReasons.includes(reason)) budget.incompleteReasons.push(reason);
}

function yieldToEventLoop() {
  return new Promise((resolve) => setImmediate(resolve));
}

async function maybeYield(budget, every = 25) {
  budget._ops = (budget._ops || 0) + 1;
  if (budget._ops % every === 0) await yieldToEventLoop();
  return checkDeadline(budget);
}

function readFileSafe(absPath, projectRoot, budget, { maxBytes } = {}) {
  if (budget && !checkDeadline(budget)) {
    const e = new Error("Scan deadline or cancellation stopped reads");
    e.code = "ERR_DEADLINE";
    throw e;
  }
  const { target, finalStat: st } = assertContainedComponents(projectRoot, absPath);
  if (!st.isFile()) {
    const e = new Error("Not a regular file");
    e.code = "ERR_NOT_FILE";
    throw e;
  }
  const limit = Math.min(maxBytes != null ? maxBytes : budget.maxFileRead, budget.maxFileRead);
  if (budget.totalRead + Math.min(st.size, limit) > budget.maxTotalRead) {
    markLimit(budget, "max-total-read");
    const e = new Error("Cumulative read budget exceeded");
    e.code = "ERR_READ_BUDGET";
    throw e;
  }
  let fd;
  try {
    assertContainedComponents(projectRoot, target);
    fd = openNoFollow(target);
    const fst = fs.fstatSync(fd);
    if (!fst.isFile()) {
      const e = new Error("Opened handle is not a regular file");
      e.code = "ERR_NOT_FILE";
      throw e;
    }
    if (fst.ino !== st.ino || fst.dev !== st.dev) {
      const e = new Error("File changed between lstat and open");
      e.code = "ERR_RACE";
      throw e;
    }
    verifyOpenedFdInside(fd, projectRoot);
    const toRead = Math.min(fst.size, limit);
    const buf = Buffer.alloc(toRead);
    let offset = 0;
    while (offset < toRead) {
      if (budget && !checkDeadline(budget)) {
        const e = new Error("Scan deadline or cancellation stopped reads");
        e.code = "ERR_DEADLINE";
        throw e;
      }
      const n = fs.readSync(fd, buf, offset, toRead - offset, offset);
      if (n <= 0) break;
      offset += n;
    }
    budget.totalRead += offset;
    return { buffer: buf.subarray(0, offset), size: fst.size, truncated: fst.size > offset };
  } finally {
    if (fd != null) {
      try {
        fs.closeSync(fd);
      } catch {
        /* ignore */
      }
    }
  }
}

function* iterateDirentsBounded(absDir, budget) {
  let dir;
  try {
    dir = fs.opendirSync(absDir);
  } catch (err) {
    const e = new Error(err.message || "opendir failed");
    e.code = err.code || "ERR_OPENDIR";
    throw e;
  }
  try {
    for (;;) {
      if (!checkDeadline(budget)) return;
      let ent;
      try {
        ent = dir.readSync();
      } catch {
        return;
      }
      if (ent === null) return;
      budget.entriesSeen += 1;
      if (budget.entriesSeen > budget.maxEntries) {
        markLimit(budget, "max-entries");
        return;
      }
      yield ent;
    }
  } finally {
    try {
      dir.closeSync();
    } catch {
      /* ignore */
    }
  }
}

/* ---------------- Traversal ---------------- */

function compileUserGlobs(patterns) {
  return (patterns || []).map((p) => globToRegExp(p.startsWith("/") ? p : "**/".replace(/\*\*$/, "") + p.replace(/^\.\//, "")).re ? globToRegExp(p.includes("/") || p.startsWith("*") ? p : "**/" + p) : null);
}

function compilePatterns(patterns) {
  return (patterns || []).map((p) => {
    const raw = String(p);
    const withStar = raw.includes("/") || raw.startsWith("*") || raw.startsWith("?") ? raw : "**/" + raw;
    return globToRegExp(withStar);
  });
}

function matchesAny(relPosix, isDir, compiled) {
  for (const g of compiled) {
    if (g.dirOnly && !isDir) continue;
    if (g.re.test(relPosix)) return true;
  }
  return false;
}

async function traverseProject(projectRoot, options, budget, excludeExact) {
  const files = [];
  const dirs = [];
  const skipped = [];
  const disclosures = [];
  const include = compilePatterns(options.include || []);
  const exclude = compilePatterns(options.exclude || []);
  const respectGitignore = options.respectGitignore !== false;
  let ignoreRules = [];

  if (respectGitignore || options.ignoreFile) {
    try {
      const gi = path.join(projectRoot, ".gitignore");
      if (respectGitignore && fs.existsSync(gi) && !fs.lstatSync(gi).isSymbolicLink()) {
        const raw = fs.readFileSync(gi, "utf8");
        budget.totalRead += Buffer.byteLength(raw);
        ignoreRules = ignoreRules.concat(parseIgnoreContent(raw, ""));
      }
    } catch {
      /* ignore */
    }
    try {
      const mi = path.join(projectRoot, ".mc0deignore");
      if (fs.existsSync(mi) && !fs.lstatSync(mi).isSymbolicLink()) {
        const raw = fs.readFileSync(mi, "utf8");
        budget.totalRead += Buffer.byteLength(raw);
        ignoreRules = ignoreRules.concat(parseIgnoreContent(raw, ""));
      }
    } catch {
      /* ignore */
    }
    if (options.ignoreFile) {
      try {
        const extra = path.resolve(projectRoot, options.ignoreFile);
        assertContainedComponents(projectRoot, extra);
        const raw = fs.readFileSync(extra, "utf8");
        budget.totalRead += Buffer.byteLength(raw);
        ignoreRules = ignoreRules.concat(parseIgnoreContent(raw, ""));
      } catch (err) {
        skipped.push({ path: String(options.ignoreFile), reason: "ignore-file", detail: sanitizeCliMessage(err.message, projectRoot) });
      }
    }
  }

  const queue = [{ abs: projectRoot, rel: "", depth: 0 }];
  dirs.push({ path: ".", depth: 0 });
  budget.dirsSeen = 1;

  while (queue.length) {
    if (!(await maybeYield(budget, 1))) break;
    const cur = queue.shift();
    if (cur.depth >= budget.maxDepth) {
      markLimit(budget, "max-depth");
      continue;
    }
    let ents;
    try {
      ents = [...iterateDirentsBounded(cur.abs, budget)];
    } catch (err) {
      skipped.push({ path: cur.rel || ".", reason: "opendir", detail: sanitizeCliMessage(err.message, projectRoot) });
      continue;
    }
    for (const ent of ents) {
      if (!checkDeadline(budget)) break;
      const name = ent.name;
      if (name === "." || name === "..") continue;
      // Hidden files are included unless excluded (spec §4).

      const childAbs = path.join(cur.abs, name);
      const childRel = cur.rel ? `${cur.rel}/${name}` : name;
      const childRelPosix = childRel.split(path.sep).join("/");

      let st;
      try {
        st = fs.lstatSync(childAbs);
      } catch (err) {
        skipped.push({ path: childRelPosix, reason: "lstat", detail: sanitizeCliMessage(err.message, projectRoot) });
        continue;
      }

      if (st.isSymbolicLink()) {
        skipped.push({ path: childRelPosix, reason: "symlink", detail: "symlink-not-followed" });
        continue;
      }

      const isDir = st.isDirectory();
      const isFile = st.isFile();

      // Explicit excludes always win — including over sensitive force-include
      if (matchesAny(childRelPosix, isDir, exclude)) {
        skipped.push({ path: childRelPosix, reason: "exclude" });
        disclosures.push({ path: childRelPosix, kind: "explicit-exclude" });
        continue;
      }

      if (excludeExact && excludeExact.has(path.resolve(childAbs))) {
        skipped.push({ path: childRelPosix, reason: "exclude-output" });
        continue;
      }

      if (isDir && DEFAULT_EXCLUDE_DIRS.has(name) && !options.includeGenerated) {
        skipped.push({ path: childRelPosix, reason: "default-exclude" });
        continue;
      }

      const ignored = ignoreRules.length ? matchIgnoreRules(childRelPosix, isDir, ignoreRules) : false;
      const forceInspect = !isDir && isSensitiveBasename(name);
      // Sensitive credential files are inspected even when gitignored (unless explicitly excluded).
      if (ignored && !forceInspect) {
        skipped.push({ path: childRelPosix, reason: "gitignore" });
        continue;
      }
      if (ignored && forceInspect) {
        disclosures.push({ path: childRelPosix, kind: "gitignored-but-inspected" });
      }

      if (include.length && !matchesAny(childRelPosix, isDir, include) && !forceInspect) {
        if (!isDir) {
          skipped.push({ path: childRelPosix, reason: "include-filter" });
          continue;
        }
      }

      if (isDir) {
        budget.dirsSeen += 1;
        if (budget.dirsSeen > budget.maxDirs) {
          markLimit(budget, "max-dirs");
          continue;
        }
        dirs.push({ path: childRelPosix, depth: cur.depth + 1 });
        queue.push({ abs: childAbs, rel: childRelPosix, depth: cur.depth + 1 });
      } else if (isFile) {
        budget.filesSeen += 1;
        if (budget.filesSeen > budget.maxFiles) {
          markLimit(budget, "max-files");
          continue;
        }
        files.push({
          path: childRelPosix,
          abs: childAbs,
          size: st.size,
          basename: name,
          forceInspect: !!forceInspect,
          gitignoredButForced: !!(ignored && forceInspect),
        });
      }
    }
  }

  return {
    files,
    dirs,
    skipped,
    disclosures,
    incomplete: budget.incomplete,
    incompleteReasons: budget.incompleteReasons.slice(),
  };
}

/* ---------------- Detection engine (versioned rule registry) ---------------- */

/**
 * IMPORTANT PRIVACY RULE:
 * Findings must NEVER include matched secret values, prefixes, suffixes, snippets,
 * hashes, encodings, or fingerprints of the secret material itself.
 * opaqueFileId hashes paths only (not secret content).
 */

function shannonEntropy(str) {
  if (!str || !str.length) return 0;
  const freq = Object.create(null);
  for (const ch of str) freq[ch] = (freq[ch] || 0) + 1;
  let h = 0;
  const len = str.length;
  for (const k of Object.keys(freq)) {
    const p = freq[k] / len;
    h -= p * Math.log2(p);
  }
  return h;
}

function lineNumberAt(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text[i] === "\n") line += 1;
  }
  return line;
}

function pushFinding(collector, finding) {
  const label = finding.path ? safePathLabel(finding.path) : null;
  const safe = {
    id: finding.id,
    ruleId: finding.ruleId || finding.id,
    category: finding.category,
    severity: finding.severity,
    title: stripControlChars(finding.title || ""),
    explanation: stripControlChars(finding.explanation || ""),
    path: label ? label.path : null,
    fileId: label ? label.fileId : (finding.fileId || null),
    line: finding.line != null ? finding.line : null,
    recommendation: stripControlChars(finding.recommendation || ""),
    confidence: finding.confidence || "medium",
  };
  collector.add(safe);
}

function createFindingCollector(budget) {
  const findings = [];
  const seen = new Set();
  let truncated = false;
  return {
    add(finding) {
      const key = `${finding.ruleId || finding.id}|${finding.path || finding.fileId || ""}|${finding.line != null ? finding.line : ""}`;
      if (seen.has(key)) return;
      seen.add(key);
      if (findings.length >= budget.maxFindings) {
        truncated = true;
        markLimit(budget, "max-findings");
        return;
      }
      findings.push(finding);
    },
    list() {
      return findings;
    },
    truncated() {
      return truncated;
    },
  };
}

function contextualMatches(text, passphrase) {
  const hits = [];
  const seen = new Set();
  const pushHit = (index) => {
    const line = lineNumberAt(text, index);
    const key = line + ":" + index;
    if (seen.has(key)) return;
    seen.add(key);
    hits.push({ index });
  };

  // Quoted assignments (source / JSON / YAML quoted): keyword anywhere in key as _/- segment
  const reQ = /(^|[\s,{])["']?([A-Za-z_][A-Za-z0-9_-]*)["']?[ \t]*[:=][ \t]*(["'])([^\r\n]*?)\3/gm;
  let m;
  while ((m = reQ.exec(text))) {
    const keyName = m[2];
    const val = m[4];
    if (!keyHasCredentialKeyword(keyName)) continue;
    if (isSuppressedAssignmentValue(val) || isPlainLowercaseWordsValue(val) !== passphrase) continue;
    pushHit(m.index + (m[1] ? m[1].length : 0));
  }

  // Unquoted dotenv / YAML / KEY=value / KEY: value (including export PREFIX)
  const reU = /^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_-]*)[ \t]*[:=][ \t]*(.*)$/gm;
  while ((m = reU.exec(text))) {
    const keyName = m[1];
    let val = String(m[2] ?? "").trim();
    // Strip trailing inline comments for unquoted values
    if (!/^["']/.test(val)) {
      const hash = val.search(/\s+#/);
      if (hash >= 0) val = val.slice(0, hash).trim();
    }
    // Ignore still-quoted captures here (handled by reQ)
    if (/^["']/.test(val)) continue;
    if (!keyHasCredentialKeyword(keyName)) continue;
    if (isSuppressedAssignmentValue(val) || isPlainLowercaseWordsValue(val) !== passphrase) continue;
    pushHit(m.index);
  }
  return hits;
}

const RULES = [
  {
    id: "SG-AWS-001",
    category: "Cloud Credentials",
    severity: "INFO",
    title: "AWS access key identifier",
    explanation: "An AWS access key identifier shape was found. An identifier alone is not a secret, but may indicate nearby credential material.",
    recommendation: "Confirm no secret access key is co-located; prefer IAM roles and short-lived credentials.",
    confidence: "medium",
    modes: ["quick", "full", "release"],
    // Pattern used only internally; match text is discarded
    test(text) {
      const re = /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g;
      const hits = [];
      let m;
      while ((m = re.exec(text))) hits.push({ index: m.index });
      return hits;
    },
  },
  {
    id: "SG-AWS-002",
    category: "Cloud Credentials",
    severity: "HIGH",
    title: "Contextual AWS secret access key",
    explanation: "A contextual assignment resembling an AWS secret access key was detected.",
    recommendation: "Rotate the AWS secret in IAM, remove it from source, and review repository history if it may have been committed.",
    confidence: "high",
    modes: ["quick", "full", "release"],
    test(text) {
      const re = /(?:aws_?secret_?access_?key|secretAccessKey)\s*[:=]\s*["']?([A-Za-z0-9\/+=]{40})["']?/gi;
      const hits = [];
      let m;
      while ((m = re.exec(text))) {
        const val = m[1];
        if (/^(changeme|placeholder|your[_-]?|xxx+|<.*>|\$\{)/i.test(val)) continue;
        hits.push({ index: m.index });
      }
      return hits;
    },
  },
  {
    id: "SG-GH-001",
    category: "Source Control Tokens",
    severity: "HIGH",
    title: "GitHub token pattern",
    explanation: "A GitHub personal access token or related token prefix was detected.",
    recommendation: "Revoke the token in GitHub settings and replace it with a short-lived, least-privilege secret stored outside the repository.",
    confidence: "high",
    modes: ["quick", "full", "release"],
    test(text) {
      const re = /\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g;
      const hits = [];
      let m;
      while ((m = re.exec(text))) hits.push({ index: m.index });
      return hits;
    },
  },
  {
    id: "SG-GL-001",
    category: "Source Control Tokens",
    severity: "HIGH",
    title: "GitLab personal access token pattern",
    explanation: "A GitLab personal access token prefix (glpat-) was detected.",
    recommendation: "Revoke the token in GitLab and store a replacement in a secret manager.",
    confidence: "high",
    modes: ["quick", "full", "release"],
    test(text) {
      const re = /\bglpat-[A-Za-z0-9_\-]{20,}\b/g;
      const hits = [];
      let m;
      while ((m = re.exec(text))) hits.push({ index: m.index });
      return hits;
    },
  },
  {
    id: "SG-SLACK-001",
    category: "Messaging Tokens",
    severity: "HIGH",
    title: "Slack API token pattern",
    explanation: "A Slack API token shape (xox…) was detected.",
    recommendation: "Revoke the Slack token and re-issue credentials through Slack app configuration, never committing them.",
    confidence: "high",
    modes: ["quick", "full", "release"],
    test(text) {
      const re = /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g;
      const hits = [];
      let m;
      while ((m = re.exec(text))) hits.push({ index: m.index });
      return hits;
    },
  },
  {
    id: "SG-SLACK-002",
    category: "Messaging Tokens",
    severity: "HIGH",
    title: "Slack incoming webhook URL",
    explanation: "A Slack incoming webhook URL was detected.",
    recommendation: "Rotate the webhook in Slack and store the URL outside source control.",
    confidence: "high",
    modes: ["quick", "full", "release"],
    test(text) {
      const re = /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9]+\/[A-Za-z0-9]+\/[A-Za-z0-9]+/g;
      const hits = [];
      let m;
      while ((m = re.exec(text))) hits.push({ index: m.index });
      return hits;
    },
  },
  {
    id: "SG-STRIPE-001",
    category: "Payment Credentials",
    severity: "HIGH",
    title: "Stripe secret or restricted key pattern",
    explanation: "A Stripe secret (sk_) or restricted (rk_) key pattern was detected. Publishable keys (pk_) are ignored.",
    recommendation: "Roll the Stripe secret/restricted key in the Dashboard and keep publishable keys only where intentionally public.",
    confidence: "high",
    modes: ["quick", "full", "release"],
    test(text) {
      const re = /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g;
      const hits = [];
      let m;
      while ((m = re.exec(text))) hits.push({ index: m.index });
      return hits;
    },
  },
  {
    id: "SG-GOOGLE-001",
    category: "Cloud Credentials",
    severity: "HIGH",
    title: "Google API key pattern",
    explanation: "A Google API key shape (AIza…) was detected.",
    recommendation: "Restrict or rotate the key in Google Cloud Console and avoid committing unrestricted keys.",
    confidence: "medium",
    modes: ["quick", "full", "release"],
    test(text) {
      const re = /\bAIza[0-9A-Za-z\-_]{20,}\b/g;
      const hits = [];
      let m;
      while ((m = re.exec(text))) hits.push({ index: m.index });
      return hits;
    },
  },
  {
    id: "SG-OPENAI-001",
    category: "AI Provider Tokens",
    severity: "HIGH",
    title: "OpenAI-style API key pattern",
    explanation: "An OpenAI-style secret key pattern was detected.",
    recommendation: "Revoke the key in the provider dashboard and inject a replacement via environment or secret store.",
    confidence: "high",
    modes: ["quick", "full", "release"],
    test(text) {
      // Avoid matching Stripe sk_live_ / sk_test_
      const re = /\bsk-[A-Za-z0-9]{20,}\b/g;
      const hits = [];
      let m;
      while ((m = re.exec(text))) {
        const v = m[0];
        if (/^sk_(?:live|test)_/.test(v)) continue;
        hits.push({ index: m.index });
      }
      return hits;
    },
  },
  {
    id: "SG-NPM-001",
    category: "Package Registry Tokens",
    severity: "HIGH",
    title: "npm access token pattern",
    explanation: "An npm access token or _authToken assignment was detected.",
    recommendation: "Revoke the npm token, remove it from .npmrc/files, and use environment-based auth for CI.",
    confidence: "high",
    modes: ["quick", "full", "release"],
    test(text) {
      const hits = [];
      const re1 = /\bnpm_[A-Za-z0-9]{20,}\b/g;
      let m;
      while ((m = re1.exec(text))) hits.push({ index: m.index });
      const re2 = /\/\/registry\.npmjs\.org\/:_authToken\s*=\s*\S+/gi;
      while ((m = re2.exec(text))) hits.push({ index: m.index });
      return hits;
    },
  },
  {
    id: "SG-BEARER-001",
    category: "HTTP Credentials",
    severity: "HIGH",
    title: "Bearer token assignment",
    explanation: "An Authorization Bearer token literal was detected in source or config.",
    recommendation: "Remove hardcoded bearer tokens; obtain them at runtime from a secure store.",
    confidence: "medium",
    modes: ["quick", "full", "release"],
    test(text) {
      const re = /(?:Authorization["']?\s*[:=]\s*["']?Bearer\s+|Bearer\s+)([A-Za-z0-9\-._~+/]+=*)/gi;
      const hits = [];
      let m;
      while ((m = re.exec(text))) {
        if (m[1] && m[1].length >= 12) hits.push({ index: m.index });
      }
      return hits;
    },
  },
  {
    id: "SG-JWT-001",
    category: "HTTP Credentials",
    severity: "MEDIUM",
    title: "JWT-shaped token",
    explanation: "A three-part base64url JWT-shaped token was detected. This is a potential exposure, not proof of validity.",
    recommendation: "Ensure JWTs are not committed; prefer short-lived tokens issued at runtime.",
    confidence: "medium",
    modes: ["quick", "full", "release"],
    test(text) {
      const re = /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;
      const hits = [];
      let m;
      while ((m = re.exec(text))) hits.push({ index: m.index });
      return hits;
    },
  },
  {
    id: "SG-DBURL-001",
    category: "Database Credentials",
    severity: "HIGH",
    title: "Database URL with embedded credentials",
    explanation: "A database connection URL embedding a username and password was detected.",
    recommendation: "Move credentials out of URLs in source; use environment variables or a secret manager.",
    confidence: "high",
    modes: ["quick", "full", "release"],
    test(text) {
      const re = /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql):\/\/[^:\s/'"]+:[^@\s/'"]+@[^\s'"]+/gi;
      const hits = [];
      let m;
      while ((m = re.exec(text))) hits.push({ index: m.index });
      return hits;
    },
  },
  {
    id: "SG-PEM-001",
    category: "Private Keys",
    severity: "HIGH",
    title: "PEM private key material",
    explanation: "A PEM private key header (including encrypted keys) was detected. Public certificates and public SSH keys are not flagged by this rule.",
    recommendation: "Remove private keys from the tree, rotate affected keys, and keep them outside version control.",
    confidence: "high",
    modes: ["quick", "full", "release"],
    test(text) {
      const re = /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/g;
      const hits = [];
      let m;
      while ((m = re.exec(text))) hits.push({ index: m.index });
      return hits;
    },
  },
  {
    id: "SG-CTX-001",
    category: "Contextual Assignments",
    severity: "HIGH",
    title: "Password or API key assignment",
    explanation: "A contextual assignment to a password, secret, token, or API key identifier was detected with a non-placeholder value.",
    recommendation: "Replace hardcoded secret assignments with environment lookups or a secrets manager and rotate the exposed value.",
    confidence: "medium",
    modes: ["full", "release"],
    test(text) { return contextualMatches(text, false); },
  },
  {
    id: "SG-CTX-002",
    category: "Contextual Assignments",
    severity: "MEDIUM",
    confidence: "low",
    title: "Possible passphrase",
    explanation: "A credential-like key has a value resembling a multiword passphrase.",
    recommendation: "Check whether this is a real credential. If so, rotate it and move it to a secrets manager.",
    modes: ["full", "release"],
    test(text) { return contextualMatches(text, true); },
  },
  {
    id: "SG-ENTROPY-001",
    category: "High Entropy Candidates",
    severity: "MEDIUM",
    title: "High-entropy secret candidate with credential context",
    explanation: "A high-entropy string appears next to credential-related context. This is a heuristic potential exposure, not confirmed compromise.",
    recommendation: "Review the surrounding assignment; if it is a real secret, rotate it and remove it from the repository.",
    confidence: "low",
    modes: ["full", "release"],
    test(text) {
      const hits = [];
      const re = /(?:secret|token|password|api[_-]?key|credential|auth)\s*[:=]\s*["']([A-Za-z0-9+\/_\-]{24,})["']/gi;
      let m;
      while ((m = re.exec(text))) {
        const val = m[1];
        if (isPlaceholderValue(val) || isUuidOrHashOrPublicNoise(val)) continue;
        if (isPlainLowercaseWordsValue(val) && !isSuppressedAssignmentValue(val)) continue;
        if (shannonEntropy(val) >= 3.5) hits.push({ index: m.index });
      }
      return hits;
    },
  },
];

function rulesForMode(mode) {
  return RULES.filter((r) => r.modes.includes(mode));
}

function isSpecificSignatureRule(ruleId) {
  // Specific detectors win over SG-CTX-001 on the same line (R2).
  // Heuristic entropy is not treated as a specific signature here.
  return ruleId && ruleId !== "SG-CTX-001" && ruleId !== "SG-CTX-002" && ruleId !== "SG-ENTROPY-001";
}

function scanTextForSecrets(text, relPath, mode, collector) {
  const rules = rulesForMode(mode);
  const pending = [];
  for (const rule of rules) {
    let hits;
    try {
      hits = rule.test(text) || [];
    } catch {
      continue;
    }
    for (const hit of hits) {
      const index = hit.index || 0;
      pending.push({
        rule,
        index,
        line: lineNumberAt(text, index),
      });
    }
  }
  const linesWithSpecific = new Set();
  for (const p of pending) {
    if (isSpecificSignatureRule(p.rule.id)) linesWithSpecific.add(p.line);
  }
  for (const p of pending) {
    if ((p.rule.id === "SG-CTX-001" || p.rule.id === "SG-CTX-002") && linesWithSpecific.has(p.line)) continue;
    const rule = p.rule;
    pushFinding(collector, {
      id: rule.id,
      ruleId: rule.id,
      category: rule.category,
      severity: rule.severity,
      title: rule.title,
      explanation: rule.explanation,
      path: relPath,
      fileId: opaqueFileId(relPath),
      line: p.line,
      recommendation: rule.recommendation,
      confidence: rule.confidence,
      mode,
    });
  }
}

function isProbablyBinary(buf) {
  const n = Math.min(buf.length, 4096);
  let weird = 0;
  for (let i = 0; i < n; i++) {
    const b = buf[i];
    if (b === 0) return true;
    if (b < 7 || (b > 13 && b < 32)) weird += 1;
  }
  return weird / Math.max(n, 1) > 0.3;
}

/* ---------------- Release-mode hygiene ---------------- */

function auditReleaseHygiene(tree, projectRoot, collector, mode) {
  if (mode !== "release") return;
  const hasGitignore = tree.files.some((f) => f.path === ".gitignore");
  const envFiles = tree.files.filter((f) => /^\.env(\.|$)/.test(path.basename(f.path)) && !isExampleEnvName(f.path));
  for (const f of envFiles) {
    pushFinding(collector, {
      id: "SG-REL-001",
      ruleId: "SG-REL-001",
      category: "Release Hygiene",
      severity: "HIGH",
      title: "Environment file present in scan tree",
      explanation: "A non-example environment file is present in the scanned tree. Confirm it is ignored by VCS and never packaged.",
      path: f.path,
      fileId: opaqueFileId(f.path),
      line: null,
      recommendation: "Ensure .env* files are listed in .gitignore and excluded from release artifacts. Keep only .env.example committed.",
      confidence: "high",
      mode,
    });
  }
  if (!hasGitignore && envFiles.length) {
    pushFinding(collector, {
      id: "SG-REL-002",
      ruleId: "SG-REL-002",
      category: "Release Hygiene",
      severity: "MEDIUM",
      title: "Missing .gitignore while environment files exist",
      explanation: "Environment files were found but no .gitignore was present in the project root.",
      path: ".",
      fileId: opaqueFileId("."),
      line: null,
      recommendation: "Add a .gitignore that excludes environment and credential files before release.",
      confidence: "high",
      mode,
    });
  }
  const keyFiles = tree.files.filter((f) => isSensitiveBasename(f.basename) && !/^\.env/.test(f.basename));
  for (const f of keyFiles) {
    pushFinding(collector, {
      id: "SG-REL-003",
      ruleId: "SG-REL-003",
      category: "Release Hygiene",
      severity: "HIGH",
      title: "Credential-named file in project tree",
      explanation: "A file whose name suggests private keys or credentials is present. Confirm it must not ship in releases.",
      path: f.path,
      fileId: opaqueFileId(f.path),
      line: null,
      recommendation: "Keep credential files outside the repository and packaging manifests.",
      confidence: "medium",
      mode,
    });
  }
}

/* ---------------- Scan orchestration ---------------- */

async function runScan(projectPath, options = {}) {
  const started = performance.now();
  const mode = options.mode || "full";
  const quiet = !!options.quiet;
  const useColor = colorEnabled(options);
  const log = (...args) => {
    if (!quiet && !options.json) console.error(...args);
  };

  let projectRoot;
  try {
    projectRoot = path.resolve(projectPath || ".");
    const st = fs.lstatSync(projectRoot);
    if (st.isSymbolicLink()) projectRoot = fs.realpathSync(projectRoot);
    else if (!st.isDirectory()) {
      const e = new Error("Project path is not a directory");
      e.code = "ERR_PROJECT";
      throw e;
    } else {
      try {
        projectRoot = fs.realpathSync(projectRoot);
      } catch {
        /* keep */
      }
    }
  } catch (err) {
    return sanitizeReport({
      schema: JSON_SCHEMA,
      version: VERSION,
      product: PRODUCT,
      ruleRegistryVersion: RULE_REGISTRY_VERSION,
      generatedAt: new Date().toISOString(),
      mode,
      completed: false,
      fatal: true,
      status: "Incomplete Scan",
      error: sanitizeCliMessage(err.message),
      findings: [],
      durationMs: Math.round(performance.now() - started),
      limitations: defaultLimitations(mode),
      project: { displayName: "<invalid>", kind: "local-tree" },
      summary: emptySummary(),
      exitCode: 1,
    });
  }

  const budget = createBudget({
    maxFiles: options.maxFiles ?? DEFAULTS.maxFiles,
    maxDirs: options.maxDirs ?? DEFAULTS.maxDirs,
    maxDepth: options.maxDepth ?? DEFAULTS.maxDepth,
    maxEntries: options.maxEntries ?? DEFAULTS.maxEntries,
    maxFileRead: options.maxFileRead ?? DEFAULTS.maxFileRead,
    maxTotalRead: options.maxTotalRead ?? DEFAULTS.maxTotalRead,
    deadlineMs: (options.timeoutSec ?? DEFAULTS.timeoutSec) * 1000,
    maxFindings: options.maxFindings ?? DEFAULTS.maxFindings,
  });

  const onSigInt = () => {
    budget.cancelled = true;
    markLimit(budget, "cancelled");
  };
  process.on("SIGINT", onSigInt);

  const excludeExact = new Set();
  if (options.output) {
    try {
      excludeExact.add(path.resolve(options.output));
    } catch {
      /* ignore */
    }
  }

  try {
    log(colorize("Scanning for potential secret exposure…", ANSI.cyan, useColor));
    const tree = await traverseProject(
      projectRoot,
      {
        include: options.include || [],
        exclude: options.exclude || [],
        includeHidden: !!options.includeHidden,
        includeGenerated: !!options.includeGenerated,
        respectGitignore: options.respectGitignore !== false,
        ignoreFile: options.ignoreFile || null,
      },
      budget,
      excludeExact
    );

    log(colorize(`Inspected ${tree.files.length} files, ${tree.dirs.length} dirs`, ANSI.dim, useColor));
    const collector = createFindingCollector(budget);

    for (const file of tree.files) {
      if (!(await maybeYield(budget, 5))) break;
      if (!looksLikeTextFile(file.path, file.basename) && !file.forceInspect) continue;
      let read;
      try {
        read = readFileSafe(file.abs, projectRoot, budget);
      } catch (err) {
        if (err && (err.code === "ERR_READ_BUDGET" || err.code === "ERR_DEADLINE")) break;
        continue;
      }
      if (isProbablyBinary(read.buffer) && !file.forceInspect) continue;
      let text;
      try {
        text = read.buffer.toString("utf8");
      } catch {
        continue;
      }
      // Never retain or log the raw text beyond scanning; scanTextForSecrets discards matches
      scanTextForSecrets(text, file.path, mode, collector);
      text = null;
      read = null;
    }

    auditReleaseHygiene(tree, projectRoot, collector, mode);

    if (collector.truncated()) {
      pushFinding(collector, {
        id: "SG-META-001",
        ruleId: "SG-META-001",
        category: "Scan Meta",
        severity: "INFO",
        title: "Finding list truncated",
        explanation: `More than ${budget.maxFindings} findings were produced; list truncated.`,
        path: null,
        line: null,
        recommendation: "Narrow the scan with excludes or fix high-severity issues first.",
        confidence: "high",
        mode,
      });
    }

    const findings = collector.list();
    const completed = !budget.incomplete;
    const summary = summarizeFindings(findings);
    let status;
    if (!completed) status = "Incomplete Scan — coverage incomplete";
    else if (summary.total === 0) status = "No potential secrets detected by supported checks";
    else status = "Potential exposures reported";
    const report = {
      schema: JSON_SCHEMA,
      version: VERSION,
      product: PRODUCT,
      homepage: HOMEPAGE,
      ruleRegistryVersion: RULE_REGISTRY_VERSION,
      generatedAt: new Date().toISOString(),
      mode,
      completed,
      fatal: false,
      status,
      project: {
        displayName: path.basename(projectRoot) || ".",
        kind: "local-tree",
        filesInspected: tree.files.length,
        dirsInspected: tree.dirs.length,
        skipped: tree.skipped.length,
      },
      scope: {
        disclosures: (tree.disclosures || []).slice(0, 200),
        skippedSamples: (tree.skipped || []).slice(0, 50).map((s) => ({ path: s.path, reason: s.reason })),
      },
      budgets: {
        maxFiles: budget.maxFiles,
        maxDirs: budget.maxDirs,
        maxDepth: budget.maxDepth,
        maxEntries: budget.maxEntries,
        maxFileRead: budget.maxFileRead,
        maxTotalRead: budget.maxTotalRead,
        timeoutSec: options.timeoutSec ?? DEFAULTS.timeoutSec,
        maxFindings: budget.maxFindings,
        totalRead: budget.totalRead,
        filesSeen: budget.filesSeen,
        dirsSeen: budget.dirsSeen,
        entriesSeen: budget.entriesSeen,
      },
      incompleteReasons: budget.incompleteReasons.slice(),
      summary,
      findings,
      limitations: defaultLimitations(mode),
      durationMs: Math.round(performance.now() - started),
    };
    report.exitCode = exitCodeForReport(report, options.failOn || DEFAULTS.failOn);
    return sanitizeReport(report);
  } catch (err) {
    return sanitizeReport({
      schema: JSON_SCHEMA,
      version: VERSION,
      product: PRODUCT,
      ruleRegistryVersion: RULE_REGISTRY_VERSION,
      generatedAt: new Date().toISOString(),
      mode,
      completed: false,
      fatal: true,
      status: "Incomplete Scan",
      error: sanitizeCliMessage(err && err.message ? err.message : String(err), projectRoot),
      findings: [],
      durationMs: Math.round(performance.now() - started),
      limitations: defaultLimitations(mode),
      project: { displayName: path.basename(projectRoot || "") || ".", kind: "local-tree" },
      summary: emptySummary(),
      exitCode: 1,
    });
  } finally {
    process.removeListener("SIGINT", onSigInt);
  }
}

function emptySummary() {
  return { total: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0, confidence: { high: 0, medium: 0, low: 0 } };
}

function summarizeFindings(findings) {
  const s = emptySummary();
  for (const f of findings || []) {
    s.total += 1;
    if (s[f.severity] != null) s[f.severity] += 1;
    const c = String(f.confidence || "medium").toLowerCase();
    if (s.confidence && s.confidence[c] != null) s.confidence[c] += 1;
  }
  return s;
}

function defaultLimitations(mode) {
  return [
    "Detects potential exposure patterns only — not confirmed compromise or live credential validity.",
    "Does not inspect Git history, archives, remotes, dependency contents (unless included), or general project health.",
    "No automatic deletion, rotation, revocation, or rewriting of secrets.",
    "No network access, telemetry, subprocesses, package installation, or project execution.",
    mode === "quick" ? "Quick mode skips bounded entropy heuristics (full/release only)." : "Bounded entropy heuristics require credential context and may produce false positives.",
    "Never prints, masks, hashes, or encodes secret values in any output channel.",
  ];
}

/**
 * Strip any fields that could leak secrets. Also scrub absolute paths.
 * Deliberately does NOT hash/encode/mask secret values — those fields are simply absent.
 */
function sanitizeReport(report) {
  const out = { ...report };
  delete out.projectRoot;
  if (out.project) {
    out.project = { ...out.project };
    delete out.project.rootAbsolute;
    delete out.project.rootAbsolute;
  }
  out.findings = (out.findings || []).map((f) => {
    const clean = {
      id: f.id || f.ruleId,
      ruleId: f.ruleId || f.id,
      category: f.category,
      severity: f.severity,
      title: stripControlChars(f.title || ""),
      explanation: stripControlChars(f.explanation || ""),
      path: f.path ? stripControlChars(String(f.path).split(path.sep).join("/")) : null,
      fileId: f.fileId || (f.path ? opaqueFileId(f.path) : null),
      line: f.line != null ? f.line : null,
      recommendation: stripControlChars(f.recommendation || ""),
      confidence: f.confidence || "medium",
    };
    return clean;
  });
  if (out.error) out.error = sanitizeCliMessage(out.error);
  return out;
}

function exitCodeForReport(report, failOn) {
  if (!report) return 1;
  if (report.fatal) return 1;
  const threshold = FAIL_ON_RANK[failOn] != null ? FAIL_ON_RANK[failOn] : FAIL_ON_RANK.medium;
  if (!report.completed) return 2;
  if (threshold === 0) return 0;
  for (const f of report.findings || []) {
    const rank = SEVERITY_RANK[f.severity] || 0;
    if (rank >= threshold) return 2;
  }
  return 0;
}

/* ---------------- Exports (exclusive create only) ---------------- */

const FILE_EXISTS_MSG = "File exists: choose another filename or delete it yourself.";

function isOurReportBasename(base) {
  return /^mc0de-secret-guard-report(\.[a-z0-9]+)?$/i.test(base) || /\.mc0de-sg-tmp-/i.test(base);
}

function isOurTempBasename(base) {
  return /^\.mc0de-sg-tmp-/i.test(base);
}

function assertSafeExportDestination(fullPath, { projectRoot }) {
  const resolved = path.resolve(fullPath);
  const base = path.basename(resolved);
  const parent = path.dirname(resolved);

  if (!fs.existsSync(parent)) {
    const e = new Error(`Output directory does not exist: ${sanitizeCliMessage(parent, projectRoot)}`);
    e.code = "ERR_OUT_DIR";
    throw e;
  }

  try {
    const pst = fs.lstatSync(parent);
    if (pst.isSymbolicLink()) {
      const e = new Error("Refusing to write into a symbolic-link output directory");
      e.code = "ERR_SYMLINK_OUT";
      throw e;
    }
  } catch (err) {
    if (err.code === "ERR_SYMLINK_OUT") throw err;
    throw err;
  }

  if (projectRoot && isPathInside(projectRoot, parent)) {
    try {
      assertContainedComponents(projectRoot, parent);
    } catch (err) {
      if (err.code === "ERR_SYMLINK" || err.code === "ERR_ESCAPE") {
        const e = new Error("Refusing export path that escapes project via symlink parents");
        e.code = "ERR_SYMLINK_OUT";
        throw e;
      }
    }
  }

  if (fs.existsSync(resolved)) {
    let st;
    try {
      st = fs.lstatSync(resolved);
    } catch (err) {
      throw err;
    }
    if (st.isDirectory()) {
      const e = new Error("Export path is a directory; provide a file path");
      e.code = "ERR_OUT_DIR";
      throw e;
    }
    const e = new Error(FILE_EXISTS_MSG);
    e.code = "ERR_EXISTS";
    throw e;
  }

  if (projectRoot && isPathInside(projectRoot, resolved) && !isOurReportBasename(base) && !isOurTempBasename(base)) {
    const e = new Error(
      `Refusing to write non-report path inside project: ${sanitizeCliMessage(base, projectRoot)}. Use a mc0de-secret-guard-report.* path.`
    );
    e.code = "ERR_SOURCE_OVERWRITE";
    throw e;
  }
  return { resolved };
}

function writeFileAtomicExclusive(fullPath, content, { projectRoot } = {}) {
  const gate = assertSafeExportDestination(fullPath, { projectRoot });
  const resolved = gate.resolved;
  const dir = path.dirname(resolved);
  const tmp = path.join(
    dir,
    `.mc0de-sg-tmp-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}-${path.basename(resolved)}`
  );
  let ownsTemp = false;
  const cleanupTmp = () => {
    if (!ownsTemp) return;
    ownsTemp = false;
    try {
      if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
    } catch {
      /* ignore */
    }
  };
  try {
    const fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600);
    ownsTemp = true;
    try {
      fs.writeFileSync(fd, content, "utf8");
    } finally {
      fs.closeSync(fd);
    }

    try {
      fs.linkSync(tmp, resolved);
      cleanupTmp();
    } catch (err) {
      if (err && err.code === "EEXIST") {
        cleanupTmp();
        const e = new Error(FILE_EXISTS_MSG);
        e.code = "ERR_EXISTS";
        throw e;
      }
      if (err && (err.code === "EPERM" || err.code === "ENOTSUP" || err.code === "EXDEV")) {
        try {
          const outFd = fs.openSync(resolved, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600);
          try {
            fs.writeFileSync(outFd, content, "utf8");
          } finally {
            fs.closeSync(outFd);
          }
          cleanupTmp();
        } catch (err2) {
          cleanupTmp();
          if (err2 && err2.code === "EEXIST") {
            const e = new Error(FILE_EXISTS_MSG);
            e.code = "ERR_EXISTS";
            throw e;
          }
          throw err2;
        }
      } else {
        cleanupTmp();
        throw err;
      }
    }
  } catch (err) {
    cleanupTmp();
    throw err;
  }
}

function resolveExportPath(output, format, projectRoot) {
  let target = output ? path.resolve(output) : path.resolve(process.cwd(), `mc0de-secret-guard-report.${format}`);
  try {
    if (fs.existsSync(target) && fs.lstatSync(target).isDirectory()) {
      target = path.join(target, `mc0de-secret-guard-report.${format}`);
    }
  } catch {
    /* ignore */
  }
  const base = path.basename(target);
  if (!path.extname(target) && !base.startsWith(".")) {
    target = target + "." + format;
  }
  return target;
}

function formatTxtReport(report) {
  const lines = [];
  lines.push(`${PRODUCT} v${VERSION}`);
  lines.push(`Schema: ${report.schema}`);
  lines.push(`Mode: ${report.mode}`);
  lines.push(`Status: ${report.status}`);
  lines.push(`Completed: ${report.completed ? "yes" : "no"}`);
  lines.push(`Generated: ${report.generatedAt}`);
  lines.push(`Rule registry: ${report.ruleRegistryVersion}`);
  lines.push("");
  lines.push("Summary");
  lines.push(`  Total: ${report.summary.total}`);
  for (const sev of ["HIGH", "MEDIUM", "LOW", "INFO"]) {
    lines.push(`  ${sev}: ${report.summary[sev] || 0}`);
  }
  if (report.incompleteReasons && report.incompleteReasons.length) {
    lines.push("");
    lines.push("Incomplete reasons:");
    for (const r of report.incompleteReasons) lines.push(`  - ${r}`);
  }
  lines.push("");
  lines.push("Findings (no secret values are included):");
  if (!report.findings.length) lines.push("  (none)");
  for (const f of report.findings) {
    lines.push(`- [${f.severity}] ${f.id} ${f.title}`);
    lines.push(`  path: ${f.path || "(n/a)"}  fileId: ${f.fileId || "(n/a)"}  line: ${f.line != null ? f.line : "(n/a)"}`);
    lines.push(`  ${f.explanation}`);
    lines.push(`  recommendation: ${f.recommendation}`);
  }
  lines.push("");
  lines.push("Limitations:");
  for (const l of report.limitations || []) lines.push(`  - ${l}`);
  lines.push("");
  lines.push("Privacy: Secret Guard never prints, masks, hashes, or encodes secret values.");
  return lines.join("\n") + "\n";
}

function formatCsvReport(report) {
  const rows = [["severity", "id", "category", "title", "path", "fileId", "line", "confidence", "recommendation"]];
  for (const f of report.findings) {
    rows.push([
      f.severity,
      f.id,
      f.category,
      f.title,
      f.path || "",
      f.fileId || "",
      f.line != null ? String(f.line) : "",
      f.confidence || "",
      f.recommendation || "",
    ]);
  }
  return rows.map((r) => r.map(csvProtect).join(",")).join("\n") + "\n";
}

function formatHtmlReport(report) {
  const safe = sanitizeReport(report);
  const rows = safe.findings
    .map(
      (f) => `<tr>
<td>${escapeHtml(f.severity)}</td>
<td>${escapeHtml(f.id)}</td>
<td>${escapeHtml(f.category)}</td>
<td>${escapeHtml(f.title)}</td>
<td>${escapeHtml(f.path || "")}</td>
<td>${escapeHtml(f.fileId || "")}</td>
<td>${escapeHtml(f.line != null ? String(f.line) : "")}</td>
<td>${escapeHtml(f.recommendation || "")}</td>
</tr>`
    )
    .join("\n");
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>${escapeHtml(PRODUCT)} report</title>
<style>
body{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:#071a35;color:#e8fff4;margin:0;padding:24px}
h1{color:#20e778;margin:0 0 8px}
.sub{color:#00c2ff;margin-bottom:24px}
table{border-collapse:collapse;width:100%;font-size:13px}
th,td{border:1px solid #1a3a5c;padding:8px;text-align:left;vertical-align:top}
th{background:#04101f;color:#20e778}
.badge{display:inline-block;padding:2px 8px;border:1px solid #20e778;color:#20e778;margin-right:8px}
.note{margin-top:24px;color:#9bb7a8;font-size:12px}
</style>
</head>
<body>
<h1>${escapeHtml(PRODUCT)} v${escapeHtml(VERSION)}</h1>
<div class="sub">${escapeHtml(HOMEPAGE)}</div>
<p>
<span class="badge">${escapeHtml(safe.status)}</span>
<span class="badge">mode:${escapeHtml(safe.mode)}</span>
<span class="badge">findings:${safe.summary.total}</span>
<span class="badge">completed:${safe.completed ? "yes" : "no"}</span>
</p>
<p>Potential exposure only — not confirmed compromise. Secret values are never included in this report.</p>
<table>
<thead><tr><th>Severity</th><th>ID</th><th>Category</th><th>Title</th><th>Path</th><th>File ID</th><th>Line</th><th>Recommendation</th></tr></thead>
<tbody>
${rows || '<tr><td colspan="8">(no findings)</td></tr>'}
</tbody>
</table>
<script type="application/json" id="report-data">${escapeJsonForScript(safe)}</script>
<p class="note">Self-contained report. No CDN. Generated ${escapeHtml(safe.generatedAt)}.</p>
</body>
</html>
`;
}

function exportReport(report, options) {
  const format = options.format;
  const projectRoot = options.projectRoot;
  if (!report.completed && !options.allowPartialExport) {
    const e = new Error("Incomplete scan; pass --allow-partial-export to write report files");
    e.code = "ERR_PARTIAL";
    throw e;
  }
  const target = resolveExportPath(options.output, format, projectRoot);
  if (projectRoot && isPathInside(projectRoot, target) && !isOurReportBasename(path.basename(target))) {
    const e = new Error(
      `Refusing to write non-report path inside project: ${path.basename(target)}. Use a mc0de-secret-guard-report.* path.`
    );
    e.code = "ERR_SOURCE_OVERWRITE";
    throw e;
  }
  let content = "";
  const safe = sanitizeReport(report);
  if (format === "json") content = JSON.stringify(safe, null, 2) + "\n";
  else if (format === "txt") content = formatTxtReport(safe);
  else if (format === "csv") content = formatCsvReport(safe);
  else if (format === "html") content = formatHtmlReport(report);
  else {
    const e = new Error(`Unsupported format: ${format}`);
    e.code = "ERR_FORMAT";
    throw e;
  }
  writeFileAtomicExclusive(target, content, { projectRoot });
  return { path: target, bytes: Buffer.byteLength(content, "utf8") };
}

function printTerminalReport(report, useColor) {
  console.log(colorize(`Status: ${report.status}`, report.completed ? ANSI.green : ANSI.yellow, useColor));
  console.log(`Mode: ${report.mode}  Duration: ${report.durationMs} ms  Rules: ${report.ruleRegistryVersion}`);
  console.log(
    `Findings: ${report.summary.total}  (HIGH ${report.summary.HIGH} · MEDIUM ${report.summary.MEDIUM} · LOW ${report.summary.LOW} · INFO ${report.summary.INFO})`
  );
  if (!report.completed) {
    console.log(colorize(`Incomplete: ${(report.incompleteReasons || []).join(", ") || "unknown"}`, ANSI.yellow, useColor));
  }
  console.log("");
  const show = (report.findings || []).slice(0, 25);
  for (const f of show) {
    const sevColor = f.severity === "HIGH" ? ANSI.red : f.severity === "MEDIUM" ? ANSI.yellow : ANSI.dim;
    console.log(colorize(`[${f.severity}]`, sevColor, useColor), f.id, f.title);
    console.log(`  ${f.path || "(n/a)"}${f.line != null ? ":" + f.line : ""}  fileId=${f.fileId || "n/a"}`);
    console.log(colorize(`  ${f.recommendation}`, ANSI.dim, useColor));
  }
  if ((report.findings || []).length > show.length) {
    console.log(colorize(`… ${report.findings.length - show.length} more findings (export a report for the full list)`, ANSI.dim, useColor));
  }
  console.log("");
  console.log(colorize("Privacy: secret values are never printed, masked, hashed, or encoded.", ANSI.dim, useColor));
}

/* ---------------- CLI ---------------- */

function parseArgs(argv) {
  const flags = {
    mode: null,
    output: null,
    format: null,
    include: [],
    exclude: [],
    maxFiles: DEFAULTS.maxFiles,
    maxDepth: DEFAULTS.maxDepth,
    maxDirs: DEFAULTS.maxDirs,
    maxEntries: DEFAULTS.maxEntries,
    maxFileRead: DEFAULTS.maxFileRead,
    maxTotalRead: DEFAULTS.maxTotalRead,
    timeoutSec: DEFAULTS.timeoutSec,
    maxFindings: DEFAULTS.maxFindings,
    includeGenerated: false,
    respectGitignore: true,
    allowPartialExport: false,
    failOn: DEFAULTS.failOn,
    quiet: false,
    json: false,
    noColor: false,
    help: false,
    version: false,
  };
  const positional = [];
  const needValue = (opt, i) => {
    if (i + 1 >= argv.length || String(argv[i + 1]).startsWith("--")) {
      throw new Error(`Missing value for ${opt}`);
    }
    return argv[i + 1];
  };
  const needInt = (opt, i) => {
    const raw = needValue(opt, i);
    if (!/^-?\d+$/.test(String(raw))) throw new Error(`Invalid integer for ${opt}`);
    return Number(raw);
  };

  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--help" || a === "-h") flags.help = true;
    else if (a === "--version" || a === "-v") flags.version = true;
    else if (a === "--json") flags.json = true;
    else if (a === "--quiet" || a === "-q") flags.quiet = true;
    else if (a === "--no-color") flags.noColor = true;
    else if (a === "--allow-partial-export") flags.allowPartialExport = true;
    else if (a === "--include-generated") flags.includeGenerated = true;
    else if (a === "--no-gitignore") flags.respectGitignore = false;
    else if (a === "--output" || a === "--out") {
      flags.output = needValue(a, i);
      i += 1;
    } else if (a === "--format") {
      flags.format = String(needValue(a, i)).toLowerCase();
      i += 1;
    } else if (a === "--include") {
      flags.include.push(needValue(a, i));
      i += 1;
    } else if (a === "--exclude") {
      flags.exclude.push(needValue(a, i));
      i += 1;
    } else if (a === "--max-files") {
      flags.maxFiles = needInt(a, i);
      i += 1;
    } else if (a === "--max-depth") {
      flags.maxDepth = needInt(a, i);
      i += 1;
    } else if (a === "--max-file-size") {
      flags.maxFileRead = needInt(a, i);
      i += 1;
    } else if (a === "--max-total-read") {
      flags.maxTotalRead = needInt(a, i);
      i += 1;
    } else if (a === "--timeout") {
      flags.timeoutSec = needInt(a, i);
      i += 1;
    } else if (a === "--fail-on") {
      flags.failOn = String(needValue(a, i)).toLowerCase();
      i += 1;
    } else if (a.startsWith("--")) {
      throw new Error("Unknown option");
    } else {
      positional.push(a);
    }
  }

  requireInt("--max-files", flags.maxFiles, { min: 1 });
  requireInt("--max-depth", flags.maxDepth, { min: 1 });
  requireInt("--max-file-size", flags.maxFileRead, { min: 1 });
  requireInt("--max-total-read", flags.maxTotalRead, { min: 1 });
  requireInt("--timeout", flags.timeoutSec, { min: 1 });

  if (flags.format && !["html", "json", "csv", "txt"].includes(flags.format)) {
    throw new Error("Unsupported format");
  }
  if (flags.failOn && !Object.prototype.hasOwnProperty.call(FAIL_ON_RANK, flags.failOn)) {
    throw new Error("Unsupported --fail-on value");
  }
  if (flags.format && !flags.output) {
    throw new Error("--format requires --output");
  }
  if (flags.output && !flags.format && !flags.json) {
    const ext = path.extname(flags.output).toLowerCase().replace(".", "");
    if (["html", "json", "csv", "txt"].includes(ext)) flags.format = ext;
    else throw new Error("--output requires --format (or a .html/.json/.csv/.txt extension)");
  }

  let mode = null;
  let project = null;
  const pos = positional.slice();
  if (pos.length && ["quick", "full", "release"].includes(String(pos[0]).toLowerCase())) {
    mode = String(pos.shift()).toLowerCase();
  }
  if (pos.length) project = pos.shift();
  if (pos.length) {
    throw new Error("Unexpected extra arguments");
  }
  flags.mode = mode;
  return { flags, project };
}


function printHelp() {
  console.log(`${PRODUCT} v${VERSION}

Usage:
  node mc0de-secret-guard.cjs
  node mc0de-secret-guard.cjs [path]
  node mc0de-secret-guard.cjs quick|full|release [path]

Options:
  --format <html|json|csv|txt>   Requires --output
  --output <path>                Report output file
  --json                         JSON on stdout only (diagnostics on stderr)
  --quiet                        Less terminal noise
  --no-color                     Disable ANSI colors (also honors NO_COLOR)
  --include <pattern>            Repeatable include glob
  --exclude <pattern>            Repeatable exclude glob (wins over force-inspect)
  --include-generated            Include default-excluded generated dirs (not symlinks)
  --no-gitignore                 Do not apply .gitignore / .mc0deignore
  --max-files <n>                Default ${DEFAULTS.maxFiles}
  --max-depth <n>                Default ${DEFAULTS.maxDepth}
  --max-file-size <bytes>        Per-file read cap (default ${DEFAULTS.maxFileRead})
  --max-total-read <bytes>       Cumulative read cap (default ${DEFAULTS.maxTotalRead})
  --timeout <seconds>            Scan deadline (default ${DEFAULTS.timeoutSec})
  --fail-on <high|medium|low|none>  Default medium
  --allow-partial-export         Allow writing reports for incomplete scans
  -h, --help                     Show help
  -v, --version                  Show version

Internal budgets: max dirs ${DEFAULTS.maxDirs}, max entries ${DEFAULTS.maxEntries}, max findings ${DEFAULTS.maxFindings}.

Exit codes:
  0  Clean — complete; no findings at/above --fail-on
  1  Invalid args, fatal error, or export failure
  2  Findings at/above threshold, or incomplete scan
  130 Interrupted (Ctrl+C); no partial export is written

Precedence:
  Default mode is full; default path is current directory.
  --exclude and default directory excludes apply before analysis; --include filters kept files.
  .env / private-key / credential files are inspected even when gitignored unless explicitly --exclude'd.
  Explicit exclusions are disclosed in report scope.
  --include-generated re-includes default-excluded trees; never follows symlinks.

Privacy:
  Never prints, masks, hashes, or encodes secret values in terminal, errors, or exports.
`);
}


function ask(rl, question) {
  return new Promise((resolve) => rl.question(question, resolve));
}

async function interactiveMain(flags) {
  const useColor = colorEnabled(flags);
  printBanner(useColor);
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  try {
    console.log("1. Quick Secret Scan");
    console.log("2. Full Secret Scan");
    console.log("3. Release Secret Scan");
    console.log("4. Help and Usage");
    console.log("5. Exit");
    const choice = String(await ask(rl, "\nSelect option [1-5]: ")).trim();
    if (choice === "5" || choice.toLowerCase() === "exit") return 0;
    if (choice === "4") {
      printHelp();
      return 0;
    }
    const mode = choice === "1" ? "quick" : choice === "3" ? "release" : choice === "2" ? "full" : null;
    if (!mode) {
      console.error("Invalid selection.");
      return 1;
    }
    const p = String(await ask(rl, "Project path [.] : ")).trim() || ".";
    let format = String(await ask(rl, "Export format html|json|csv|txt|none [none]: ")).trim().toLowerCase() || "none";
    let output = null;
    if (format !== "none") {
      if (!["html", "json", "csv", "txt"].includes(format)) {
        console.error("Unsupported format.");
        return 1;
      }
      output =
        String(await ask(rl, `Output path [./mc0de-secret-guard-report.${format}]: `)).trim() ||
        `./mc0de-secret-guard-report.${format}`;
    } else format = null;
    const report = await runScan(p, { ...flags, mode, output, format });
    printTerminalReport(report, useColor);
    if (format && output) {
      try {
        const saved = exportReport(report, {
          format,
          output,
          allowPartialExport: flags.allowPartialExport,
          projectRoot: path.resolve(p),
        });
        console.log(colorize(`Wrote ${saved.path} (${formatBytes(saved.bytes)})`, ANSI.green, useColor));
      } catch (err) {
        console.error(sanitizeCliMessage(err.message));
        return 1;
      }
    }
    return exitCodeForReport(report, flags.failOn || DEFAULTS.failOn);
  } finally {
    rl.close();
  }
}

async function main() {
  let parsed;
  try {
    parsed = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(sanitizeCliMessage(err.message));
    process.exitCode = 1;
    return;
  }
  const { flags, project } = parsed;
  if (flags.help) {
    printHelp();
    return;
  }
  if (flags.version) {
    console.log(VERSION);
    return;
  }

  const isTTY = process.stdin.isTTY && process.stdout.isTTY;
  if (!project && !flags.mode && isTTY && !flags.json && !flags.format && !flags.output) {
    const code = await interactiveMain(flags);
    process.exitCode = code;
    return;
  }

  const mode = flags.mode || "full";
  const target = project || ".";
  const useColor = colorEnabled(flags);
  if (!flags.json && !flags.quiet) printBanner(useColor);

  let cancelled = false;
  const onSigIntMain = () => { cancelled = true; };
  process.on("SIGINT", onSigIntMain);
  const report = await runScan(target, { ...flags, mode });
  process.removeListener("SIGINT", onSigIntMain);

  if (cancelled || (report.incompleteReasons || []).includes("cancelled")) {
    process.exitCode = 130;
    if (!flags.json) console.error("Interrupted.");
    return;
  }

  if (flags.json) {
    process.stdout.write(JSON.stringify(report, null, 2) + "\n");
  } else if (!flags.quiet) {
    printTerminalReport(report, useColor);
  }

  if (flags.format && flags.output) {
    try {
      let root = path.resolve(target);
      try {
        root = fs.realpathSync(root);
      } catch {
        /* ignore */
      }
      const saved = exportReport(report, {
        format: flags.format,
        output: flags.output,
        allowPartialExport: flags.allowPartialExport,
        projectRoot: root,
      });
      if (!flags.json && !flags.quiet) {
        console.log(colorize(`Wrote ${path.basename(saved.path)} (${formatBytes(saved.bytes)})`, ANSI.green, useColor));
      }
    } catch (err) {
      console.error(sanitizeCliMessage(err.message, path.resolve(target)));
      process.exitCode = 1;
      return;
    }
  }

  process.exitCode = exitCodeForReport(report, flags.failOn || DEFAULTS.failOn);
}

if (require.main === module) {
  main().catch((err) => {
    console.error(sanitizeCliMessage(err && err.message ? err.message : String(err)));
    process.exitCode = 1;
  });
}

module.exports = {
  keyHasCredentialKeyword,
  isSuppressedAssignmentValue,
  isPlainLowercaseWordsValue,
  isAwsAccessKeyIdValue,
  isSpecificSignatureRule,
  VERSION,
  PRODUCT,
  JSON_SCHEMA,
  RULE_REGISTRY_VERSION,
  DEFAULTS,
  ASCII_BANNER,
  RULES,
  parseArgs,
  runScan,
  exportReport,
  sanitizeReport,
  redactAbsolutePaths,
  sanitizeCliMessage,
  escapeHtml,
  escapeJsonForScript,
  csvProtect,
  formatTxtReport,
  formatCsvReport,
  formatHtmlReport,
  exitCodeForReport,
  globToRegExp,
  parseIgnoreContent,
  matchIgnoreRules,
  openNoFollow,
  isPathInside,
  relativeDisplayPath,
  isSensitiveBasename,
  writeFileAtomicExclusive,
  traverseProject,
  createBudget,
  checkDeadline,
  markLimit,
  readFileSafe,
  assertContainedComponents,
  assertSafeExportDestination,
  isOurReportBasename,
  iterateDirentsBounded,
  maybeYield,
  yieldToEventLoop,
  verifyOpenedFdInside,
  shannonEntropy,
  opaqueFileId,
  scanTextForSecrets,
  createFindingCollector,
  rulesForMode,
  FILE_EXISTS_MSG,
  SEVERITY_RANK,
  FAIL_ON_RANK,
  isPlaceholderValue,
  safePathLabel,
  pathLooksUnsafe,
};
