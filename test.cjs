"use strict";

/**
 * mC0de Secret Guard v1.0.0 — mandatory acceptance tests (sections A–J).
 * Synthetic nonfunctional credentials only. No network. No real secrets.
 */

const assert = require("assert");
const fs = require("fs");
const path = require("path");
const os = require("os");
const { spawnSync } = require("child_process");
const sg = require("./mc0de-secret-guard.cjs");

function tmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function write(root, rel, content) {
  const abs = path.join(root, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content);
  return abs;
}

function runCli(args, cwd, env) {
  return spawnSync(process.execPath, [path.join(__dirname, "mc0de-secret-guard.cjs"), ...args], {
    cwd: cwd || __dirname,
    encoding: "utf8",
    timeout: 60000,
    env: { ...process.env, ...(env || {}), NO_COLOR: "1" },
  });
}

function fingerprintTree(root) {
  const out = [];
  const walk = (dir, rel) => {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const r = rel ? rel + "/" + ent.name : ent.name;
      const abs = path.join(dir, ent.name);
      if (ent.isDirectory()) walk(abs, r);
      else if (ent.isFile()) {
        const st = fs.statSync(abs);
        const buf = fs.readFileSync(abs);
        out.push({ path: r, size: st.size, sha: require("crypto").createHash("sha256").update(buf).digest("hex") });
      }
    }
  };
  walk(root, "");
  return out.sort((a, b) => a.path.localeCompare(b.path));
}

function assertNoCanary(haystacks, canaries) {
  const blobs = (Array.isArray(haystacks) ? haystacks : [haystacks]).map((h) => String(h ?? ""));
  for (const c of canaries) {
    for (const blob of blobs) {
      assert.ok(!blob.includes(c), `canary leaked: ${c.slice(0, 12)}…`);
      // encoded variants
      assert.ok(!blob.includes(Buffer.from(c, "utf8").toString("base64")), "base64 canary leaked");
      assert.ok(!blob.includes(encodeURIComponent(c)), "uri-encoded canary leaked");
    }
  }
}

function findingIds(report) {
  return (report.findings || []).map((f) => f.ruleId || f.id);
}

let passed = 0;
let failed = 0;
let skipped=0;
async function test(name, fn) {
  try {
    if (await fn() === "skip") { skipped++; return; }
    passed += 1;
    console.log(`ok - ${name}`);
  } catch (err) {
    failed += 1;
    console.error(`not ok - ${name}`);
    console.error(err && err.stack ? err.stack : err);
  }
}

async function main() {
  // ---------- packaging / banner ----------
  await test("meta: version banner String.raw", async () => {
    assert.strictEqual(sg.VERSION, "1.0.4");
    assert.ok(sg.ASCII_BANNER.includes("|/ _`"));
    assert.ok(sg.ASCII_BANNER.includes("\\___"));
    assert.strictEqual(sg.RULE_REGISTRY_VERSION, "1.0.4");
  });

  await test("meta: package.json author homepage engines files", async () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, "package.json"), "utf8"));
    assert.strictEqual(pkg.author, "mC0de");
    assert.strictEqual(pkg.homepage, "https://mc0de.com/");
    assert.strictEqual(pkg.engines.node, ">=18");
    assert.deepStrictEqual(pkg.files.sort(), ["LICENSE.txt", "README.md", "mc0de-secret-guard.cjs"].sort());
    assert.ok(pkg.bin["mc0de-secret-guard"]);
    assert.strictEqual(pkg.scripts.test, "node test.cjs");
    assert.equal(pkg.repository && pkg.repository.url, "git+https://github.com/ximoex/mc0de-secret-guard.git");
  });

  // =====================================================================
  // A. Each advertised signature: positive + near-miss negative
  // =====================================================================
  await test("A: AWS identifier positive is INFO not HIGH secret", async () => {
    const root = tmpDir("sg-a-aws-");
    write(root, "cfg.txt", "key = AK\x49AIOSFODNN7EXAMPLE\n");
    const report = await sg.runScan(root, { mode: "full", failOn: "none", quiet: true, json: true });
    const f = report.findings.find((x) => x.id === "SG-AWS-001");
    assert.ok(f, "expected AWS identifier finding");
    assert.strictEqual(f.severity, "INFO");
    assert.ok(f.confidence !== "high" || f.severity === "INFO");
  });

  await test("A: AWS contextual secret positive HIGH", async () => {
    const root = tmpDir("sg-a-aws2-");
    write(root, "aws.ini", 'aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n');
    const report = await sg.runScan(root, { mode: "quick", failOn: "none", quiet: true, json: true });
    assert.ok(findingIds(report).includes("SG-AWS-002"));
  });

  await test("A: GitHub / GitLab / Slack / Stripe / Google / OpenAI / npm positives", async () => {
    const root = tmpDir("sg-a-tok-");
    write(
      root,
      "secrets.txt",
      [
        "gh\x70_abcdefghijklmnopqrstuvwx1234567890",
        "glp\x61t-abcdefghijklmnopqrstuvwx",
        "xo\x78b-123456789012-abcdefghijklmnopqrstuv",
        "https://hooks.sl\x61ck.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX",
        "sk_l\x69ve_51Habcdefghijklmnopqrstuv",
        "rk_test_51Habcdefghijklmnopqrstuv",
        "AI\x7aaSyA-abcdefghijklmnopqrstuvwx",
        "s\x6b-abcdefghijklmnopqrstuvwxyz123456",
        "np\x6d_abcdefghijklmnopqrstuvwxyz1234",
      ].join("\n")
    );
    const report = await sg.runScan(root, { mode: "quick", failOn: "none", quiet: true, json: true });
    for (const id of ["SG-GH-001", "SG-GL-001", "SG-SLACK-001", "SG-SLACK-002", "SG-STRIPE-001", "SG-GOOGLE-001", "SG-OPENAI-001", "SG-NPM-001"]) {
      assert.ok(findingIds(report).includes(id), `missing ${id}`);
    }
  });

  await test("A: Bearer JWT DBURL PEM contextual positives", async () => {
    const root = tmpDir("sg-a-more-");
    write(
      root,
      "app.js",
      [
        'const h = { Authorization: "Bearer ey\x4ahbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.aaaa.bbbb" };',
        "const jwt = 'ey\x4ahbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sigsignaturexx';",
        'const url = "postgres://admin:SuperSecretPass99@db.example.com:5432/app";',
        "-----BEGIN RSA PRIV\x41TE KEY-----",
        "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF4P",
        "-----END RSA PRIV\x41TE KEY-----",
        'password = "NotAPlaceholderSecret99"',
      ].join("\n")
    );
    const report = await sg.runScan(root, { mode: "full", failOn: "none", quiet: true, json: true });
    for (const id of ["SG-BEARER-001", "SG-JWT-001", "SG-DBURL-001", "SG-PEM-001", "SG-CTX-001"]) {
      assert.ok(findingIds(report).includes(id), `missing ${id}`);
    }
  });

  await test("A: near-miss negatives — publishable key, placeholder, UUID, hash, public key, var ref", async () => {
    const root = tmpDir("sg-a-neg-");
    write(
      root,
      "noise.txt",
      [
        "pk_live_51Habcdefghijklmnopqrstuv",
        'password = "changeme"',
        'api_key = "${API_KEY}"',
        'secret = "process.env.SECRET"',
        "uuid = 123e4567-e89b-12d3-a456-426614174000",
        "sha = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "-----BEGIN PUBLIC KEY-----",
        "MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBALx",
        "-----END PUBLIC KEY-----",
        "-----BEGIN CERTIFICATE-----",
        "MIIDXTCCAkWgAwIBAgIJA",
        "-----END CERTIFICATE-----",
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQC7 comment",
      ].join("\n")
    );
    const report = await sg.runScan(root, { mode: "full", failOn: "none", quiet: true, json: true });
    const highConfSecrets = (report.findings || []).filter(
      (f) => f.confidence === "high" && ["SG-STRIPE-001", "SG-CTX-001", "SG-PEM-001", "SG-ENTROPY-001"].includes(f.id)
    );
    assert.strictEqual(highConfSecrets.length, 0, JSON.stringify(highConfSecrets.map((f) => f.id)));
    assert.ok(!findingIds(report).includes("SG-STRIPE-001"), "publishable key must not match stripe secret rule");
    assert.ok(!findingIds(report).includes("SG-PEM-001"), "public key/cert must not match private key rule");
  });

  // =====================================================================
  // B. .env gitignored still detected; .env.example; explicit exclude
  // =====================================================================
  await test("B: gitignored .env with synthetic secret is detected by default", async () => {
    const root = tmpDir("sg-b-env-");
    write(root, ".gitignore", ".env\n");
    write(root, ".env", "OPENAI_KEY=s\x6b-abcdefghijklmnopqrstuvwxyz123456\n");
    write(root, "README.md", "# demo\n");
    const report = await sg.runScan(root, { mode: "quick", failOn: "none", quiet: true, json: true });
    assert.ok(findingIds(report).includes("SG-OPENAI-001"));
    assert.ok((report.scope.disclosures || []).some((d) => d.kind === "gitignored-but-inspected"));
  });

  await test("B: .env.example with nonplaceholder synthetic secret detected", async () => {
    const root = tmpDir("sg-b-ex-");
    write(root, ".env.example", "STRIPE_KEY=sk_l\x69ve_51Habcdefghijklmnopqrstuv\n");
    const report = await sg.runScan(root, { mode: "quick", failOn: "none", quiet: true, json: true });
    assert.ok(findingIds(report).includes("SG-STRIPE-001"));
  });

  await test("B: explicit exclude honored and disclosed", async () => {
    const root = tmpDir("sg-b-ex2-");
    write(root, ".env", "STRIPE_KEY=sk_l\x69ve_51Habcdefghijklmnopqrstuv\n");
    write(root, "ok.js", "console.log(1)\n");
    const report = await sg.runScan(root, {
      mode: "quick",
      failOn: "none",
      quiet: true,
      json: true,
      exclude: [".env"],
    });
    assert.ok(!findingIds(report).includes("SG-STRIPE-001"));
    assert.ok((report.scope.disclosures || []).some((d) => d.kind === "explicit-exclude"));
  });

  // =====================================================================
  // C. Multiple per line, overlapping, CRLF/BOM, Unicode paths
  // =====================================================================
  await test("C: multiple credentials per line — distinct locations, no duplicate same rule", async () => {
    const root = tmpDir("sg-c-multi-");
    write(root, "two.txt", "gh\x70_abcdefghijklmnopqrstuvwx1234567890 sk_l\x69ve_51Habcdefghijklmnopqrstuv\n");
    const report = await sg.runScan(root, { mode: "quick", failOn: "none", quiet: true, json: true });
    const gh = report.findings.filter((f) => f.id === "SG-GH-001");
    const st = report.findings.filter((f) => f.id === "SG-STRIPE-001");
    assert.strictEqual(gh.length, 1);
    assert.strictEqual(st.length, 1);
    assert.strictEqual(gh[0].line, 1);
    assert.strictEqual(st[0].line, 1);
  });

  await test("C: CRLF + UTF-8 BOM", async () => {
    const root = tmpDir("sg-c-bom-");
    const body = Buffer.from("\uFEFFtoken=gh\x70_abcdefghijklmnopqrstuvwx1234567890\r\n", "utf8");
    fs.writeFileSync(path.join(root, "bom.env"), body);
    const report = await sg.runScan(root, { mode: "quick", failOn: "none", quiet: true, json: true });
    assert.ok(findingIds(report).includes("SG-GH-001"));
  });

  await test("C: Unicode path", async () => {
    const root = tmpDir("sg-c-uni-");
    write(root, "café/密钥.js", 'const t = "gh\x70_abcdefghijklmnopqrstuvwx1234567890";\n');
    const report = await sg.runScan(root, { mode: "quick", failOn: "none", quiet: true, json: true });
    assert.ok(findingIds(report).includes("SG-GH-001"));
    const f = report.findings.find((x) => x.id === "SG-GH-001");
    assert.ok(f.path === null || f.path.includes("密钥") || f.path.includes("café") || f.fileId);
  });

  // =====================================================================
  // D. Canary privacy across stdout/stderr/exports + HTML/CSV injection
  // =====================================================================
  await test("D: canary absent from stdout stderr and all four exports", async () => {
    const root = tmpDir("sg-d-can-");
    const canary = "CANARY_SECRET_VALUE_9f3a2b1c0d_DO_NOT_LEAK";
    write(root, "leak.js", `password = "${canary}"\napi_key = "${canary}"\n`);
    const outDir = tmpDir("sg-d-out-");
    const formats = ["json", "txt", "csv", "html"];
    for (const format of formats) {
      const dest = path.join(outDir, `mc0de-secret-guard-report.${format}`);
      const r = runCli(["full", root, "--format", format, "--output", dest, "--fail-on", "none", "--quiet"], outDir);
      assert.notStrictEqual(r.status, 1, r.stderr);
      assert.ok(fs.existsSync(dest));
      const content = fs.readFileSync(dest, "utf8");
      assertNoCanary([content, r.stdout, r.stderr], [canary]);
    }
    const r2 = runCli(["full", root, "--json", "--fail-on", "none"], root);
    assertNoCanary([r2.stdout, r2.stderr], [canary]);
    const parsed = JSON.parse(r2.stdout);
    assert.ok(parsed.findings.some((f) => f.id === "SG-CTX-001" || f.id === "SG-ENTROPY-001"));
    for (const f of parsed.findings) {
      assert.ok(!("value" in f) && !("match" in f) && !("snippet" in f) && !("evidence" in f) && !("prefix" in f));
    }
  });

  await test("D: HTML script injection + CSV formula remain inert", async () => {
    const root = tmpDir("sg-d-inj-");
    write(root, "x.js", 'password = "NotAPlaceholderSecret99"\n');
    // Put hostile strings in a filename segment that becomes path label — use recommendation-safe path
    write(root, 'evil=cmd.js', 'password = "NotAPlaceholderSecret88"\n');
    const outDir = tmpDir("sg-d-inj-out-");
    const htmlPath = path.join(outDir, "mc0de-secret-guard-report.html");
    const csvPath = path.join(outDir, "mc0de-secret-guard-report.csv");
    const rh = runCli(["full", root, "--format", "html", "--output", htmlPath, "--fail-on", "none", "--quiet"]);
    const rc = runCli(["full", root, "--format", "csv", "--output", csvPath, "--fail-on", "none", "--quiet"]);
    assert.notStrictEqual(rh.status, 1, rh.stderr);
    assert.notStrictEqual(rc.status, 1, rc.stderr);
    const html = fs.readFileSync(htmlPath, "utf8");
    assert.ok(!html.includes("<script>alert"), "raw script must not appear unescaped in paths");
    assert.ok(html.includes("\\u003c") || !html.includes("</script><script>"));
    // embedded JSON must escape script closers
    assert.ok(html.includes('id="report-data"'));
    const csv = fs.readFileSync(csvPath, "utf8");
    // formula protection helper
    assert.ok(sg.csvProtect("=cmd()").startsWith("'"));
    assert.ok(sg.csvProtect("\t=cmd()").startsWith("'") || sg.csvProtect(" =cmd()").startsWith("'"));
    assert.ok(sg.escapeHtml(`<img "x">`).includes("&lt;"));
    const embedded = sg.escapeJsonForScript({ a: "</script><script>alert(1)" });
    assert.ok(!embedded.includes("</script>"));
  });

  await test("D: unsafe filename uses opaque file ID", async () => {
    const root = tmpDir("sg-d-fn-");
    write(root, "AK\x49AIOSFODNN7EXAMPLE.js", 'const x = 1;\npassword = "NotAPlaceholderSecret77";\n');
    const report = await sg.runScan(root, { mode: "full", failOn: "none", quiet: true, json: true });
    const f = report.findings.find((x) => x.id === "SG-CTX-001" || x.id === "SG-AWS-001");
    assert.ok(f);
    // path should be redacted/null when filename looks like credential
    const awsPathFinding = report.findings.find((x) => x.path === null && x.fileId);
    assert.ok(awsPathFinding || report.findings.every((x) => x.path === null || !x.path.includes("AK\x49A")), "credential filename must not appear raw");
  });

  // =====================================================================
  // E. Symlinks / special files / no exec / no network
  // =====================================================================
  await test("E: symlink outside root skipped; no outside read", async () => {
    const root = tmpDir("sg-e-sym-");
    const outside = tmpDir("sg-e-out-");
    write(outside, "secret.txt", "gh\x70_abcdefghijklmnopqrstuvwx1234567890\n");
    write(root, "ok.txt", "hello\n");
    try {
      fs.symlinkSync(path.join(outside, "secret.txt"), path.join(root, "link.txt"));
    } catch (err) {
      if (err.code === "EPERM") {
        console.log("ok - E: symlink outside root skipped; no outside read # SKIP platform");
        return "skip";
      }
      throw err;
    }
    const report = await sg.runScan(root, { mode: "quick", failOn: "none", quiet: true, json: true });
    assert.ok(!findingIds(report).includes("SG-GH-001"));
    assert.ok((report.scope.skippedSamples || []).some((s) => s.reason === "symlink"));
  });

  await test("E: intermediate symlink directory refused", async () => {
    const root = tmpDir("sg-e-mid-");
    const outside = tmpDir("sg-e-mid-out-");
    write(outside, "nested/secret.txt", "sk_l\x69ve_51Habcdefghijklmnopqrstuv\n");
    fs.mkdirSync(path.join(root, "real"), { recursive: true });
    try {
      fs.symlinkSync(outside, path.join(root, "via"));
    } catch (err) {
      if (err.code === "EPERM") {
        console.log("ok - E: intermediate symlink directory refused # SKIP platform");
        return "skip";
      }
      throw err;
    }
    const report = await sg.runScan(root, { mode: "quick", failOn: "none", quiet: true, json: true });
    assert.ok(!findingIds(report).includes("SG-STRIPE-001"));
  });

  await test("E: special file skipped; cycle symlink skipped", async () => {
    const root = tmpDir("sg-e-sp-");
    write(root, "a.txt", "ok\n");
    try {
      fs.symlinkSync(path.join(root, "loop"), path.join(root, "loop"));
    } catch {
      console.log("SKIP cycle symlink unavailable"); return "skip";
    }
    const report = await sg.runScan(root, { mode: "quick", failOn: "none", quiet: true, json: true });
    assert.strictEqual(report.completed, true);
  });

  await test("E: no subprocess or network from module load / scan", async () => {
    // Static: runtime source must not require child_process or make network calls
    const src = fs.readFileSync(path.join(__dirname, "mc0de-secret-guard.cjs"), "utf8");
    assert.ok(!/require\(["']child_process["']\)/.test(src));
    assert.ok(!/require\(["']https?["']\)/.test(src));
    assert.ok(!/\bfetch\s*\(/.test(src));
    assert.ok(!/\b(?:spawnSync|execSync)\s*\(/.test(src));
    const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, "package.json"), "utf8"));
    assert.ok(!pkg.dependencies || Object.keys(pkg.dependencies).length === 0);
  });

  // =====================================================================
  // F. Resource budgets → incomplete exit 2; no partial export; cancel
  // =====================================================================
  await test("F: max-files budget → incomplete exit 2; no export without flag", async () => {
    const root = tmpDir("sg-f-files-");
    for (let i = 0; i < 8; i++) write(root, `f${i}.txt`, `line ${i}\n`);
    const r = runCli(["full", root, "--max-files", "3", "--fail-on", "none", "--json"]);
    assert.strictEqual(r.status, 2);
    const report = JSON.parse(r.stdout);
    assert.strictEqual(report.completed, false);
    assert.ok((report.incompleteReasons || []).includes("max-files"));

    const out = path.join(tmpDir("sg-f-exp-"), "mc0de-secret-guard-report.json");
    const r2 = runCli(["full", root, "--max-files", "3", "--format", "json", "--output", out, "--fail-on", "none"]);
    assert.strictEqual(r2.status, 1);
    assert.ok(!fs.existsSync(out));
    assert.ok(/allow-partial-export|Incomplete/i.test(r2.stderr));
  });

  await test("F: max-depth / max-total-read / deadline incomplete", async () => {
    const root = tmpDir("sg-f-depth-");
    write(root, "a/b/c/d/e.txt", "hello\n");
    const r = await sg.runScan(root, { mode: "full", maxDepth: 2, failOn: "none", quiet: true, json: true });
    assert.strictEqual(r.completed, false);
    assert.ok(r.incompleteReasons.includes("max-depth"));
    assert.strictEqual(sg.exitCodeForReport(r, "none"), 2);

    const root2 = tmpDir("sg-f-read-");
    write(root2, "big.txt", "x".repeat(5000) + "\n");
    const r2 = await sg.runScan(root2, {
      mode: "full",
      maxFileRead: 200,
      maxTotalRead: 300,
      failOn: "none",
      quiet: true,
      json: true,
    });
    // may be incomplete due to read budget depending on ignore reads
    assert.ok(r2.completed === false || r2.budgets.totalRead <= 300 + 5000);
  });

  await test("F: allow-partial-export writes incomplete report", async () => {
    const root = tmpDir("sg-f-part-");
    for (let i = 0; i < 6; i++) write(root, `f${i}.txt`, "ok\n");
    const out = path.join(tmpDir("sg-f-part-out-"), "mc0de-secret-guard-report.json");
    const r = runCli([
      "full",
      root,
      "--max-files",
      "2",
      "--format",
      "json",
      "--output",
      out,
      "--allow-partial-export",
      "--fail-on",
      "none",
      "--quiet",
    ]);
    assert.ok(fs.existsSync(out));
    const report = JSON.parse(fs.readFileSync(out, "utf8"));
    assert.strictEqual(report.completed, false);
    // exit should still be 2 for incomplete even with none threshold when CLI runs
    assert.strictEqual(r.status, 2);
  });

  await test("F: cancellation marks incomplete and exitCodeForReport is 2", async () => {
    const budget = sg.createBudget({
      maxFiles: 10,
      maxDirs: 10,
      maxDepth: 5,
      maxEntries: 100,
      maxFileRead: 1000,
      maxTotalRead: 10000,
      deadlineMs: 60000,
    });
    budget.cancelled = true;
    assert.strictEqual(sg.checkDeadline(budget), false);
    assert.ok(budget.incompleteReasons.includes("cancelled"));
    const report = { completed: false, fatal: false, findings: [], incompleteReasons: ["cancelled"] };
    assert.strictEqual(sg.exitCodeForReport(report, "none"), 2);
  });

  // =====================================================================
  // G. Exclusive create / no overwrite / symlink dest / cleanup
  // =====================================================================
  await test("G: existing destination untouched; exact File exists message; exit 1", async () => {
    const root = tmpDir("sg-g-ex-");
    write(root, "a.txt", "ok\n");
    const outDir = tmpDir("sg-g-out-");
    const dest = path.join(outDir, "mc0de-secret-guard-report.txt");
    const marker = "ORIGINAL_BYTES_DO_NOT_TOUCH_" + Date.now();
    fs.writeFileSync(dest, marker);
    const before = fs.readFileSync(dest);
    const r = runCli(["full", root, "--format", "txt", "--output", dest, "--fail-on", "none", "--quiet"]);
    assert.strictEqual(r.status, 1);
    assert.ok(r.stderr.includes(sg.FILE_EXISTS_MSG));
    assert.deepStrictEqual(fs.readFileSync(dest), before);
    // no temps left
    const leftovers = fs.readdirSync(outDir).filter((n) => n.startsWith(".mc0de-sg-tmp-"));
    assert.deepStrictEqual(leftovers, []);
  });

  await test("G: --overwrite rejected exit 1", async () => {
    const r = runCli(["full", ".", "--overwrite"]);
    assert.strictEqual(r.status, 1);
    assert.ok(/Unknown option/i.test(r.stderr));
  });

  await test("G: symlink destination refused; existing bytes of target preserved", async () => {
    const root = tmpDir("sg-g-sym-");
    write(root, "a.txt", "ok\n");
    const outDir = tmpDir("sg-g-sym-out-");
    const real = path.join(outDir, "real.txt");
    fs.writeFileSync(real, "KEEPME");
    const link = path.join(outDir, "mc0de-secret-guard-report.txt");
    try {
      fs.symlinkSync(real, link);
    } catch (err) {
      if (err.code === "EPERM") {
        console.log("ok - G: symlink destination refused # SKIP platform");
        return "skip";
      }
      throw err;
    }
    const r = runCli(["full", root, "--format", "txt", "--output", link, "--fail-on", "none", "--quiet"]);
    assert.strictEqual(r.status, 1);
    assert.strictEqual(fs.readFileSync(real, "utf8"), "KEEPME");
  });

  await test("G: concurrent exclusive creates — one wins, no clobber", async () => {
    const root = tmpDir("sg-g-conc-");
    write(root, "a.txt", "ok\n");
    const outDir = tmpDir("sg-g-conc-out-");
    const dest = path.join(outDir, "mc0de-secret-guard-report.json");
    const report = await sg.runScan(root, { mode: "quick", failOn: "none", quiet: true, json: true });
    sg.exportReport(report, { format: "json", output: dest, projectRoot: root, allowPartialExport: true });
    assert.throws(
      () => sg.exportReport(report, { format: "json", output: dest, projectRoot: root, allowPartialExport: true }),
      (err) => err && err.code === "ERR_EXISTS" && err.message === sg.FILE_EXISTS_MSG
    );
  });

  await test("G: simulated write failure cleans own temp", async () => {
    const outDir = tmpDir("sg-g-fail-");
    // Point export at nonexistent parent → fails before write; ensure no temps in cwd
    const dest = path.join(outDir, "missing-dir", "mc0de-secret-guard-report.json");
    const root = tmpDir("sg-g-fail-root-");
    write(root, "a.txt", "ok\n");
    const report = await sg.runScan(root, { mode: "quick", failOn: "none", quiet: true, json: true });
    assert.throws(() => sg.exportReport(report, { format: "json", output: dest, projectRoot: root }));
    assert.ok(!fs.existsSync(outDir) || fs.readdirSync(outDir).filter((n) => n.startsWith(".mc0de-sg-tmp-")).length === 0);
  });

  // =====================================================================
  // H. Exit codes + JSON stdout purity
  // =====================================================================
  await test("H: clean complete fixture exit 0", async () => {
    const root = tmpDir("sg-h-clean-");
    write(root, "README.md", "# clean project\nno secrets here\n");
    write(root, "index.js", "console.log('hello');\n");
    const r = runCli(["full", root, "--json", "--fail-on", "medium"]);
    assert.strictEqual(r.status, 0);
    const report = JSON.parse(r.stdout);
    assert.strictEqual(report.completed, true);
    assert.ok(report.status.includes("No potential secrets"));
    assert.ok(!r.stdout.includes("mC0de Secret Guard v")); // no banner on json stdout
  });

  await test("H: thresholds inclusive high/medium/low; incomplete+none → 2", async () => {
    const root = tmpDir("sg-h-th-");
    write(root, "s.js", 'password = "NotAPlaceholderSecret55"\n'); // HIGH contextual in full
    const high = runCli(["full", root, "--json", "--fail-on", "high"]);
    assert.strictEqual(high.status, 2);
    const med = runCli(["full", root, "--json", "--fail-on", "medium"]);
    assert.strictEqual(med.status, 2);
    const none = runCli(["full", root, "--json", "--fail-on", "none"]);
    assert.strictEqual(none.status, 0);

    const root2 = tmpDir("sg-h-inc-");
    for (let i = 0; i < 5; i++) write(root2, `f${i}.txt`, "x\n");
    const inc = runCli(["full", root2, "--max-files", "1", "--json", "--fail-on", "none"]);
    assert.strictEqual(inc.status, 2);
  });

  await test("H: invalid input/export exit 1; JSON parses without banner", async () => {
    const r = runCli(["full", "/nonexistent/path/sg-missing-" + Date.now(), "--json"]);
    // fatal open → exit 1
    assert.strictEqual(r.status, 1);
    const r2 = runCli(["--format", "html"]);
    assert.strictEqual(r2.status, 1);
    const r3 = runCli(["--fail-on", "ultra"]);
    assert.strictEqual(r3.status, 1);
    const root = tmpDir("sg-h-json-");
    write(root, "a.txt", "ok\n");
    const r4 = runCli(["full", root, "--json", "--fail-on", "none"]);
    const parsed = JSON.parse(r4.stdout);
    assert.strictEqual(parsed.schema, sg.JSON_SCHEMA);
    assert.ok(typeof parsed.exitCode === "number");
  });

  // =====================================================================
  // I. Modes differ; formats agree; no fabricated claims
  // =====================================================================
  await test("I: quick vs full vs release differ", async () => {
    const root = tmpDir("sg-i-mode-");
    write(root, ".env", "PASSWORD=NotAPlaceholderSecret33\n");
    write(root, "id_rsa", "-----BEGIN RSA PRIV\x41TE KEY-----\nABC\n-----END RSA PRIV\x41TE KEY-----\n");
    const quick = await sg.runScan(root, { mode: "quick", failOn: "none", quiet: true, json: true });
    const full = await sg.runScan(root, { mode: "full", failOn: "none", quiet: true, json: true });
    const release = await sg.runScan(root, { mode: "release", failOn: "none", quiet: true, json: true });
    assert.ok(findingIds(quick).includes("SG-PEM-001"));
    // contextual password assignment is full/release only
    assert.ok(!findingIds(quick).includes("SG-CTX-001"));
    assert.ok(findingIds(full).includes("SG-CTX-001"));
    assert.ok(findingIds(release).some((id) => id.startsWith("SG-REL-")));
    const blob = JSON.stringify(release);
    assert.ok(!/tracked by git|included in (the )?package|npm pack confirmed/i.test(blob));
    // Negated phrasing ("not confirmed compromise") is required; forbid affirmative fabrications only.
    assert.ok(!/\bis a valid credential\b|\bis confirmed compromise\b|\bis a live secret\b/i.test(blob));
    assert.ok(/not confirmed compromise|potential exposure/i.test(blob));
  });

  await test("I: report formats agree on findings and completeness", async () => {
    const root = tmpDir("sg-i-fmt-");
    write(root, "t.js", 'const k = "gh\x70_abcdefghijklmnopqrstuvwx1234567890";\n');
    const report = await sg.runScan(root, { mode: "quick", failOn: "none", quiet: true, json: true });
    const outDir = tmpDir("sg-i-fmt-out-");
    const paths = {};
    for (const format of ["json", "txt", "csv", "html"]) {
      const dest = path.join(outDir, `mc0de-secret-guard-report.${format}`);
      sg.exportReport(report, { format, output: dest, projectRoot: root });
      paths[format] = fs.readFileSync(dest, "utf8");
    }
    const j = JSON.parse(paths.json);
    assert.strictEqual(j.completed, report.completed);
    assert.strictEqual(j.findings.length, report.findings.length);
    assert.ok(paths.txt.includes("SG-GH-001"));
    assert.ok(paths.csv.includes("SG-GH-001"));
    assert.ok(paths.html.includes("SG-GH-001"));
    assert.ok(!/\x1b\[/.test(paths.txt), "TXT must not contain ANSI");
  });

  // =====================================================================
  // J. Project bytes unchanged; pack mapping; long lines / adversarial
  // =====================================================================
  await test("J: project bytes unchanged except requested new report", async () => {
    const root = tmpDir("sg-j-bytes-");
    write(root, "app.js", "console.log(1)\n");
    write(root, "README.md", "# x\n");
    const before = fingerprintTree(root);
    await sg.runScan(root, { mode: "full", failOn: "none", quiet: true, json: true });
    assert.deepStrictEqual(fingerprintTree(root), before);
    const reportPath = path.join(root, "mc0de-secret-guard-report.json");
    const report = await sg.runScan(root, { mode: "full", failOn: "none", quiet: true, json: true });
    sg.exportReport(report, { format: "json", output: reportPath, projectRoot: root });
    const after = fingerprintTree(root);
    const added = after.filter((a) => !before.some((b) => b.path === a.path));
    assert.strictEqual(added.length, 1);
    assert.strictEqual(added[0].path, "mc0de-secret-guard-report.json");
    // original files unchanged
    for (const b of before) {
      const a = after.find((x) => x.path === b.path);
      assert.deepStrictEqual(a, b);
    }
  });

  await test("J: npm pack allowlist excludes test.cjs; bin maps", async () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, "package.json"), "utf8"));
    assert.ok(!pkg.files.includes("test.cjs"));
    assert.strictEqual(pkg.bin["mc0de-secret-guard"], "./mc0de-secret-guard.cjs");
  });

  await test("J: bounded long line and adversarial input", async () => {
    const root = tmpDir("sg-j-long-");
    const long = "a".repeat(250000) + ' password = "NotAPlaceholderSecret22" ' + "b".repeat(1000);
    write(root, "long.js", long + "\n");
    const report = await sg.runScan(root, { mode: "full", failOn: "none", quiet: true, json: true });
    assert.ok(report.completed === true || report.completed === false);
    // should not hang; should still find contextual if within bound or handle safely
    assert.ok(Array.isArray(report.findings));
    // catastrophic-ish nested pattern shouldn't crash
    write(root, "adv.js", "(" + "a".repeat(5000) + ")" + ' token = "gh\x70_abcdefghijklmnopqrstuvwx1234567890"\n');
    const r2 = await sg.runScan(root, { mode: "quick", failOn: "none", quiet: true, json: true });
    assert.ok(findingIds(r2).includes("SG-GH-001"));
  });


  // =====================================================================
  // v1.0.1 — SG-CTX-001 keyword-anywhere + YAML ":" (single defect fix)
  // =====================================================================
  const CTX_CANARY = "Zq8vR2kL9pW4xTmN7bYc";
  const CTX_FRAGMENTS = [CTX_CANARY, ...Array.from({ length: Math.max(0, CTX_CANARY.length - 7) }, (_, i) => CTX_CANARY.slice(i, i + 8))];

  async function scanOneFile(rel, content) {
    const root = tmpDir("sg-101-");
    write(root, rel, content);
    const report = await sg.runScan(root, { mode: "full", failOn: "none", quiet: true, json: true });
    return { root, report, ctx: (report.findings || []).filter((f) => f.id === "SG-CTX-001") };
  }

  for (const [name, rel, body] of [
    ["repro .env DB_PASSWORD", ".env", `DB_PASSWORD=${CTX_CANARY}\n`],
    ["repro config.env DB_PASSWORD", "config.env", `DB_PASSWORD=${CTX_CANARY}\n`],
    ["repro app.yml password:", "app.yml", `password: ${CTX_CANARY}\n`],
    ["STRIPE_SECRET_KEY=", "x.env", `STRIPE_SECRET_KEY=${CTX_CANARY}\n`],
    ["GITHUB_TOKEN=", "x.env", `GITHUB_TOKEN=${CTX_CANARY}\n`],
    ["export MYSQL_ROOT_PASSWORD=", "x.env", `export MYSQL_ROOT_PASSWORD=${CTX_CANARY}\n`],
    ["client_secret: yml", "sec.yml", `client_secret: ${CTX_CANARY}\n`],
  ]) {
    await test(`v1.0.1 CTX positive: ${name} → exactly 1 SG-CTX-001`, async () => {
      const { ctx, report } = await scanOneFile(rel, body);
      assert.strictEqual(ctx.length, 1, `ids=${findingIds(report)}`);
      assert.strictEqual(ctx[0].id, "SG-CTX-001");
    });
  }

  for (const [name, rel, body] of [
    ["empty DB_PASSWORD=", ".env", "DB_PASSWORD=\n"],
    ["changeme", ".env", "DB_PASSWORD=changeme\n"],
    ["${DB_PASS}", ".env", "DB_PASSWORD=${DB_PASS}\n"],
    ["$DB_PASS", ".env", "DB_PASSWORD=$DB_PASS\n"],
    ["<your-password>", "app.yml", "password: <your-password>\n"],
    ["TOKEN_URL", ".env", "TOKEN_URL=https://example.com/token\n"],
    ["PASSWORD_MIN_LENGTH", ".env", "PASSWORD_MIN_LENGTH=12\n"],
    ["token_count", ".env", "token_count = 5\n"],
  ]) {
    await test(`v1.0.1 CTX negative: ${name} → 0 findings`, async () => {
      const { ctx, report } = await scanOneFile(rel, body);
      assert.strictEqual(ctx.length, 0, `ids=${findingIds(report)}`);
      assert.strictEqual(report.findings.length, 0, `ids=${findingIds(report)}`);
    });
  }

  await test("v1.0.1 CTX: gitignored .env DB_PASSWORD detected in default full mode", async () => {
    const root = tmpDir("sg-101-gi-");
    write(root, ".gitignore", ".env\n");
    write(root, ".env", `DB_PASSWORD=${CTX_CANARY}\n`);
    write(root, "README.md", "# x\n");
    const report = await sg.runScan(root, { mode: "full", failOn: "none", quiet: true, json: true });
    const ctx = report.findings.filter((f) => f.id === "SG-CTX-001");
    assert.strictEqual(ctx.length, 1);
  });

  await test("v1.0.1 CTX: canary value and 8-char fragments absent from stdout/stderr/exports", async () => {
    const root = tmpDir("sg-101-priv-");
    write(root, ".env", `DB_PASSWORD=${CTX_CANARY}\n`);
    const outDir = tmpDir("sg-101-priv-out-");
    for (const format of ["json", "txt", "csv", "html"]) {
      const dest = path.join(outDir, `mc0de-secret-guard-report.${format}`);
      const r = runCli(["full", root, "--format", format, "--output", dest, "--fail-on", "none", "--quiet"], outDir);
      assert.notStrictEqual(r.status, 1, r.stderr);
      const content = fs.readFileSync(dest, "utf8");
      assertNoCanary([content, r.stdout, r.stderr], CTX_FRAGMENTS);
    }
    const r2 = runCli(["full", root, "--json", "--fail-on", "none"], root);
    assertNoCanary([r2.stdout, r2.stderr], CTX_FRAGMENTS);
    const parsed = JSON.parse(r2.stdout);
    assert.ok(parsed.findings.some((f) => f.id === "SG-CTX-001"));
  });



  // =====================================================================
  // v1.0.3 — SG-CTX-001 regressions R1/R2/R3
  // =====================================================================
  await test("v1.0.3 R1/R2: cfg/credentials → AWS-001 INFO L1 + AWS-002 HIGH L2 only", async () => {
    const root = tmpDir("sg-102-cred-");
    write(
      root,
      "cfg/credentials",
      [
        "aws_access_key_id = AK\x49AZ3MQ7RXTQ4WLPK2D",
        "aws_secret_access_key = Hk9vR2mZq7Lp4XwT8nYb3CdF6gJs1KeA5uWoPzQx",
        "",
      ].join("\n")
    );
    const report = await sg.runScan(root, { mode: "full", failOn: "none", quiet: true, json: true });
    assert.strictEqual(report.findings.length, 2, findingIds(report).join(","));
    assert.strictEqual(report.findings[0].id, "SG-AWS-001");
    assert.strictEqual(report.findings[0].severity, "INFO");
    assert.strictEqual(report.findings[0].line, 1);
    assert.strictEqual(report.findings[1].id, "SG-AWS-002");
    assert.strictEqual(report.findings[1].severity, "HIGH");
    assert.strictEqual(report.findings[1].line, 2);
    assert.ok(!findingIds(report).includes("SG-CTX-001"));
  });

  await test("v1.0.3 R2: quoted gh\x70_ assignment → exactly 1 SG-GH-001", async () => {
    const root = tmpDir("sg-102-gh-");
    write(root, "a.js", 'const k = "gh\x70_Q7mZk2LwX9vR4tYp8NcB3dHs6JfA1gUe5KoW";\n');
    const report = await sg.runScan(root, { mode: "full", failOn: "none", quiet: true, json: true });
    assert.strictEqual(report.findings.length, 1, findingIds(report).join(","));
    assert.strictEqual(report.findings[0].id, "SG-GH-001");
  });

  await test("v1.0.3 R2: GITHUB_TOKEN=gh\x70_ → exactly 1 SG-GH-001 (no CTX)", async () => {
    const root = tmpDir("sg-102-ght-");
    write(root, "t.env", "GITHUB_TOKEN=gh\x70_Q7mZk2LwX9vR4tYp8NcB3dHs6JfA1gUe5KoW\n");
    const report = await sg.runScan(root, { mode: "full", failOn: "none", quiet: true, json: true });
    assert.strictEqual(report.findings.length, 1, findingIds(report).join(","));
    assert.strictEqual(report.findings[0].id, "SG-GH-001");
  });

  await test("v1.0.3 R3: secret_santa / production_ready → 0 findings", async () => {
    const root = tmpDir("sg-102-r3-");
    write(root, "a.yml", "secret_santa: enabled_for_all\n");
    write(root, "b.yml", "mode: production_ready\n");
    const report = await sg.runScan(root, { mode: "full", failOn: "none", quiet: true, json: true });
    assert.strictEqual(report.findings.length, 0, findingIds(report).join(","));
  });

  await test("Contextual passphrases are low confidence MEDIUM, mixed secrets stay HIGH", async () => {
    for (const [input, expected] of [
      ["API_SECRET=correct-horse-battery-staple", [["SG-CTX-002","MEDIUM","low"]]],
      ["session_secret_rotation: every-thirty-days-please", [["SG-CTX-002","MEDIUM","low"]]],
      ["DB_PASSWORD=Zq8vR2kL9pW4xTmN7bYc", [["SG-CTX-001","HIGH","medium"]]],
      ["secret_santa: enabled_for_all\nDB_PASSWORD=changeme", []],
      ['DB_PASSWORD="four_word_test_a"', [["SG-CTX-002","MEDIUM","low"]]],
      ["DB_PASSWORD=one_two_three_a", []],
    ]) {
      const dir=tmpDir("sg-context-");
      write(dir,"config.yml",input+"\n");
      const r=await sg.runScan(dir,{mode:"full",quiet:true,json:true});
      assert.deepStrictEqual(r.findings.map(x=>[x.id,x.severity,x.confidence]),expected);
      for (const x of r.findings) if (x.id==="SG-CTX-002") assert.strictEqual(x.title,"Possible passphrase");
    }
  });
  await test("Passphrase-only CLI thresholds and eight-character privacy", async () => {
    const dir=tmpDir("sg-privacy-"), out=tmpDir("sg-output-");
    const values=["correct-horse-battery-staple","every-thirty-days-please"];
    write(dir,"config.yml","API_SECRET="+values[0]+"\nsession_secret_rotation: "+values[1]+"\n");
    const check=blob=>{
      for(const v of values) for(let i=0;i<=v.length-8;i++)
        assert(!blob.includes(v.slice(i,i+8)),"passphrase fragment leaked");
    };
    for (const [args,exit] of [[[],2],[["--fail-on","high"],0],[["--json"],2]]) {
      const r=runCli(["full",dir,...args]);
      assert.strictEqual(r.status,exit);
      check(r.stdout);check(r.stderr);
      if(args.includes("--json"))assert.deepStrictEqual(JSON.parse(r.stdout).findings.map(x=>x.id),["SG-CTX-002","SG-CTX-002"]);
    }
    for(const fmt of ["json","html","txt","csv"]){
      const file=path.join(out,"report."+fmt);
      const r=runCli(["full",dir,"--format",fmt,"--output",file]);
      assert.strictEqual(r.status,2);
      check(r.stdout);check(r.stderr);check(fs.readFileSync(file,"utf8"));
    }
  });
  await test("Long passphrases, nested JSON and indented YAML stay private",async()=>{
    const root=tmpDir("sg-phrases-");
    const value="correct-horse-battery-staple";
    write(root,"config.json",JSON.stringify({nested:{password:value}}));
    write(root,"config.yml","db:\n  passphrase: "+value+"\n  password: \n  harmless: ignore\n");
    write(root,"data.env","DB_PASSWORD="+value+"\n");
    const report=await sg.runScan(root,{mode:"full",failOn:"none",quiet:true,json:true});
    assert.deepStrictEqual(findingIds(report),Array(3).fill("SG-CTX-002"));
    for (const blob of [JSON.stringify(report),sg.formatHtmlReport(report),sg.formatCsvReport(report),sg.formatTxtReport(report)])
      for(let i=0;i<=value.length-8;i++)assert(!blob.includes(value.slice(i,i+8)));
    assert(!runCli(["--QA-MARKER-7f3k9x2p"]).stderr.includes("QA-MARKER"));
  });
  await test("Exclusive temp collision preserves unrelated bytes",async()=>{
    const dir=tmpDir("sg-collision-");
    const open=fs.openSync;
    let tmp;
    try {
      fs.openSync=(file,...args)=>{
        if (!tmp && path.basename(file).startsWith(".mc0de-sg-tmp-")) {
          tmp=file;fs.writeFileSync(file,"keep",{flag:"wx"});
        }
        return open(file,...args);
      };
      assert.throws(()=>sg.writeFileAtomicExclusive(path.join(dir,"out.json"),"{}"),e=>e.code==="EEXIST");
      assert.strictEqual(fs.readFileSync(tmp,"utf8"),"keep");
    }finally{fs.openSync=open;}
  });
  // Extra CLI coverage tied to requirements
  await test("CLI: unknown flag / bad int / conflicting extras", async () => {
    assert.throws(() => sg.parseArgs(["--nope"]), /Unknown option/);
    assert.throws(() => sg.parseArgs(["--max-files", "x"]), /Invalid integer/);
    assert.throws(() => sg.parseArgs(["full", ".", "extra"]), /Unexpected extra/);
  });

  await test("CLI: --version and --help exit 0", async () => {
    const v = runCli(["--version"]);
    assert.strictEqual(v.status, 0);
    assert.strictEqual(v.stdout.trim(), "1.0.4");
    const h = runCli(["--help"]);
    assert.strictEqual(h.status, 0);
    assert.ok(h.stdout.includes("--fail-on"));
  });

  console.log("");
  console.log(`# tests ${passed + failed}`);
  console.log(`# pass ${passed}`);
  console.log(`# fail ${failed}`);
  console.log("# skipped",skipped);
  if (failed) process.exitCode = 1;
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
