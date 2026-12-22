#!/usr/bin/env node
// Report cards: validate a JSON spec and build ONE self-contained HTML file
// (renderer + CSS + data inlined, so it renders in sandboxed previews that load no external assets).
// Usage:
//   node card.mjs check spec.json...           validate only (exit 1 on errors)
//   node card.mjs html  spec.json... -o out.html  validate + build (several specs = stacked)
//   node card.mjs md    spec.json              markdown fallback (PR bodies, push text, no-plugin surfaces)
import { readFileSync, writeFileSync, mkdirSync, realpathSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const SCHEMA = JSON.parse(readFileSync(join(HERE, "schema.json"), "utf8"));

// ---- minimal JSON Schema subset validator (the subset schema.json uses) ----
// Diagnostics use only schema field names and array offsets.
const own = (o, k) => o != null && Object.prototype.hasOwnProperty.call(o, k);
const REMOVED = ["reply", "runs", "target", "precheck", "undo", "baseline", "action", "id", "done", "risk", "status", "head_sha", "ref"];
function kindOf(v) { return v === null ? "null" : Array.isArray(v) ? "array" : typeof v; }
function resolve(ref) { return ref.replace(/^#\//, "").split("/").reduce((o, k) => o[k], SCHEMA); }
function typeOk(t, v) {
  if (t === "integer") return Number.isSafeInteger(v);
  if (t === "array") return Array.isArray(v);
  if (t === "object") return v !== null && typeof v === "object" && !Array.isArray(v);
  return typeof v === t;
}
function validate(s, v, path, errs) {
  if (s.$ref) return validate(resolve(s.$ref), v, path, errs);
  if (s.oneOf) {
    // dispatch on the "type" discriminator for readable errors
    const cands = s.oneOf.map((x) => (x.$ref ? resolve(x.$ref) : x));
    const names = cands.map((c) => c.properties?.type?.const);
    const hit = typeOk("object", v) && own(v, "type") ? cands.find((c) => c.properties?.type?.const === v.type) : null;
    if (!hit) { errs.push(`${path}: unknown component type; allowed: ${names.join(", ")}`); return; }
    if (v.type === "pr_review" && own(v, "url")) {
      errs.push(`${path}: remove pr_review.url and use repo and number to generate the link`); return;
    }
    const old = v.type === "owner_action" && REMOVED.find((k) => own(v, k));
    if (old) {
      if (!errs.length) errs.push(`${path}: owner_action field "${old}" was removed. Use title, text, machine and link for display.`);
      return;
    }
    return validate(hit, v, path, errs);
  }
  if (s.anyOf) {
    for (const a of s.anyOf) { const e = []; validate(a, v, path, e); if (!e.length) return; }
    errs.push(`${path}: ${s.description || "does not match any allowed shape"}`); return;
  }
  if ("const" in s && v !== s.const) errs.push(`${path}: must be ${JSON.stringify(s.const)}`);
  if (s.enum && !s.enum.includes(v)) errs.push(`${path}: must be one of ${s.enum.join("|")} (got a ${kindOf(v)} value that is not allowed)`);
  if (s.type && !typeOk(s.type, v)) { errs.push(`${path}: expected ${s.type}, got ${kindOf(v)}`); return; }
  if (typeof v === "string") {
    if (s.maxLength && v.length > s.maxLength) errs.push(`${path}: ${v.length} chars, max ${s.maxLength} (shorten it or move detail into evidence)`);
    if (s.pattern && !new RegExp(s.pattern).test(v)) errs.push(`${path}: must match ${s.pattern}`);
  }
  if (typeof v === "number") {
    if (s.minimum != null && v < s.minimum) errs.push(`${path}: min ${s.minimum}`);
    if (s.maximum != null && v > s.maximum) errs.push(`${path}: max ${s.maximum}`);
  }
  if (Array.isArray(v)) {
    if (s.minItems && v.length < s.minItems) errs.push(`${path}: at least ${s.minItems} items`);
    if (s.maxItems && v.length > s.maxItems) errs.push(`${path}: at most ${s.maxItems} items`);
    if (s.items) v.forEach((x, i) => validate(s.items, x, `${path}[${i}]`, errs));
  }
  if (typeOk("object", v) && (s.properties || s.required)) {
    for (const r of s.required || []) if (!own(v, r)) errs.push(`${path}: missing "${r}"`);
    for (const [k, x] of Object.entries(v)) {
      if (own(s.properties, k)) validate(s.properties[k], x, `${path}.${k}`, errs);
      else if (s.additionalProperties === false) errs.push(`${path}: unknown field`);
    }
  }
}

// ---- contract rules a schema cannot express ----
// Link hosts a card may point to. Add your own with REPORT_CARDS_LINK_HOSTS="host1,host2".
const LINK_HOSTS = ["github.com", ...(process.env.REPORT_CARDS_LINK_HOSTS || "").split(",").map((h) => h.trim().toLowerCase()).filter(Boolean)];

// Canonical href for an allowed non-PR page, else null. The raw path is fully decoded and inspected
// before URL normalizes dot segments; the authority may hold no user info and no port.
function destination(raw) {
  if (/[\\\s\p{Cc}]/u.test(raw) || !/^https:\/\/[^/?#@:]+(?:[/?#]|$)/.test(raw)) return null;
  let u, before, path = raw.split(/[?#]/)[0];
  try {
    u = new URL(raw);
    do { before = path; path = decodeURIComponent(path); } while (path !== before);
  } catch { return null; }
  const parts = path.split("/").slice(3);
  if (!LINK_HOSTS.includes(u.hostname) || /[\\\p{Cc}]/u.test(path) || parts.some((p) => p === "." || p === "..")) return null;
  if (u.hostname === "github.com" && parts.filter(Boolean)[2]?.toLowerCase() === "pull") return null;
  return u.href;
}
const prUrl = (repo, pr) => `https://github.com/${repo}/pull/${pr}`;
const linkUrl = (link) => own(link, "url") ? destination(link.url) : prUrl(link.repo, link.pr);
function lintLink(link, at, errs) {
  if (!linkUrl(link)) errs.push(`${at}.url: use an allowed HTTPS host without credentials, port or dot segments; a GitHub PR needs {label, repo, pr}`);
}
function lint(spec, errs, seen) {
  const top = spec.blocks || [];
  if (top[0]?.type !== "verdict") errs.push("$.blocks[0]: the first block must be a verdict");
  let verdicts = 0;
  const walk = (bs, p, nested) => bs.forEach((b, i) => {
    const at = `${p}[${i}]`;
    if (b.type === "verdict") { verdicts++; if (nested) errs.push(`${at}: a verdict goes at the top, not inside a section`); }
    if (b.type === "decision") {
      const recs = b.options.filter((o) => o.rec);
      if (recs.length !== 1) errs.push(`${at}: a decision needs exactly one option with rec:true`);
      else if (!b.options[0].rec) errs.push(`${at}: put the recommended option first`);
      const keys = b.options.map((o) => o.key).join("");
      if (keys !== "ABCD".slice(0, keys.length)) errs.push(`${at}: option keys must be A, B, C... in order`);
      if (seen.has(b.n)) errs.push(`${at}: decision number is used twice in the report`);
      seen.add(b.n);
    }
    if (b.type === "owner_action" && b.link) lintLink(b.link, `${at}.link`, errs);
    if (b.type === "checklist") b.items.forEach((it, i) => {
      if (it.link) lintLink(it.link, `${at}.items[${i}].link`, errs);
      if (it.cmd != null && !(it.machine?.trim() && it.dir?.trim())) errs.push(`${at}.items[${i}]: cmd needs both machine and dir`);
    });
    if (b.type === "table" && b.rows.some(r => r.length !== b.columns.length)) errs.push(`${at}: row width must match columns`);
    if (b.type === "section") {
      if (b.blocks.some((x) => x.type === "section")) errs.push(`${at}: sections are one level deep`);
      walk(b.blocks, `${at}.blocks`, true);
    }
  });
  walk(top, "$.blocks", false);
  if (verdicts > 1) errs.push("$.blocks: only one verdict per card");
  const words = (top[0]?.text || "").split(/\s+/).filter(Boolean).length;
  if (words > 20) errs.push(`$.blocks[0].text: verdict is ${words} words, keep it under 20`);
}

// ---- secret and hidden-character scan ----
const ENVREF = /^\$\{?[A-Z_][A-Z0-9_]*\}?$/; // $GH_TOKEN, ${DB_PASSWORD}: upper case only ($ecret is not one)
const PLACEHOLDER_WORD = /^(?:<[^>]*>|\*+|x+|none|null|nil|true|false|redacted|masked|hidden|stdin|unset|empty|set|required|optional)$/i;
const isPlaceholder = (v) => ENVREF.test(v) || PLACEHOLDER_WORD.test(v);
const SECRET = [
  ["a GitHub token", /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})/],
  ["an Anthropic key", /\bsk-ant-[A-Za-z0-9_-]{16,}/],
  ["an API key (sk-)", /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}/],
  ["an AWS access key", /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/],
  ["a Slack token", /\bxox[abprs]-[A-Za-z0-9-]{10,}/],
  ["a Google API key", /\bAIza[0-9A-Za-z_-]{35}\b/],
  ["a private key", /-----BEGIN [A-Z ]*PRIVATE KEY-----/],
  ["a JWT", /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\./],
  ["a bearer token", /\bBearer\s+[A-Za-z0-9._~+/=-]{20,}/i],
  ["a credential in URL", /\b[a-z][a-z0-9+.-]*:\/\/[^\s/:@]*:[^\s/@]+@/i],
  ["an access token", /\b(?:sk_live_|glpat-|npm_)[\w-]{8,}/],
  ["a Slack webhook", /hooks\.slack\.com\/services\//i],
  ["HTTP credentials", /\bAuthorization:\s*Basic\s+[A-Za-z0-9+/]{4,}={0,2}|\bcurl\b[^\n]*?\s(?:-u|--user[= ])\s*["']?[^:\s]+:\S+/i],
  ["an assigned secret", /(?:--password\s+|(?:password|passphrase|passwd|pwd|secret(?:[_-]?key)?|token|(?:api|access|private)[_-]?key)["']?\s*[:=]\s*)(?:"([^"]+)"|'([^']+)'|([^\s"',;]+))/gi,
    m => !isPlaceholder(m[1] || m[2] || m[3])],
  ["an email address", /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b/],
];
const HIDDEN = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]/;
function secretKind(s) {
  for (const [kind, re, keep] of SECRET) {
    if (!keep) { if (re.test(s)) return kind; continue; }
    re.lastIndex = 0;
    for (const m of s.matchAll(re)) if (keep(m)) return kind;
  }
  return null;
}
const FIELDS = new Set(Object.values(SCHEMA.$defs).concat(SCHEMA).flatMap(s => Object.keys(s.properties || {})));
export function scanSecrets(v, path = "$", errs = []) {
  const flag = (p, kind) => errs.push(`${p}: looks like ${kind}; never put secrets, tokens or account emails in a card`);
  if (typeof v === "string") {
    const k = secretKind(v); if (k) flag(path, k);
    if (HIDDEN.test(v)) errs.push(`${path}: contains control, bidi or zero-width characters`);
  } else if (Array.isArray(v)) v.forEach((x, i) => scanSecrets(x, `${path}[${i}]`, errs));
  else if (v && typeof v === "object") for (const [k, x] of Object.entries(v)) {
    const kk = secretKind(k); if (kk) flag(`${path}.<hidden field name>`, kk);
    if (HIDDEN.test(k)) errs.push(`${path}.<hidden field name>: contains control, bidi or zero-width characters`);
    scanSecrets(x, `${path}.${FIELDS.has(k) ? k : "<hidden field name>"}`, errs);
  }
  return errs;
}
// check never changes the spec. Stacked cards share one Set of decision numbers.
export function check(spec, seen = new Set()) {
  const errs = [];
  validate(SCHEMA, spec, "$", errs);
  if (!errs.length) lint(spec, errs, seen);
  return scanSecrets(spec, "$", errs);
}

// ---- markdown fallback ----
const ICON = { ok: "🟢", wait: "🟠", block: "🔴", info: "⚪" };
// Keep literal commands inside a fence longer than any run of backticks in their contents.
export function mdText(value, mode = "text") {
  const clean = String(value).replace(/[\p{Cc}\u2028\u2029]/gu,
    c => mode === "command" && (c === "\t" || c === "\n") ? c : " ");
  if (mode === "command") {
    const tick = "`".repeat(Math.max(3, ...(clean.match(/`+/g) || []).map(m => m.length + 1)));
    return `   ${tick}text\n   ${clean.replace(/\n/g, "\n   ")}\n   ${tick}`;
  }
  if (mode === "url") return clean.replace(/[()<>|`&]/g, c => c === "&" ? "&amp;" : "%" + c.charCodeAt(0).toString(16).toUpperCase());
  // Literal pipes split GFM cells even inside code spans. Break autolinks and mentions in display text.
  return clean.trim().replace(/[\\`*_[\]()!#~{}+$-]/g, "\\$&")
    .replace(/[&<>|]/g, c => `&#${c.charCodeAt(0)};`)
    .replace(/@|:(?=\/\/)|www(?=\.)/gi, "$&&#8203;");
}
function mdLink(label, href) {
  return href ? `[${mdText(label)}](${mdText(href, "url")})` : mdText(label);
}
export function toMarkdown(spec) {
  const out = [], T = mdText, I = (s) => (s ? ICON[s] + " " : "");
  const B = (b) => {
    switch (b.type) {
      case "verdict": out.push(`**${ICON[b.status]} ${T(b.label)}** — ${T(b.text)}` + (b.counts ? `  \n${b.counts.map((c) => `${I(c.status)}${c.n} ${T(c.label)}`).join(" · ")}` : "")); break;
      case "pills": out.push(b.items.map((p) => `${ICON[p.status]} ${T(p.label)}`).join(" · ")); break;
      case "checklist": out.push(`**${T(b.title)}**`); if (!b.items.length) out.push(T(b.empty || "Nothing needs you"));
        b.items.forEach((it, i) => {
          const where = [it.machine && `on ${T(it.machine)}`, it.dir && `in ${T(it.dir)}`].filter(Boolean).join(", ");
          out.push(`${i + 1}. ${it.done ? "~~" + T(it.text) + "~~" : T(it.text)}${where && ` _(${where})_`}${it.link ? " " + mdLink(it.link.label, linkUrl(it.link)) : ""}`);
          if (it.cmd) out.push(T(it.cmd, "command"));
        }); break;
      case "decision": out.push(`**${b.n}. ${T(b.question)}**`); b.options.forEach((o) => out.push(`- **${b.n}${T(o.key)}**${o.rec ? " ✓ recommended" : ""}: ${T(o.text)}${o.effect ? ` — ${T(o.effect)}` : ""}`)); if (b.default) out.push(`_Default: ${T(b.default)}_`); if (b.deadline) out.push(`By ${T(b.deadline)}`); break;
      case "pr_review": { const v = { safe: "SAFE TO MERGE", look: "NEEDS YOUR LOOK", dont: "DO NOT MERGE" }[b.verdict];
        out.push(`**${v}** · ${T(b.repo)} #${b.number} ${mdLink(b.title, prUrl(b.repo, b.number))} · risk ${T(b.risk)}`); if (b.check) out.push(`**The one thing to check:** ${T(b.check)}`);
        for (const [k, l] of [["changed", "What changed"], ["verified", "Verified"], ["not_verified", "Not verified"]]) if (b[k]?.length) out.push(`_${l}_\n` + b[k].map((x) => `- ${T(x)}`).join("\n"));
        if (b.files) out.push(["read", "skim", "skip"].filter((k) => b.files[k]?.length).map((k) => `${k}: ${b.files[k].map((f) => T([f.path, f.lines].filter(Boolean).join(" "))).join(", ")}`).join("  \n"));
        if (b.risk_why) out.push(T(b.risk_why)); break; }
      case "funnel": out.push(`**${T(b.title || "Funnel")}**\n` + b.stages.map((s) => `- ${I(s.status)}${T(s.label)}: ${s.n}${s.stuck ? ` (${s.stuck} stuck)` : ""}${s.note ? " · " + T(s.note) : ""}`).join("\n")); break;
      case "table": { const cell = (c) => (typeof c === "object" ? `${ICON[c.status]} ${T(c.text)}` : T(c));
        if (b.title) out.push(`**${T(b.title)}**`); out.push(`| ${b.columns.map(T).join(" | ")} |\n|${b.columns.map(() => "---").join("|")}|\n` + b.rows.map((r) => `| ${r.map(cell).join(" | ")} |`).join("\n")); break; }
      case "gauges": out.push(`**${T(b.title || "Limits")}**\n` + b.items.map((g) => `- ${T(g.label)}: ${typeof g.pct === "number" && !g.unknown ? Math.round(g.pct) + "%" : "no data (" + T(g.unknown || "unknown") + ")"}${g.window ? " " + T(g.window) : ""}${g.resets ? " · resets " + T(g.resets) : ""}`).join("\n")); break;
      case "timeline": out.push(`**${T(b.title || "Timeline")}**\n` + b.events.map((e) => `- ${T(e.at)} ${I(e.status)}${T(e.text)}`).join("\n")); break;
      case "diff": out.push(`**${T(b.title || "Diff")}**\n` + b.files.map((f) => `- ${T(f.path)} +${f.add} −${f.del}${f.kind ? " (" + T(f.kind) + ")" : ""}`).join("\n")); break;
      case "evidence": out.push(`**${T(b.title || "Evidence")}**\n` + b.items.map((i) => `- ${i.verified ? "verified" : "**unverified**"}: ${T(i.claim)}${i.source ? ` — ${T(i.source)}` : ""}`).join("\n")); break;
      case "text": out.push(T(b.text)); break;
      case "section": out.push(`### ${T(b.title)}`); b.blocks.forEach(B); break;
      case "owner_action": out.push([`**${T(b.title)}** · _you do it${b.machine ? ` on ${T(b.machine)}` : ""}_`, b.text && T(b.text),
        b.link && mdLink(b.link.label, linkUrl(b.link))].filter(Boolean).join("  \n")); break;
    }
  };
  if (spec.title) out.push(`#### ${T(spec.title)}`);
  if (spec.generated || spec.source) out.push([spec.generated, spec.source].filter(Boolean).map(T).join(" · "));
  spec.blocks.forEach(B);
  return out.join("\n\n") + "\n";
}

// ---- HTML build ----
export function toHtml(specs, title) {
  const css = readFileSync(join(HERE, "renderer.css"), "utf8");
  const js = readFileSync(join(HERE, "renderer.js"), "utf8");
  // The renderer gets resolved URLs; the spec itself stays as written.
  const resolved = (k, v) => k === "link" ? { label: v.label, url: linkUrl(v) } : v?.type === "pr_review" ? { ...v, url: prUrl(v.repo, v.number) } : v;
  const data = specs.map((s) => `<script type="application/json" data-report-card>${JSON.stringify(s, resolved).replace(/</g, "\\u003c")}</script>`).join("\n<div style=\"height:20px\"></div>\n");
  const esc = (t) => String(t).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title || specs[0]?.title || "Report")}</title>\n<style>${css}</style></head><body>\n${data}\n<script>${js}</script></body></html>\n`;
}

function main(argv) {
  const [mode, ...rest] = argv;
  const oi = rest.indexOf("-o"); const out = oi >= 0 ? rest.splice(oi, 2)[1] : null;
  if (!["check", "html", "md"].includes(mode) || !rest.length) { console.error("usage: card.mjs check|html|md spec.json... [-o out.html]"); return 2; }
  const specs = [], seen = new Set(); let bad = 0;
  for (const f of rest) {
    let spec; try { spec = JSON.parse(readFileSync(f, "utf8")); } catch (e) { console.error(`input: not valid JSON${/position \d+/.test(e.message) ? " at " + e.message.match(/position \d+/)[0] : ""} (content not shown)`); bad++; continue; }
    const errs = check(spec, mode === "check" ? new Set() : seen); // html and md stack specs into one report
    if (errs.length) { bad++; console.error(`input: ${errs.length} problem(s)\n  ` + errs.slice(0, 25).join("\n  ")); } else specs.push(spec);
  }
  if (bad) { console.error("FAIL: fix the spec, or fall back to plain markdown in the AGENTS.md report order."); return 1; }
  if (mode === "check") { console.log(`OK ${specs.length} spec(s)`); return 0; }
  if (mode === "md") { process.stdout.write(specs.map(toMarkdown).join("\n---\n\n")); return 0; }
  const html = toHtml(specs);
  if (out) { mkdirSync(dirname(out), { recursive: true }); writeFileSync(out, html); console.log(`wrote ${out} (${html.length} bytes)`); } else process.stdout.write(html);
  return 0;
}
// Resolve both sides for synced skill symlinks.
function real(p) { try { return realpathSync(p); } catch { return null; } }
const SELF = real(fileURLToPath(import.meta.url));
const ENTRY = process.argv[1] ? real(process.argv[1]) : null;
if (ENTRY && ENTRY === SELF) process.exitCode = main(process.argv.slice(2));
else if (process.argv[1] && /^card\.m?js$/.test(basename(process.argv[1]))) {
  console.error(`card.mjs: entry path mismatch; nothing was checked or built`);
  process.exitCode = 2;
}
