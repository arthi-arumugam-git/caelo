// Formats a scan result as plain text or JSON. Output is plain ASCII apart from the redaction
// ellipsis, with no color codes, so it reads the same in a terminal, a pipe, or a CI log.
import { score, grade } from "./scan.js";
import { VERSION } from "./version.js";

const SEVERITIES = ["critical", "high", "medium", "low"];
const REPAIR_INTAKE = "https://www.irthlabs.com/start?service=app-health-check";
const BADGE_HELP = "https://github.com/arthi-arumugam-git/caelo#show-it-off";

function summarize(result) {
  const { findings, examined } = result;
  const counts = Object.fromEntries(SEVERITIES.map((sev) => [sev, findings.filter((f) => f.severity === sev).length]));
  // With nothing read there is nothing to grade; a "100/100" would be a claim Caelo cannot back.
  const s = examined > 0 && !result.truncated && result.status !== "partial" ? score(findings) : null;
  return { counts, score: s, grade: s === null ? null : grade(s) };
}

/** Machine-readable result. Contains findings and counts only: no advice to buy anything. */
export function toJson(result) {
  const { counts, score: s, grade: g } = summarize(result);
  return {
    schemaVersion: 1,
    caelo: VERSION,
    status: result.status || (result.truncated ? "partial" : "completed"),
    coverage: result.coverage || { gaps: {} },
    target: result.target,
    examined: result.examined,
    skipped: result.skipped,
    truncated: result.truncated,
    score: s,
    grade: g,
    counts,
    findings: result.findings,
    notes: result.notes || [],
  };
}

/** The optional footer is shown in human-facing CLI and MCP text. JSON stays machine-readable. */
export function formatReport(result, { footer = false, client = "cli", quickFix } = {}) {
  const { target, examined, skipped, truncated, findings } = result;
  const { counts, score: s, grade: g } = summarize(result);
  const out = [];
  out.push(`Caelo roast: ${target}`);
  out.push(`${examined} file${examined === 1 ? "" : "s"} examined, ${skipped} skipped${truncated ? " (coverage incomplete, results are partial)" : ""}`);
  out.push(`findings: ${SEVERITIES.map((sev) => `${counts[sev]} ${sev}`).join(", ")}`);
  out.push(g === null ? (truncated || result.status === "partial" ? "grade: n/a (partial coverage)" : "grade: n/a (no readable text files found)") : `grade: ${g} (${s}/100)`);

  for (const [reason, count] of Object.entries(result.coverage?.gaps || {})) out.push(`coverage gap: ${reason} (${count})`);

  for (const sev of SEVERITIES) {
    const list = findings.filter((f) => f.severity === sev);
    if (!list.length) continue;
    out.push("", `${sev.toUpperCase()} (${list.length})`);
    for (const f of list) {
      const tag = f.confidence === "needs_review" ? " [needs review]" : "";
      const more = f.occurrences > 1 ? `  (+${f.occurrences - 1} more file${f.occurrences > 2 ? "s" : ""})` : "";
      out.push(`- ${f.title}${tag}`);
      out.push(`    ${f.file}${f.line ? `:${f.line}` : ""}  (${f.ruleId})${more}`);
      if (f.value) out.push(`    value: ${f.value}`);
      out.push(`    why: ${f.why}`);
      out.push(`    fix: ${f.fix}`);
    }
  }
  if (!findings.length && examined > 0) out.push("", "No findings in what was scanned.");

  for (const n of result.notes || []) out.push("", `note: ${n}`);

  out.push("", "Caelo matches known leak patterns in files. It does not run your app, so a clean scan is not proof the app is secure.");

  if (footer && (truncated || result.status === "partial")) {
    out.push("Address the coverage gaps above, then repeat the scan on the same folder.");
  } else if (footer && findings.length > 0 && examined > 0) {
    out.push(client === "mcp"
      ? "After applying a fix, ask your assistant to scan again with roast_project on the same folder."
      : "After applying a fix, rerun npx caelo . from the project folder to check the result.");
    if (quickFix === false) out.push("Preview the exact .gitignore rule locally with npx caelo --preview-fix . from the project folder.");
    if (quickFix === true) {
      out.push("An optional $19 Quick Fix can add and verify one .gitignore rule for an untracked .env. Preview it locally with npx caelo --preview-fix . from the project folder.");
    }
    if (counts.critical > 0 || counts.high > 0) {
      out.push(`Irth Labs can verify these findings and give you a fixed quote for repairs. Request the $490 App Health Check at ${REPAIR_INTAKE}`);
    }
  } else if (footer && client === "cli" && g === "Solid") {
    out.push(`Solid grade. To add the "Scanned with Caelo" badge to your README, see ${BADGE_HELP}`);
  }
  return out.join("\n");
}
