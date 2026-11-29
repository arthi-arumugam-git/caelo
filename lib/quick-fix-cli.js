import { applyFix, previewFix } from "./quick-fix.js";

async function readGrant(stream) {
  if (stream.isTTY) process.stderr.write("Paste the grant and press Enter. Input is hidden.\n");
  const wasRaw = stream.isRaw === true;
  if (stream.isTTY) stream.setRawMode(true);
  let value = "";
  try {
    for await (const chunk of stream.iterator({ destroyOnReturn: false })) {
      for (const byte of chunk) {
        if (byte === 10 || byte === 13) return value;
        if (byte === 3 || byte === 4) throw new Error("Cancelled");
        if (byte === 8 || byte === 127) { value = value.slice(0, -1); continue; }
        if (byte < 33 || byte > 126 || value.length >= 4096) throw new Error("Invalid grant input");
        value += String.fromCharCode(byte);
      }
    }
    return value;
  } finally {
    if (stream.isTTY && !stream.destroyed) { stream.setRawMode(wasRaw); stream.pause(); }
  }
}

export async function runQuickFix(argv) {
  const preview = argv.includes("--preview-fix");
  const apply = argv.includes("--apply-fix");
  if (!preview && !apply) return false;
  const usage = "Usage: caelo --preview-fix <project> [--file relative/.env] or caelo --apply-fix <project> (grant on stdin)";
  const flags = argv.filter(a => a === "--preview-fix" || a === "--apply-fix");
  const options = argv.filter(a => a !== "--preview-fix" && a !== "--apply-fix");
  const fileAt = options.indexOf("--file");
  let file;
  if (preview && fileAt >= 0) {
    file = options[fileAt + 1];
    options.splice(fileAt, 2);
  }
  if (flags.length !== 1 || options.length !== 1 || options[0].startsWith("-") || (fileAt >= 0 && (!file || file.startsWith("-")))) {
    console.error(usage);
    process.exitCode = 64;
    return true;
  }
  try {
    if (preview) {
      const plan = previewFix(options[0], { file });
      console.log("Preview for " + plan.file + "\nAdd one line to the repository's root .gitignore:\n+ " + plan.rule);
      if (plan.checkout) {
        console.log("You can make this change yourself. The optional $19 Quick Fix applies and verifies this one rule locally.");
        console.log("Check checkout availability at " + plan.checkout);
        console.log("After payment, run npx caelo --apply-fix . from the same project and paste the grant when prompted.");
      } else {
        console.log("You can add the line yourself, then rerun npx caelo . from the project folder to verify the change.");
      }
    } else {
      const token = await readGrant(process.stdin);
      const result = applyFix(options[0], token);
      console.log((result.already ? "Already applied. " : "") + "Git and a complete Caelo rescan verified the ignore rule for " + result.file + ".");
      console.log("Findings remaining in this scan: " + result.remaining + ". Rotate any credentials that may already have been exposed.");
    }
  } catch (error) {
    console.error(error.quickFix ? error.message : "Quick Fix could not finish. Check the grant, project, and preview before retrying.");
    process.exitCode = 2;
  }
  return true;
}
