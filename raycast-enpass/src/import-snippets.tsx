import { Detail, getPreferenceValues, Toast, showToast } from "@raycast/api";
import { execFile } from "child_process";
import * as fs from "fs";
import { useEffect, useState } from "react";
import { Prefs, resolveVaultPath } from "./enpass";

const IMPORT_FILE = "/private/var/folders/sc/g5m9dtbx2nlg8356g5h_43840000gn/T/opencode/enpass-import.json";
const REPORT_FILE = "/private/var/folders/sc/g5m9dtbx2nlg8356g5h_43840000gn/T/opencode/enpass-import-report.json";

type Report = {
  created: string[];
  skipped: { title: string; reason: string; matched?: string }[];
  failed: { title: string; error: string }[];
};

function render(report: Report): string {
  const lines: string[] = [];
  lines.push(`# Import report`, "", `**Created:** ${report.created.length}   **Skipped:** ${report.skipped.length}   **Failed:** ${report.failed.length}`, "");
  if (report.created.length) {
    lines.push("## Created");
    for (const title of report.created) lines.push(`- ${title}`);
    lines.push("");
  }
  if (report.skipped.length) {
    lines.push("## Skipped (already in the vault)");
    for (const s of report.skipped) lines.push(`- ${s.title} — ${s.reason}${s.matched ? ` as “${s.matched}”` : ""}`);
    lines.push("");
  }
  if (report.failed.length) {
    lines.push("## Failed");
    for (const f of report.failed) lines.push(`- ${f.title} — ${f.error}`);
  }
  return lines.join("\n");
}

export default function Command() {
  const [markdown, setMarkdown] = useState<string>("# Importing…\n\nApprove Touch ID; the vault is unlocked once for the whole batch.");

  useEffect(() => {
    const prefs = getPreferenceValues<Prefs>();
    const vault = resolveVaultPath(prefs.vaultPath);
    const args = [
      "-biometric",
      "-nonInteractive",
      "-log",
      "error",
      `-vault=${vault}`,
      "-json",
      "-file",
      IMPORT_FILE,
      "import",
    ];

    execFile(prefs.binaryPath, args, { timeout: 300_000, maxBuffer: 32 * 1024 * 1024 }, async (err, stdout, stderr) => {
      if (err) {
        setMarkdown(`# Import failed\n\n\`\`\`\n${String(stderr || err.message).trim()}\n\`\`\``);
        await showToast({ style: Toast.Style.Failure, title: "Import failed", message: String(stderr || err.message) });
        return;
      }
      try {
        const report = JSON.parse(stdout) as Report;
        fs.writeFileSync(REPORT_FILE, JSON.stringify(report, null, 2));
        setMarkdown(render(report));
        await showToast({ title: "Import finished", message: `${report.created.length} created, ${report.skipped.length} skipped` });
      } catch (e) {
        setMarkdown(`# Unexpected output\n\n\`\`\`\n${stdout}\n${stderr}\n\`\`\``);
        await showToast({ style: Toast.Style.Failure, title: "Unexpected enpasscli output", message: String(e) });
      }
    });
  }, []);

  return <Detail markdown={markdown} navigationTitle="Import Snippets" />;
}
