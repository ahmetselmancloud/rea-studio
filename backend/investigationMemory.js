import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

const MAX_ENTRIES = 80;

export class InvestigationMemory {
  constructor(baseDir) {
    this.baseDir = baseDir;
    this.file = null;
    this.targetKey = null;
    this.entries = [];
  }

  bind(target) {
    if (!target?.path) {
      this.file = null;
      this.targetKey = null;
      this.entries = [];
      return;
    }
    const key = crypto
      .createHash("sha1")
      .update(`${target.kind}|${target.path}`)
      .digest("hex")
      .slice(0, 16);
    if (this.targetKey === key) return;
    this.targetKey = key;
    this.file = path.join(this.baseDir, `${key}.json`);
    try {
      const raw = JSON.parse(fs.readFileSync(this.file, "utf8"));
      this.entries = Array.isArray(raw.entries) ? raw.entries.slice(-MAX_ENTRIES) : [];
    } catch {
      this.entries = [];
    }
  }

  record(line) {
    if (!this.file || !line) return;
    this.entries.push({ line: String(line).slice(0, 300), at: new Date().toISOString() });
    this.entries = this.entries.slice(-MAX_ENTRIES);
    try {
      fs.mkdirSync(this.baseDir, { recursive: true });
      fs.writeFileSync(
        this.file,
        JSON.stringify({ targetKey: this.targetKey, entries: this.entries }, null, 2),
        "utf8",
      );
    } catch {
      // Hafıza en iyi çaba ile tutulur; yazılamazsa sohbeti engelleme.
    }
  }

  hasQuery(toolName, normalizedQuery) {
    if (!normalizedQuery) return null;
    const needle = `${toolName}("${normalizedQuery}")`;
    const freshAfter = Date.now() - 12 * 60 * 60 * 1000;
    for (let i = this.entries.length - 1; i >= 0; i--) {
      const entry = this.entries[i];
      const at = Date.parse(entry.at);
      if (Number.isFinite(at) && at < freshAfter) continue;
      if (String(entry.line).startsWith(needle)) return entry.line;
    }
    return null;
  }

  clear() {
    this.entries = [];
    if (this.file) {
      try {
        fs.rmSync(this.file, { force: true });
      } catch {
        // yoksay
      }
    }
  }

  toPrompt(maxEntries = 20) {
    if (this.entries.length === 0) return "";
    const lines = this.entries.slice(-maxEntries).map((e) => `- ${e.line}`);
    return `\n\nBU HEDEFTE DAHA ÖNCE YAPILAN İNCELEMELER (tekrar etme; bu kayıtlar zaten sonuç üretti):
${lines.join("\n")}
Bu kayıtlardaki aramaları yeniden yapma. Yeni bir anahtar kelime gerçekten farklıysa en fazla bir kez ara; aksi halde elindeki bulgularla net cevap ver veya bulunan sınıfı inspect/decompile et.`;
  }
}
