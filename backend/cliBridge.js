import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { spawn } from "node:child_process";

export const CLI_PROVIDERS = {
  opencode: {
    id: "opencode",
    label: "OpenCode CLI",
    binaries: ["opencode.cmd", "opencode.exe", "opencode"],
    exampleModel: "deepseek-v4.1-flash-free",
    hint: "OpenCode ücretsiz ve abonelik modelleri",
  },
  claude: {
    id: "claude",
    label: "Claude Code CLI",
    binaries: ["claude.exe", "claude.cmd", "claude"],
    exampleModel: "sonnet",
    hint: "Claude Pro/Max aboneliği (Claude Code CLI)",
  },
  gemini: {
    id: "gemini",
    label: "Gemini CLI",
    binaries: ["gemini.cmd", "gemini.exe", "gemini"],
    exampleModel: "gemini-2.5-pro",
    hint: "Google Gemini CLI hesap kotası",
  },
  codex: {
    id: "codex",
    label: "Codex CLI",
    binaries: ["codex.cmd", "codex.exe", "codex"],
    exampleModel: "gpt-5.1-codex",
    hint: "ChatGPT Plus/Pro aboneliği (Codex CLI)",
  },
};

const SAFE_MODEL = /^[A-Za-z0-9._:/-]{1,120}$/;
const ABORT_MSG = "İşlem kullanıcı tarafından durduruldu.";
const IS_WIN = process.platform === "win32";

export function resolveCliBinary(providerId, customPath = "") {
  if (customPath && customPath.trim() && fs.existsSync(customPath.trim())) {
    return path.resolve(customPath.trim());
  }
  const provider = CLI_PROVIDERS[providerId] || CLI_PROVIDERS.opencode;
  const home = os.homedir();
  const dirs = [
    ...(process.env.PATH || "").split(path.delimiter),
    path.join(home, "AppData", "Roaming", "npm"),
    path.join(home, ".local", "bin"),
    path.join(home, ".opencode", "bin"),
  ].filter(Boolean);

  const seen = new Set();
  for (const dir of dirs) {
    const key = IS_WIN ? dir.toLowerCase() : dir;
    if (seen.has(key)) continue;
    seen.add(key);
    for (const name of provider.binaries) {
      const candidate = path.join(dir, name);
      try {
        if (fs.existsSync(candidate)) return candidate;
      } catch {
        // ignore inaccessible directories
      }
    }
  }
  return null;
}

function killTree(proc) {
  if (!proc) return;
  if (IS_WIN && proc.pid) {
    try {
      const killer = spawn("taskkill", ["/PID", String(proc.pid), "/T", "/F"], {
        windowsHide: true,
        detached: true,
        stdio: "ignore",
      });
      killer.on("error", () => {
        try {
          proc.kill("SIGTERM");
        } catch {
          // ignore
        }
      });
      killer.unref();
      return;
    } catch {
      // fallback below
    }
  }
  try {
    proc.kill("SIGTERM");
  } catch {
    // ignore
  }
}

export async function checkCliHealth(settings = {}) {
  const providerId = CLI_PROVIDERS[settings.cliProvider] ? settings.cliProvider : "opencode";
  const provider = CLI_PROVIDERS[providerId];
  const binary = resolveCliBinary(providerId, settings.cliBinaryPath || settings.cliPath || "");
  if (!binary) {
    return {
      ok: false,
      error: `${provider.label} bulunamadı. CLI'ı kurun veya Ayarlar → CLI Yolu alanına tam yolu girin.`,
    };
  }

  const modelLabel = String(settings.cliModel || "").trim() || `${provider.id}-cli`;
  const shell = IS_WIN && /\.(cmd|bat)$/i.test(binary);

  return new Promise((resolve) => {
    let out = "";
    let err = "";
    let done = false;
    const finish = (result) => {
      if (done) return;
      done = true;
      resolve(result);
    };

    let proc;
    try {
      proc = spawn(binary, ["--version"], {
        windowsHide: true,
        shell,
        stdio: ["ignore", "pipe", "pipe"],
      });
    } catch (e) {
      return finish({ ok: false, error: e.message });
    }

    const timer = setTimeout(() => {
      killTree(proc);
      finish({ ok: true, binary, version: "", models: [modelLabel] });
    }, 5000);

    proc.stdout.on("data", (d) => {
      out += d;
    });
    proc.stderr.on("data", (d) => {
      err += d;
    });

    proc.on("error", (e) => {
      clearTimeout(timer);
      if (e.code === "ENOENT" || e.code === "EACCES") {
        return finish({ ok: false, error: `${provider.label} çalıştırılamadı: ${e.message}` });
      }
      finish({ ok: true, binary, version: "", models: [modelLabel] });
    });

    proc.on("close", (code) => {
      clearTimeout(timer);
      const firstLine = (out || err).trim().split(/\r?\n/)[0] || "";
      finish({
        ok: true,
        binary,
        version: code === 0 ? firstLine : "",
        models: [modelLabel],
      });
    });
  });
}

export function buildCliPrompt(messages = [], tools = []) {
  const roleTag = { system: "SYSTEM", user: "USER", assistant: "ASSISTANT", tool: "TOOL" };
  const parts = messages.map((m) => {
    const role = String(m.role || "user").toLowerCase();
    const tag = roleTag[role] || role.toUpperCase();
    let body;
    if (typeof m.content === "string") {
      body = m.content;
    } else if (Array.isArray(m.content)) {
      body = m.content.map((p) => p.text || "").join("\n");
    } else {
      body = JSON.stringify(m.content ?? "");
    }
    return `[${tag}]\n${body}`;
  });

  if (tools.length > 0) {
    const names = tools.map((t) => t.function?.name || t.name).filter(Boolean);
    const fence = "```";
    parts.push(
      [
        "[INSTRUCTIONS]",
        "To call a tool, output a block exactly like this:",
        `${fence}tool_call`,
        '{"name": "<tool name>", "arguments": {...}}',
        fence,
        `Available tools: ${names.join(", ")}`,
      ].join("\n"),
    );
  }

  return parts.join("\n\n");
}

export function parseCliToolCalls(text = "") {
  const toolCalls = [];
  const re = /```tool_call\s*([\s\S]*?)```/g;
  const cleanText = String(text).replace(re, (match, body) => {
    try {
      const obj = JSON.parse(body.trim());
      if (obj && typeof obj.name === "string") {
        toolCalls.push({
          id: `cli_tc_${toolCalls.length}`,
          type: "function",
          function: {
            name: obj.name,
            arguments: JSON.stringify(obj.arguments || {}),
          },
        });
        return "";
      }
    } catch {
      // keep raw text if JSON is malformed
    }
    return match;
  });
  return { cleanText: cleanText.trim(), toolCalls };
}

export async function runCliCompletion({
  settings = {},
  messages = [],
  tools = [],
  signal = null,
  onToken = () => {},
} = {}) {
  const providerId = CLI_PROVIDERS[settings.cliProvider] ? settings.cliProvider : "opencode";
  const provider = CLI_PROVIDERS[providerId];
  const model = String(settings.cliModel || "").trim();

  if (model && !SAFE_MODEL.test(model)) {
    throw new Error("Geçersiz CLI model adı.");
  }

  const useTestScript = Boolean(settings._testCliScript);
  const binary = useTestScript
    ? settings._testCliScript
    : resolveCliBinary(providerId, settings.cliBinaryPath || settings.cliPath || "");
  if (!binary) {
    throw new Error(`${provider.label} bulunamadı. Ayarlar → CLI Yolu alanını kontrol edin.`);
  }

  const modelArgs = (flag) => (model ? [flag, model] : []);
  const argsByProvider = {
    opencode: ["run", ...modelArgs("--model")],
    claude: ["-p", ...modelArgs("--model")],
    gemini: [...modelArgs("-m"), "-p", ""],
    codex: ["exec", ...modelArgs("-m"), "-"],
  };
  const args = argsByProvider[providerId] || argsByProvider.opencode;

  const cmd = useTestScript ? process.execPath : binary;
  const finalArgs = useTestScript ? [settings._testCliScript] : args;
  const shell = !useTestScript && IS_WIN && /\.(cmd|bat)$/i.test(binary);
  const prompt = buildCliPrompt(messages, tools);

  if (signal?.aborted) throw new Error(ABORT_MSG);

  return new Promise((resolve, reject) => {
    let proc;
    let settled = false;
    let stdout = "";
    let stderr = "";

    const cleanup = () => {
      if (signal) signal.removeEventListener("abort", onAbort);
    };

    const onAbort = () => {
      if (settled) return;
      settled = true;
      cleanup();
      killTree(proc);
      reject(new Error(ABORT_MSG));
    };

    try {
      proc = spawn(cmd, finalArgs, {
        windowsHide: true,
        shell,
        stdio: ["pipe", "pipe", "pipe"],
      });
    } catch (e) {
      return reject(e);
    }

    if (signal) signal.addEventListener("abort", onAbort, { once: true });

    proc.stdout.setEncoding("utf8");
    proc.stderr.setEncoding("utf8");

    proc.stdout.on("data", (chunk) => {
      stdout += chunk;
      try {
        onToken(chunk);
      } catch {
        // ignore listener errors
      }
    });
    proc.stderr.on("data", (chunk) => {
      stderr += chunk;
    });

    proc.on("error", (e) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(e);
    });

    proc.on("close", (code) => {
      if (settled) return;
      settled = true;
      cleanup();
      if (code !== 0) {
        const snippet = (stderr || stdout).trim().slice(-500);
        return reject(new Error(`${provider.label} çıkış kodu ${code}: ${snippet}`));
      }
      const { cleanText, toolCalls } = parseCliToolCalls(stdout);
      resolve({ content: cleanText, reasoning: "", toolCalls });
    });

    proc.stdin.on("error", () => {});
    proc.stdin.end(prompt);
  });
}

export const CLI_PRESET_MODELS = {
  opencode: [
    "deepseek-v4.1-flash-free",
    "mimo-v2.6-flash-free",
    "evren/qwen3.8-flash-next",
    "evren/deepseek-v4.1-flash",
  ],
  claude: ["sonnet", "opus", "haiku", "claude-sonnet-4-6", "claude-opus-4-6", "claude-haiku-4-5"],
  gemini: ["gemini-2.5-pro", "gemini-2.5-flash", "gemini-2.5-flash-lite"],
  codex: ["gpt-5.1-codex", "gpt-5.1-codex-mini", "o4-mini", "o3"],
};

const ANSI_RE = /\u001b\[[0-9;?]*[ -/]*[@-~]/g;
const OPENCODE_MODEL_RE = /^[a-zA-Z0-9._-]+\/[a-zA-Z0-9._:@-]+$/;

function parseOpencodeModels(output) {
  const text = String(output || "").replace(ANSI_RE, "");
  const models = new Set();
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (line && OPENCODE_MODEL_RE.test(line)) models.add(line);
  }
  return [...models].sort();
}

function runOpencodeModels(binary) {
  return new Promise((resolve) => {
    let out = "";
    let done = false;
    let timer = null;
    const finish = (value) => {
      if (done) return;
      done = true;
      if (timer) clearTimeout(timer);
      resolve(value);
    };

    let child;
    try {
      child = spawn(binary, ["models"], {
        windowsHide: true,
        shell: IS_WIN && /\.(cmd|bat)$/i.test(binary),
        stdio: ["ignore", "pipe", "pipe"],
      });
    } catch {
      return finish("");
    }

    timer = setTimeout(() => {
      try {
        killTree(child);
      } catch {
        // ignore
      }
      finish(out);
    }, 8000);

    child.stdout?.on("data", (chunk) => {
      out += chunk;
    });
    child.on("error", () => finish(""));
    child.on("close", () => finish(out));
  });
}

export async function listCliModels(settings = {}) {
  const providerId = String(settings.cliProvider || settings.providerId || settings.provider || "opencode").toLowerCase();

  if (providerId === "claude" || providerId === "gemini" || providerId === "codex") {
    return { ok: true, models: CLI_PRESET_MODELS[providerId], source: "preset" };
  }

  if (providerId !== "opencode") {
    return { ok: false, models: [], source: "preset", error: "Bilinmeyen CLI sağlayıcısı." };
  }

  if (typeof settings._testModelsOutput === "string") {
    const models = parseOpencodeModels(settings._testModelsOutput);
    return models.length >= 1
      ? { ok: true, models, source: "live" }
      : { ok: true, models: CLI_PRESET_MODELS.opencode, source: "preset" };
  }

  const binary = resolveCliBinary("opencode", settings.cliBinaryPath || settings.cliPath || "");
  if (!binary) {
    return {
      ok: false,
      models: CLI_PRESET_MODELS.opencode,
      source: "preset",
      error: "OpenCode CLI bulunamadı.",
    };
  }

  const output = await runOpencodeModels(binary);
  const models = parseOpencodeModels(output);
  return models.length >= 1
    ? { ok: true, models, source: "live" }
    : { ok: true, models: CLI_PRESET_MODELS.opencode, source: "preset" };
}
