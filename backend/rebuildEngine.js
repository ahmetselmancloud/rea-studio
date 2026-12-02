import fs from "node:fs";
import path from "node:path";
import { spawn } from "node:child_process";
import { CLI_PROVIDERS, resolveCliBinary } from "./cliBridge.js";

export const CLEAN_ROOM_BLOCKED_TOOLS = new Set([
  "read_source_file",
  "search_files",
  "search_classes",
  "inspect_class",
  "decompile_method",
  "search_il2cpp_types",
  "inspect_il2cpp_type",
  "decompile_il2cpp_method",
  "search_il2cpp_strings",
  "search_mono_types",
  "search_types",
  "inspect_types",
  "search_user_strings",
  "list_procedures",
  "search_functions",
  "decompile_function",
  "search_strings",
  "trace_feature",
  "get_xrefs",
  "trace_ui_flow",
  "read_manifest",
  "extract_constants",
  "extract_config_numbers",
  "map_endpoints",
]);

const BLOCKED_EVIDENCE_KINDS = new Set(["code", "decompile"]);
const FALLBACK_ORDER = ["claude", "opencode", "codex", "gemini"];
const DEFAULT_ARGS = { claude: ["-p"], opencode: ["run"], codex: ["exec", "-"], gemini: ["-p", ""] };
const MAX_ARTIFACTS = 15;
const MAX_ARTIFACT_CHARS = 1200;
const MAX_EVIDENCE_CHARS = 1000;

export function isToolBlockedInCleanRoom(toolName, analysisMode) {
  return analysisMode === "clean-room" && CLEAN_ROOM_BLOCKED_TOOLS.has(toolName);
}

function truncate(text, max) {
  const s = String(text ?? "");
  return s.length > max ? `${s.slice(0, max)}…[truncated]` : s;
}

function describeItem(item) {
  if (typeof item === "string") return item;
  try {
    return JSON.stringify(item);
  } catch {
    return String(item);
  }
}

function formatEvidence(item) {
  const kind = item?.kind ?? "note";
  const title = item?.title ?? item?.label ?? "untitled";
  const body = item?.text ?? item?.content ?? item?.description ?? "";
  return `- [${kind}] ${title}: ${truncate(body, MAX_EVIDENCE_CHARS)}`;
}

export function buildRebuildSpecPrompt({
  projectName = "Project",
  analysisMode = "clean-room",
  targetSummary = "",
  userGoal = "",
  targetStack = "electron",
  evidenceList = [],
  observations = [],
  codeArtifacts = [],
} = {}) {
  const isCleanRoom = analysisMode === "clean-room";

  const evidence = (Array.isArray(evidenceList) ? evidenceList : []).filter(
    (e) => !(isCleanRoom && BLOCKED_EVIDENCE_KINDS.has(e?.kind)),
  );

  const artifacts =
    !isCleanRoom && Array.isArray(codeArtifacts)
      ? codeArtifacts.slice(0, MAX_ARTIFACTS).map((a) => truncate(describeItem(a), MAX_ARTIFACT_CHARS))
      : [];

  const systemPrompt = [
    "You are a senior software architect writing a rebuild specification.",
    "Produce a precise, implementable SPEC.md in Markdown.",
    isCleanRoom
      ? "Clean Room rule: Do NOT copy proprietary code or symbols; design from observed UX and behavior only."
      : "Use the provided code summaries to understand behavior, but write original implementation guidance.",
    "Output only the SPEC.md content.",
  ].join("\n");

  const sections = [
    "1. Overview",
    `2. Architecture & Stack (target: ${targetStack})`,
    "3. Screens & UX Flows",
    "4. Data Model",
    "5. Core Features",
    "6. File Layout",
    "7. Acceptance Criteria",
  ];

  const parts = [
    `# Project: ${projectName}`,
    `Analysis mode: ${analysisMode}`,
    `Target stack: ${targetStack}`,
    userGoal ? `## User goal\n${userGoal}` : "",
    targetSummary ? `## Target summary\n${targetSummary}` : "",
    `## Evidence (${evidence.length})\n${evidence.map(formatEvidence).join("\n") || "- none"}`,
    `## Observations\n${
      (Array.isArray(observations) ? observations : [])
        .map((o) => `- ${truncate(describeItem(o), MAX_EVIDENCE_CHARS)}`)
        .join("\n") || "- none"
    }`,
    artifacts.length ? `## Code summaries (deep mode)\n${artifacts.map((a) => `- ${a}`).join("\n")}` : "",
    isCleanRoom
      ? "## Clean Room rule\nDo NOT copy proprietary code or symbols; design from observed UX and behavior only."
      : "",
    `## Required output\nWrite a structured SPEC.md with these sections:\n${sections.join("\n")}`,
  ].filter(Boolean);

  return { systemPrompt, userPrompt: parts.join("\n\n") };
}

export function writeSpecFile(outputDir, specContent) {
  if (!outputDir) throw new Error("outputDir gerekli.");
  fs.mkdirSync(outputDir, { recursive: true });
  const specPath = path.join(outputDir, "SPEC.md");
  fs.writeFileSync(specPath, String(specContent ?? ""), "utf8");
  return { specPath };
}

function findProviderConfig(id) {
  if (!CLI_PROVIDERS) return null;
  if (Array.isArray(CLI_PROVIDERS)) return CLI_PROVIDERS.find((p) => p?.id === id) ?? null;
  return CLI_PROVIDERS[id] ?? null;
}

function resolveProvider(preferred, customPath = "") {
  const order = [...new Set([preferred, ...FALLBACK_ORDER].filter(Boolean))];
  for (const id of order) {
    let binary = null;
    try {
      binary = resolveCliBinary(id, id === preferred ? customPath : "");
    } catch {
      binary = null;
    }
    if (binary) {
      return { provider: id, binary, args: findProviderConfig(id)?.args ?? DEFAULT_ARGS[id] ?? [] };
    }
  }
  return null;
}

function abortError() {
  const err = new Error("Yeniden inşa işlemi iptal edildi.");
  err.name = "AbortError";
  return err;
}

function killProcessTree(child) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  if (process.platform === "win32" && child.pid) {
    const killer = spawn("taskkill", ["/PID", String(child.pid), "/T", "/F"], {
      windowsHide: true,
      stdio: "ignore",
    });
    killer.on("error", () => {
      try {
        child.kill();
      } catch {
        // ignore
      }
    });
  } else {
    try {
      child.kill("SIGTERM");
    } catch {
      // ignore
    }
  }
}

function buildBuilderPrompt({ outputDir, specPath, targetStack, analysisMode, userGoal }) {
  return [
    `Read the specification at ${specPath} (working directory: ${outputDir}).`,
    `Scaffold and implement a complete, working, clean project in ${targetStack} inside ${outputDir}.`,
    analysisMode === "clean-room"
      ? "Clean Room: write original code only. Do not copy proprietary code or symbols; follow the spec's observed behavior."
      : "Follow the spec; keep the implementation original and well structured.",
    userGoal ? `User goal: ${userGoal}` : "",
    "Install dependencies if needed, verify the project builds/runs, and summarize what was created.",
  ]
    .filter(Boolean)
    .join("\n");
}

export async function runRebuildWithCli({
  settings = {},
  outputDir,
  specPath,
  userGoal = "",
  targetStack = "electron",
  analysisMode = "clean-room",
  signal = null,
  onLog = () => {},
} = {}) {
  if (!outputDir) throw new Error("outputDir gerekli.");
  fs.mkdirSync(outputDir, { recursive: true });
  if (signal?.aborted) throw abortError();

  let command;
  let args;
  let provider;

  if (settings._testRebuildScript) {
    provider = "test";
    command = process.execPath;
    args = [settings._testRebuildScript];
  } else {
    const resolved = resolveProvider(settings.cliProvider, settings.cliBinaryPath || "");
    if (!resolved) {
      throw new Error(
        "Kodlama CLI'si bulunamadı. Lütfen claude, opencode, codex veya gemini CLI'lerinden birini kurup PATH'e ekleyin.",
      );
    }
    provider = resolved.provider;
    command = resolved.binary;
    args = resolved.args;
  }

  const prompt = buildBuilderPrompt({ outputDir, specPath, targetStack, analysisMode, userGoal });
  const shell = !settings._testRebuildScript && process.platform === "win32" && /\.(cmd|bat)$/i.test(command);

  let child;
  try {
    child = spawn(command, args, {
      cwd: outputDir,
      windowsHide: true,
      shell,
      stdio: ["pipe", "pipe", "pipe"],
    });
  } catch (err) {
    throw new Error(`CLI başlatılamadı (${provider}): ${err.message}`);
  }

  const log = [];
  const emit = (line) => {
    log.push(line);
    try {
      onLog(line);
    } catch {
      // ignore consumer errors
    }
  };

  const pipeLines = (stream) => {
    let buf = "";
    stream.setEncoding("utf8");
    stream.on("data", (chunk) => {
      buf += chunk;
      const parts = buf.split(/\r?\n/);
      buf = parts.pop();
      for (const part of parts) if (part.trim()) emit(part);
    });
    stream.on("end", () => {
      if (buf.trim()) emit(buf);
      buf = "";
    });
  };

  return new Promise((resolve, reject) => {
    let settled = false;
    let aborted = false;

    const onAbort = () => {
      aborted = true;
      killProcessTree(child);
    };

    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener("abort", onAbort);
      fn(value);
    };

    pipeLines(child.stdout);
    pipeLines(child.stderr);

    signal?.addEventListener("abort", onAbort, { once: true });
    if (signal?.aborted) onAbort();

    child.on("error", (err) => finish(reject, new Error(`CLI çalıştırılamadı (${provider}): ${err.message}`)));

    child.on("close", (code, sig) => {
      if (aborted) return finish(reject, abortError());
      if (code === 0) return finish(resolve, { ok: true, outputDir, specPath, provider, log });
      const tail = log.slice(-5).join("\n");
      finish(
        reject,
        new Error(`Kodlama CLI'si başarısız oldu (${provider}, kod: ${code ?? sig}).${tail ? `\n${tail}` : ""}`),
      );
    });

    child.stdin.on("error", () => {});
    child.stdin.end(prompt);
  });
}
