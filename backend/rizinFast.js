import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { spawn, execFile } from "node:child_process";
import { WORKSPACE_DIR } from "../config/defaults.js";

const RIZIN_EXE = process.platform === "win32" ? "rizin.exe" : "rizin";
const RIZIN_TOOL_ROOT = "C:\\Tools\\rizin";
const MAX_FUNCTIONS = 3500;
const MAX_STDOUT_BYTES = 64 * 1024 * 1024;
const HASH_CHUNK = 64 * 1024;
const ADDRESS_RE = /^(0x)?[0-9a-fA-F]{1,16}$/;

function isFile(p) {
  try {
    return fs.statSync(p).isFile();
  } catch {
    return false;
  }
}

export function resolveRizinBinary(customPath = "") {
  if (customPath && fs.existsSync(customPath)) return path.resolve(customPath);

  const dirs = [];
  for (const p of (process.env.PATH || "").split(path.delimiter)) {
    if (p) dirs.push(p.replace(/"/g, ""));
  }
  dirs.push(RIZIN_TOOL_ROOT, path.join(RIZIN_TOOL_ROOT, "bin"));

  try {
    for (const entry of fs.readdirSync(RIZIN_TOOL_ROOT, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      const sub = path.join(RIZIN_TOOL_ROOT, entry.name);
      dirs.push(sub, path.join(sub, "bin"));
    }
  } catch {
    // Tools directory missing: rely on PATH and explicit paths only.
  }

  for (const dir of dirs) {
    const full = path.join(dir, RIZIN_EXE);
    if (isFile(full)) return full;
  }
  return null;
}

export function hashFileQuick(filePath) {
  const fd = fs.openSync(filePath, "r");
  try {
    const { size } = fs.fstatSync(fd);
    const hash = crypto.createHash("sha256");
    hash.update(String(size));

    const headLen = Math.min(HASH_CHUNK, size);
    const head = Buffer.alloc(headLen);
    const headRead = fs.readSync(fd, head, 0, headLen, 0);
    hash.update(head.subarray(0, headRead));

    const tailLen = Math.min(HASH_CHUNK, size);
    const tail = Buffer.alloc(tailLen);
    const tailRead = fs.readSync(fd, tail, 0, tailLen, Math.max(0, size - tailLen));
    hash.update(tail.subarray(0, tailRead));

    return hash.digest("hex").slice(0, 16);
  } finally {
    fs.closeSync(fd);
  }
}

function killProcessTree(child) {
  if (!child || !child.pid) return;
  if (process.platform === "win32") {
    execFile("taskkill", ["/PID", String(child.pid), "/T", "/F"], { windowsHide: true }, () => {});
  } else {
    try {
      child.kill("SIGTERM");
    } catch {
      // Process already exited.
    }
  }
}

function runRizin(bin, args, { timeoutMs, signal = null } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(bin, args, {
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
    });

    let stdout = "";
    let stderr = "";
    let settled = false;
    let timedOut = false;
    let aborted = false;
    let timer = null;

    const onAbort = () => {
      aborted = true;
      killProcessTree(child);
    };

    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (signal) signal.removeEventListener("abort", onAbort);
      fn(value);
    };

    timer = setTimeout(() => {
      timedOut = true;
      killProcessTree(child);
    }, timeoutMs);

    if (signal) signal.addEventListener("abort", onAbort, { once: true });

    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      if (stdout.length < MAX_STDOUT_BYTES) stdout += chunk;
    });
    child.stderr.on("data", (chunk) => {
      if (stderr.length < 16 * 1024) stderr += chunk;
    });

    child.on("error", (err) => finish(reject, err));
    child.on("close", (code) => finish(resolve, { code, stdout, stderr, timedOut, aborted }));
  });
}

function createAbortError() {
  const err = new Error("İşlem kullanıcı tarafından iptal edildi.");
  err.name = "AbortError";
  return err;
}

function parseRizinJsonArray(stdout) {
  const start = stdout.indexOf("[");
  const end = stdout.lastIndexOf("]");
  if (start === -1 || end <= start) return null;
  try {
    const value = JSON.parse(stdout.slice(start, end + 1));
    return Array.isArray(value) ? value : null;
  } catch {
    return null;
  }
}

function readCache(cachePath) {
  try {
    return JSON.parse(fs.readFileSync(cachePath, "utf8"));
  } catch {
    return null;
  }
}

function writeCache(cacheDir, cachePath, data) {
  try {
    fs.mkdirSync(cacheDir, { recursive: true });
    fs.writeFileSync(cachePath, JSON.stringify(data), "utf8");
  } catch {
    // Cache write failures must not fail analysis.
  }
}

function safeProgress(onProgress, payload) {
  try {
    if (typeof onProgress === "function") onProgress(payload);
  } catch {
    // ignore
  }
}

export async function analyzeWithRizin({
  binaryPath,
  rizinPath = "",
  timeoutMs = 45_000,
  useCache = true,
  signal = null,
  onProgress = () => {},
} = {}) {
  if (!binaryPath || typeof binaryPath !== "string") {
    throw new Error("Analiz için binaryPath belirtilmelidir.");
  }
  const resolvedBinary = path.resolve(binaryPath);
  if (!isFile(resolvedBinary)) {
    throw new Error(`Hedef dosya bulunamadı: ${resolvedBinary}`);
  }

  const bin = resolveRizinBinary(rizinPath);
  if (!bin) {
    throw new Error(
      "Rizin bulunamadı. Lütfen rizin.exe yolunu belirtin, PATH'e ekleyin veya C:\\Tools\\rizin altına kurun.",
    );
  }

  if (signal?.aborted) throw createAbortError();

  safeProgress(onProgress, "Rizin önbelleği kontrol ediliyor...");
  const hash = hashFileQuick(resolvedBinary);
  const cacheDir = path.join(WORKSPACE_DIR, "rizin-cache");
  const cachePath = path.join(cacheDir, `${hash}.json`);

  if (useCache) {
    const cached = readCache(cachePath);
    if (cached && Array.isArray(cached.procedures) && cached.procedures.length > 0) {
      return { ...cached, cached: true, rizinPath: bin };
    }
  }

  safeProgress(onProgress, "Rizin ile hızlı fonksiyon analizi yapılıyor (2–10 sn)...");
  const { code, stdout, stderr, timedOut, aborted } = await runRizin(
    bin,
    ["-q", "-2", "-e", "scr.color=0", "-e", "bin.relocs.apply=true", "-c", "aa;aac;aflj", resolvedBinary],
    { timeoutMs, signal },
  );

  if (aborted) throw createAbortError();
  if (timedOut) throw new Error(`Rizin analizi zaman aşımına uğradı (${Math.round(timeoutMs / 1000)} sn).`);

  const rawList = parseRizinJsonArray(stdout);
  if (!rawList) {
    throw new Error(`Rizin fonksiyon listesi ayrıştırılamadı (kod ${code}): ${(stderr || stdout).slice(0, 260)}`);
  }

  const normalized = rawList
    .filter((fn) => fn && typeof fn.offset === "number")
    .map((fn) => {
      const name = String(fn.name || `fcn.${fn.offset.toString(16)}`);
      const external = name.startsWith("sym.imp.");
      return {
        name,
        address: `0x${fn.offset.toString(16)}`,
        size: Number(fn.size || 0),
        external,
      };
    });

  const internal = normalized.filter((f) => !f.external);
  const imports = normalized.filter((f) => f.external);
  const procedures = [...internal, ...imports].slice(0, MAX_FUNCTIONS);

  const payload = {
    ok: true,
    cached: false,
    binaryPath: resolvedBinary,
    rizinPath: bin,
    functionCount: procedures.length,
    procedures,
  };
  if (useCache && procedures.length > 0) {
    writeCache(cacheDir, cachePath, payload);
  }
  return payload;
}

export async function disassembleWithRizin({
  binaryPath,
  rizinPath = "",
  address,
  timeoutMs = 20_000,
} = {}) {
  const addrRaw = String(address || "").trim();
  if (!ADDRESS_RE.test(addrRaw)) {
    throw new Error(`Geçersiz adres biçimi: ${address}`);
  }
  const addr = addrRaw.startsWith("0x") || addrRaw.startsWith("0X") ? addrRaw : `0x${addrRaw}`;
  const bin = resolveRizinBinary(rizinPath);
  if (!bin) throw new Error("Rizin bulunamadı.");

  let { stdout, stderr, timedOut } = await runRizin(
    bin,
    ["-q", "-2", "-e", "scr.color=0", "-c", `s ${addr};af;pdf`, path.resolve(binaryPath)],
    { timeoutMs },
  );
  if (timedOut) throw new Error("Rizin disassembly zaman aşımına uğradı.");
  let assembly = stdout.trim();
  if (!assembly) {
    const fallback = await runRizin(
      bin,
      ["-q", "-2", "-e", "scr.color=0", "-c", `s ${addr}-32;pd 80`, path.resolve(binaryPath)],
      { timeoutMs },
    );
    assembly = (fallback.stdout || "").trim();
  }
  if (!assembly) {
    throw new Error(`Disassembly üretilemedi: ${stderr.slice(0, 200)}`);
  }
  return { ok: true, address: addr, assembly };
}
