import crypto from "node:crypto";
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { WORKSPACE_DIR } from "../config/defaults.js";

const DECOMP_CACHE_VERSION = 2;

/**
 * Windows'ta .bat dosyasını çalıştırmak için cmd.exe'nin tam yolunu bulur.
 * PATH eksik veya kısıtlı olduğunda spawn("cmd.exe") ENOENT verebildiği için
 * ComSpec / SystemRoot üzerinden mutlak yol kullanılır.
 */
export function resolveWindowsCommandShell(env = process.env) {
  const root = env.SystemRoot || env.windir || "C:\\Windows";
  const candidates = [env.ComSpec, path.join(root, "System32", "cmd.exe")].filter(Boolean);
  for (const candidate of candidates) {
    try {
      if (fs.existsSync(candidate)) return candidate;
    } catch {
      // sıradaki adayı dene
    }
  }
  return "cmd.exe";
}

const JAVA_SCRIPT_SOURCE = `import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.SourceType;

public class DecompileTargeted extends GhidraScript {
    private void prepareFunction(Function fn) {
        if (fn == null) return;
        Listing listing = currentProgram.getListing();
        FunctionManager fm = currentProgram.getFunctionManager();
        for (int pass = 0; pass < 2; pass++) {
            InstructionIterator it = listing.getInstructions(fn.getBody(), true);
            while (it.hasNext()) {
            Instruction ins = it.next();
            FlowType ft = ins.getFlowType();
            if (ft.isJump() && !ft.isConditional() && !ins.getAddress().equals(fn.getEntryPoint()) && ins.getReferencesFrom().length > 0) {
                Address to = ins.getReferencesFrom()[0].getToAddress();
                if (to != null && to.isMemoryAddress() && !fn.getBody().contains(to)) {
                    try {
                        ins.setFlowOverride(FlowOverride.CALL_RETURN);
                    } catch (Exception ignored) {}
                }
            }
            if ((ft.isCall() || (ft.isJump() && !ft.isConditional())) && ins.getReferencesFrom().length > 0) {
                Address to = ins.getReferencesFrom()[0].getToAddress();
                if (to == null || !to.isMemoryAddress() || fn.getBody().contains(to)) continue;
                if (fm.getFunctionAt(to) == null) {
                    if (listing.getInstructionAt(to) == null) {
                        DisassembleCommand d = new DisassembleCommand(to, new AddressSet(to, to), false);
                        d.enableCodeAnalysis(false);
                        d.applyTo(currentProgram, monitor);
                    }
                    Instruction ti = listing.getInstructionAt(to);
                    Address endAddr = (ti != null) ? ti.getMaxAddress() : to;
                    try {
                        Function tf = fm.createFunction(null, to, new AddressSet(to, endAddr), SourceType.ANALYSIS);
                        if (tf != null) {
                            tf.setNoReturn(false);
                            tf.setComment("REA_STUB");
                        }
                    } catch (Exception ignored) {}
                }
            }
            }
        }
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args == null || args.length == 0) {
            return;
        }
        String joined = String.join(",", args);
        String[] rvas = joined.split("[,;\\\\s]+");

        long imageBaseOffset = currentProgram.getImageBase().getOffset();
        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);
        try {
            for (String raw : rvas) {
                String clean = raw.trim();
                if (clean.isEmpty()) continue;
                long rva = clean.startsWith("0x") || clean.startsWith("0X")
                    ? Long.parseUnsignedLong(clean.substring(2), 16)
                    : Long.parseUnsignedLong(clean, 16);
                Address addr = currentProgram.getImageBase().add(rva);
                Function existingFn = getFunctionAt(addr);
                if (existingFn != null && "REA_STUB".equals(existingFn.getComment())) {
                    currentProgram.getFunctionManager().removeFunction(addr);
                    existingFn = null;
                }
                if (existingFn == null) {
                    AddressSet scope = new AddressSet(addr, addr.add(0x8000));
                    DisassembleCommand dis = new DisassembleCommand(addr, scope, true);
                    dis.enableCodeAnalysis(false);
                    dis.applyTo(currentProgram, monitor);
                    CreateFunctionCmd cf = new CreateFunctionCmd(addr);
                    cf.applyTo(currentProgram, monitor);
                }
                Function fn = getFunctionAt(addr);
                if (fn != null && "REA_STUB".equals(fn.getComment())) {
                    fn.setComment(null);
                }
                prepareFunction(fn);
                String body = fn != null ? String.valueOf(fn.getBody()) : "";
                println("===REA_FN_START===" + clean.toLowerCase() + "|" + Long.toHexString(imageBaseOffset) + "|" + body);
                if (fn != null) {
                    DecompileResults res = ifc.decompileFunction(fn, 25, monitor);
                    if (res != null && res.getDecompiledFunction() != null) {
                        println(res.getDecompiledFunction().getC());
                    } else {
                        println("/* Decompile hatasi: " + (res != null ? res.getErrorMessage() : "bilinmiyor") + " */");
                    }
                } else {
                    println("/* Fonksiyon siniri olusturulamadi (adres: " + addr + ") */");
                }
                println("===REA_FN_END===" + clean.toLowerCase());
            }
        } finally {
            ifc.dispose();
        }
    }
}
`;

const projectQueues = new Map();

function enqueueForProject(key, taskFn) {
  const prev = projectQueues.get(key) || Promise.resolve();
  const next = prev.then(taskFn, taskFn);
  projectQueues.set(
    key,
    next.catch(() => {}),
  );
  return next;
}

export function sha256File(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    const stream = fs.createReadStream(filePath);
    stream.on("data", (d) => hash.update(d));
    stream.on("error", reject);
    stream.on("end", () => resolve(hash.digest("hex")));
  });
}

function normalizeRvaHex(rvaInput) {
  const s = String(rvaInput || "").trim().toLowerCase();
  const num = s.startsWith("0x") ? Number.parseInt(s.slice(2), 16) : Number(rvaInput);
  if (!Number.isFinite(num) || num <= 0) {
    throw new Error(`Geçersiz RVA adresi: ${rvaInput}`);
  }
  return `0x${num.toString(16)}`;
}

function sanitizeCIdentifier(label) {
  return String(label || "")
    .replaceAll("::", "__")
    .replace(/[^A-Za-z0-9_]/g, "_")
    .replace(/^_+/, "")
    .slice(0, 72) || "fn_resolved";
}

export function enrichGhidraC(rawC, imageBaseHex, il2cppIndex) {
  if (!rawC) return { code: "", resolvedCalls: [], sourceHints: [] };
  const imageBase = imageBaseHex ? Number.parseInt(imageBaseHex, 16) : 0;
  const resolvedCalls = [];
  const seenCalls = new Set();
  const sourceHints = new Set();

  const strippedRaw = rawC
    .replace(
      /\/\*\s*WARNING:\s*(?:Removing unreachable block|Possible PIC construction|Globals starting with|Restarting|Type propagation|Subroutine does not return|Treating indirect jump)[\s\S]*?\*\/[ \t]*\r?\n?/g,
      "",
    )
    .replace(/^[ \t]+\r?$/gm, "")
    .replace(/\n{3,}/g, "\n\n");

  const code = strippedRaw.replace(/\b(?:func_0x|FUN_)([0-9a-fA-F]{5,16})\b/g, (full, hex) => {
    const absAddr = Number.parseInt(hex, 16);
    if (!Number.isFinite(absAddr)) return full;
    const rva = absAddr >= imageBase ? absAddr - imageBase : absAddr;
    const label = il2cppIndex?.resolveAddressLabel?.(rva);
    if (!label) return `${full}_rva_0x${rva.toString(16)}`;

    const usym = il2cppIndex?.lookupSourceAtRva?.(rva);
    if (usym?.file) sourceHints.add(`${usym.file}:${usym.line}`);
    if (!seenCalls.has(label)) {
      seenCalls.add(label);
      resolvedCalls.push({ rva: `0x${rva.toString(16)}`, label });
    }
    return `${sanitizeCIdentifier(label)} /* 0x${rva.toString(16)} */`;
  });

  return {
    code: code.trim(),
    resolvedCalls,
    sourceHints: [...sourceHints].slice(0, 20),
  };
}

function parseHeadlessOutput(stdout) {
  const results = new Map();
  const lines = String(stdout || "").split(/\r?\n/);
  let cur = null;

  for (let line of lines) {
    // INFO DecompileTargeted.java> prefixini temizle
    const prefixIdx = line.indexOf("DecompileTargeted.java> ");
    if (prefixIdx >= 0) {
      line = line.slice(prefixIdx + "DecompileTargeted.java> ".length);
    }
    const startMatch = /^===REA_FN_START===([0-9a-fx]+)\|([0-9a-f]*)\|(.*)$/i.exec(line.trim());
    if (startMatch) {
      cur = {
        rva: normalizeRvaHex(startMatch[1]),
        imageBaseHex: startMatch[2] || "0",
        body: startMatch[3] || "",
        codeLines: [],
      };
      continue;
    }
    const endMatch = /^===REA_FN_END===([0-9a-fx]+)/i.exec(line.trim());
    if (endMatch && cur) {
      results.set(cur.rva, {
        rva: cur.rva,
        imageBaseHex: cur.imageBaseHex,
        body: cur.body,
        rawC: cur.codeLines.join("\n").replace(/\(GhidraScript\)\s*$/, "").trim(),
      });
      cur = null;
      continue;
    }
    if (cur) {
      cur.codeLines.push(line);
    }
  }
  return results;
}

/**
 * Yerel Ghidra headless aracını kullanarak (Windows REA'nın reddettiği ELF .so dahil)
 * hedeflenen RVA fonksiyonlarını analiz olmadan doğrudan C pseudocode'a çevirir.
 */
export async function decompileTargetedWithGhidra({
  settings,
  binaryPath,
  rvas,
  il2cppIndex = null,
  signal = null,
  onProgress = () => {},
  timeoutMs = 150_000,
}) {
  if (!binaryPath || !fs.existsSync(binaryPath)) {
    throw new Error(`Native ikili dosya bulunamadı: ${binaryPath}`);
  }
  const ghidraDir = settings?.ghidraInstallDir;
  const headlessBat = ghidraDir
    ? path.join(ghidraDir, "support", process.platform === "win32" ? "analyzeHeadless.bat" : "analyzeHeadless")
    : "";
  if (!headlessBat || !fs.existsSync(headlessBat)) {
    throw new Error(
      `Ghidra kurulumu bulunamadı (${ghidraDir || "boş"}). Ayarlar -> GHIDRA_INSTALL_DIR yolunu kontrol edin.`,
    );
  }

  const normalizedRvas = [...new Set((rvas || []).map(normalizeRvaHex))].slice(0, 6);
  if (normalizedRvas.length === 0) {
    throw new Error("Decompile edilecek en az bir RVA adresi gerekli.");
  }

  const sha = await sha256File(binaryPath);
  const cacheBase = path.join(WORKSPACE_DIR, "ghidra-cache", sha.slice(0, 16));
  const scriptsDir = path.join(WORKSPACE_DIR, "ghidra-cache", "_scripts");
  const scriptPath = path.join(scriptsDir, "DecompileTargeted.java");
  const decompCachePath = path.join(cacheBase, "decomp-cache.json");
  const importedMarker = path.join(cacheBase, `.imported.v${DECOMP_CACHE_VERSION}.ok`);

  fs.mkdirSync(cacheBase, { recursive: true });
  fs.mkdirSync(scriptsDir, { recursive: true });
  if (!fs.existsSync(scriptPath) || fs.readFileSync(scriptPath, "utf8") !== JAVA_SCRIPT_SOURCE) {
    fs.writeFileSync(scriptPath, JAVA_SCRIPT_SOURCE, "utf8");
  }

  let cacheObj = {};
  if (fs.existsSync(decompCachePath)) {
    try {
      cacheObj = JSON.parse(fs.readFileSync(decompCachePath, "utf8")) || {};
    } catch {
      cacheObj = {};
    }
  }

  const isFreshCache = (entry) => Boolean(entry?.rawC && entry?.v === DECOMP_CACHE_VERSION);
  const missingRvas = normalizedRvas.filter((r) => !isFreshCache(cacheObj[r]));
  if (missingRvas.length === 0) {
    return normalizedRvas.map((r) => {
      const entry = cacheObj[r];
      const enriched = enrichGhidraC(entry.rawC, entry.imageBaseHex, il2cppIndex);
      return { rva: r, cached: true, body: entry.body || "", ...enriched };
    });
  }

  await enqueueForProject(cacheBase, async () => {
    // Tekrar kontrol (kuyruk beklerken başka çağrı doldurmuş olabilir)
    if (fs.existsSync(decompCachePath)) {
      try {
        cacheObj = JSON.parse(fs.readFileSync(decompCachePath, "utf8")) || {};
      } catch {
        cacheObj = {};
      }
    }
    const stillMissing = normalizedRvas.filter((r) => !isFreshCache(cacheObj[r]));
    if (stillMissing.length === 0) return;

    const projName = "target_proj";
    const binName = path.basename(binaryPath);
    const hasExisting =
      fs.existsSync(importedMarker) &&
      fs.existsSync(path.join(cacheBase, `${projName}.gpr`));

    if (!hasExisting) {
      // Yarı kalmış veya eski sürümlü proje varsa temizle
      for (const f of [`${projName}.gpr`, `${projName}.rep`, ".imported.ok"]) {
        fs.rmSync(path.join(cacheBase, f), { recursive: true, force: true });
      }
    }

    onProgress(
      hasExisting
        ? `Ghidra ile ${stillMissing.length} fonksiyon C koduna çevriliyor...`
        : `Ghidra ilk kez ${binName} indeksliyor ve fonksiyonları çeviriyor (~35-65 sn)...`,
    );

    const args = hasExisting
      ? [
          cacheBase,
          projName,
          "-process",
          binName,
          "-noanalysis",
          "-readOnly",
          "-scriptPath",
          scriptsDir,
          "-postScript",
          "DecompileTargeted.java",
          stillMissing.join(","),
        ]
      : [
          cacheBase,
          projName,
          "-import",
          binaryPath,
          "-noanalysis",
          "-scriptPath",
          scriptsDir,
          "-postScript",
          "DecompileTargeted.java",
          stillMissing.join(","),
        ];

    const env = { ...process.env };
    if (!env.MAXMEM) env.MAXMEM = "6G";
    if (settings?.javaHome && fs.existsSync(settings.javaHome)) {
      env.JAVA_HOME = settings.javaHome;
      const javaBin = path.join(settings.javaHome, "bin");
      if (fs.existsSync(javaBin)) {
        env.PATH = `${javaBin}${path.delimiter}${env.PATH || ""}`;
      }
    }
    delete env.ELECTRON_RUN_AS_NODE;

    const quoteCmdArg = (s) => {
      const str = String(s);
      if (/[\r\n"&|<>^%]/.test(str)) {
        throw new Error(`Ghidra komut argümanı güvensiz karakter içeriyor: ${str}`);
      }
      return `"${str}"`;
    };

    const stdout = await new Promise((resolve, reject) => {
      if (signal?.aborted) {
        reject(new Error("İşlem kullanıcı tarafından durduruldu."));
        return;
      }

      const useWinShell = process.platform === "win32";
      const spawnCmd = useWinShell ? resolveWindowsCommandShell() : headlessBat;
      const spawnArgs = useWinShell
        ? ["/d", "/s", "/c", `"${[headlessBat, ...args].map(quoteCmdArg).join(" ")}"`]
        : args;

      if (useWinShell) {
        env.ComSpec = spawnCmd;
        // cmd.exe'nin alt süreçleri (java.exe vb.) System32'yi bulabilsin.
        if (path.isAbsolute(spawnCmd)) {
          const shellDir = path.dirname(spawnCmd);
          const pathParts = String(env.PATH || "").split(path.delimiter);
          if (!pathParts.some((part) => part.toLowerCase() === shellDir.toLowerCase())) {
            env.PATH = `${shellDir}${path.delimiter}${env.PATH || ""}`;
          }
        }
      }

      const proc = spawn(spawnCmd, spawnArgs, {
        env,
        shell: false,
        windowsHide: true,
        windowsVerbatimArguments: useWinShell,
        stdio: ["ignore", "pipe", "pipe"],
      });

      const killProcTree = () => {
        if (process.platform === "win32" && proc.pid) {
          try {
            spawn("taskkill", ["/PID", String(proc.pid), "/T", "/F"], { windowsHide: true, stdio: "ignore" });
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
      };

      let out = "";
      let err = "";
      const timer = setTimeout(() => {
        killProcTree();
        reject(new Error(`Ghidra hedef decompile zaman aşımına uğradı (${Math.round(timeoutMs / 1000)} sn).`));
      }, timeoutMs);

      const onAbort = () => {
        clearTimeout(timer);
        killProcTree();
        reject(new Error("İşlem kullanıcı tarafından durduruldu."));
      };
      if (signal) {
        signal.addEventListener("abort", onAbort, { once: true });
      }

      proc.stdout.on("data", (d) => {
        out += d.toString("utf8");
      });
      proc.stderr.on("data", (d) => {
        err += d.toString("utf8");
      });
      proc.on("error", (spawnErr) => {
        clearTimeout(timer);
        if (signal) signal.removeEventListener("abort", onAbort);
        if (spawnErr?.code === "ENOENT") {
          reject(
            new Error(
              `Ghidra başlatılamadı: "${spawnCmd}" bulunamadı. Ghidra kurulumunu ve cmd.exe erişimini kontrol et.`,
            ),
          );
          return;
        }
        reject(spawnErr);
      });
      proc.on("close", (code) => {
        clearTimeout(timer);
        if (signal) signal.removeEventListener("abort", onAbort);
        if (code !== 0 && !out.includes("===REA_FN_START===")) {
          reject(
            new Error(
              `Ghidra headless hatası (kod=${code}): ${(err || out).slice(-600)}`,
            ),
          );
          return;
        }
        resolve(out);
      });
    });

    const parsed = parseHeadlessOutput(stdout);
    if (
      !hasExisting &&
      parsed.size > 0 &&
      fs.existsSync(path.join(cacheBase, `${projName}.gpr`))
    ) {
      fs.writeFileSync(importedMarker, new Date().toISOString(), "utf8");
    }

    for (const [rva, item] of parsed.entries()) {
      cacheObj[rva] = { ...item, v: DECOMP_CACHE_VERSION };
    }
    fs.writeFileSync(decompCachePath, JSON.stringify(cacheObj, null, 2), "utf8");
  });

  return normalizedRvas.map((r) => {
    const entry = cacheObj[r];
    if (!entry) {
      return {
        rva: r,
        cached: false,
        code: `/* ${r} için Ghidra çıktısı üretilemedi */`,
        resolvedCalls: [],
        sourceHints: [],
      };
    }
    const enriched = enrichGhidraC(entry.rawC, entry.imageBaseHex, il2cppIndex);
    return {
      rva: r,
      cached: false,
      body: entry.body || "",
      ...enriched,
    };
  });
}
