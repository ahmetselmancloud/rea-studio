import { detectEnvironmentDefaults } from "../config/defaults.js";
import { LlamaManager } from "../backend/llamaManager.js";
import { ReaClientManager } from "../backend/reaClient.js";
import { TargetSession, listRunningPcApps } from "../backend/targetResolver.js";
import { CodeEvidenceStore } from "../backend/codeExtractor.js";
import { AgentOrchestrator } from "../backend/agentOrchestrator.js";

async function main() {
  const settings = detectEnvironmentDefaults();
  console.log("=== 1. Ortam Algılama ===");
  console.log({
    modelPath: settings.modelPath,
    llamaServerPath: settings.llamaServerPath,
    llamaVendorPath: settings.llamaVendorPath,
    adbPath: settings.adbPath,
    ghidraInstallDir: settings.ghidraInstallDir,
    javaHome: settings.javaHome,
    jadxMcpJar: settings.jadxMcpJar,
  });

  console.log("\n=== 2. Çalışan PC Uygulamaları ===");
  const pcApps = await listRunningPcApps();
  console.log(`Açık pencere sayısı: ${pcApps.length}`);

  console.log("\n=== 3. REA MCP + ADB + Hedef Açma Testi ===");
  const rea = new ReaClientManager((l) => console.log(l));
  await rea.ensureConnected(settings);
  console.log(`REA araç sayısı: ${rea.availableTools.size}`);

  const targetSession = new TargetSession(rea, (m) => console.log(`[HEDEF] ${m}`));
  const devices = await targetSession.listPhoneDevices(settings);
  console.log("ADB cihazları:", devices);

  const target = await targetSession.openLocalTarget(settings, process.cwd());
  console.log(`Örnek hedef açıldı: ${target.kind} | ${target.displayName} | dosya=${target.files?.length}`);

  console.log("\n=== 4. Model Motoru + Araç Çağırma Testi ===");
  const llama = new LlamaManager((l) => console.log(l));
  const codeStore = new CodeEvidenceStore();
  const orchestrator = new AgentOrchestrator({ llamaManager: llama, reaClient: rea, targetSession, codeStore });

  try {
    await llama.ensureStarted(settings);
    const events = [];
    const reply = await orchestrator.runChatTurn({
      settings,
      history: [],
      userMessage: "electron/main.js dosyasını oku ve BrowserWindow penceresinin nasıl oluşturulduğunu gerçek kod bloğuyla kısaca anlat.",
      emit: (type, data) => {
        if (type === "tool_start" || type === "tool_result") {
          events.push({ type, data });
          console.log(`[EVENT ${type}]`, JSON.stringify(data));
        }
      },
    });
    console.log("\n=== 5. Model Yanıt Özeti ===");
    console.log(reply.slice(0, 1200));
    console.log(`\nÇıkarılan kod parçası sayısı: ${codeStore.items.length}`);
    console.log(`Kullanılan araç adımı sayısı: ${events.filter((e) => e.type === "tool_start").length}`);
  } finally {
    await targetSession.closeCurrent(settings);
    await rea.close();
    await llama.stop();
    console.log("\nTüm motorlar temiz kapatıldı.");
  }
}

main().catch((err) => {
  console.error("TEST HATASI:", err);
  process.exit(1);
});
