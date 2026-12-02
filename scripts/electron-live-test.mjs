// Gerçek REA ile bu projeyi Electron hedefi olarak açar ve araçları çalıştırır.
import { detectEnvironmentDefaults } from "../config/defaults.js";
import { ReaClientManager } from "../backend/reaClient.js";
import { TargetSession } from "../backend/targetResolver.js";
import { CodeEvidenceStore } from "../backend/codeExtractor.js";
import { AgentOrchestrator } from "../backend/agentOrchestrator.js";

const settings = detectEnvironmentDefaults();
const rea = new ReaClientManager(
  (l) => {
    if (!l.includes("stderr")) console.log(l);
  },
  () => {},
);

const targetSession = new TargetSession(rea, (m) => console.log(`[hedef] ${m}`));
const codeStore = new CodeEvidenceStore();
const orch = new AgentOrchestrator({ llamaManager: null, reaClient: rea, targetSession, codeStore });

try {
  console.log("1) Bu proje Electron hedefi olarak açılıyor...");
  const target = await targetSession.openLocalTarget(settings, process.cwd());
  console.log("   kind:", target.kind);
  console.log("   evidenceId:", target.evidenceId || "(yok)");
  console.log("   format:", target.format);
  console.log("   dosya sayısı:", target.files?.length);

  console.log("\n2) search_files('renderer')");
  const search = await orch.executeTool(settings, "search_files", { query: "renderer" });
  console.log("   eşleşme:", search.match_count, search.files?.slice(0, 8));

  console.log("\n3) read_source_file('ui/renderer.js', 1-40)");
  const read = await orch.executeTool(
    settings,
    "read_source_file",
    { file_path: "ui/renderer.js", start_line: 1, line_count: 40 },
    () => {},
  );
  console.log("   satır aralığı:", read.shown_range, "| toplam satır:", read.total_lines);
  console.log("   ilk satır:", read.code.split("\n")[0]);

  console.log("\n4) trace_feature(channel, 'agent:send-chat')");
  try {
    const trace = await orch.executeTool(settings, "trace_feature", { kind: "channel", value: "agent:send-chat" }, () => {});
    const traceText = JSON.stringify(trace);
    console.log("   sonuç uzunluğu:", traceText.length);
    console.log("   örnek:", traceText.slice(0, 600));
  } catch (err) {
    console.error("   izleme hatası:", err?.message || err);
  }

  console.log("\n5) inspect_module_facts('ui/renderer.js')");
  try {
    const facts = await orch.executeTool(settings, "inspect_module_facts", { file_path: "ui/renderer.js" }, () => {});
    console.log("   facts:", JSON.stringify(facts).slice(0, 600));
  } catch (err) {
    console.error("   facts hatası:", err?.message || err);
  }

  console.log("\n6) Sepet: çıkarılan kod sayısı =", codeStore.items.length);
  if (codeStore.items.length) {
    codeStore.toggleBasket(codeStore.items[0].id);
    const res = codeStore.exportBundle({
      targetName: "rea-studio",
      featureTitle: "canli-test",
      exportsDir: settings.exportsDir,
    });
    console.log("   dışa aktarıldı:", res.path, `(${res.count} blok)`);
  }
} catch (err) {
  console.error("CANLI TEST HATASI:", err?.message || err);
  process.exitCode = 1;
} finally {
  await targetSession.closeCurrent(settings);
  await rea.close();
}
