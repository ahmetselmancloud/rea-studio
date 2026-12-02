# REA Studio

Yerel GGUF modelini (veya OpenAI uyumlu harici bir sunucuyu) ve **REA (Reverse Engineer Anything)** motorunu tek bir masaüstü uygulamasında birleştiren PC ve Android tersine mühendislik / özellik inceleme stüdyosu.

## Kurulum

### Gereksinimler
- **Node.js 20+** (yerleşik `node:sqlite` ve ESM desteği)
- **Windows 10/11** (x64)
- **Opsiyonel harici araçlar** (uygulama içindeki *Ayarlar* panelinden yapılandırılabilir):
  - Yerel model için `llama-server.exe` + `.gguf` model dosyası veya OpenAI uyumlu harici sunucu (örn. LM Studio, Ollama)
  - Android incelemesi için Android Platform Tools (`adb.exe`) ve `jadx-headless-mcp`
  - Native / IL2CPP decompile için **Ghidra** ve **JDK 21**
  - Ekran görüntüsü OCR için **Tesseract OCR**

### Geliştirme Ortamında Çalıştırma
```bash
git clone https://github.com/ahmetselmancloud/rea-studio.git
cd rea-studio
npm install
npm start
```

> İsteğe bağlı olarak `config/user-settings.example.json` dosyasını `config/user-settings.json` olarak kopyalayıp araç yollarını düzenleyebilirsiniz (`config/user-settings.json` `.gitignore` içindedir).

## Testler
```bash
npm test
```

## Windows Uygulaması Olarak Paketleme
- `npm run package` → `release/REA Studio-win32-x64/REA Studio.exe` çıktısını üretir.
- `npm run shortcuts` → Masaüstü, Başlangıç ve Başlat menüsü kısayollarını oluşturur.
- Paketlenmiş modda sohbetler, projeler, kanıtlar ve dışa aktarımlar `%APPDATA%\REA Studio\workspace` altında saklanır; yeniden paketleme mevcut verilere dokunmaz.
- Geliştirme modunda veriler proje dizinindeki `workspace/` altında tutulur.

## Desteklenen Hedefler
- **Bilgisayar (PC):** `.exe`, `.dll`, Electron `app.asar` / JS klasörleri, Unity `.NET` (`Assembly-CSharp.dll`), Go/Rust/C/C++ (Ghidra ile hedefli decompile) veya çalışan açık pencereler.
- **Telefon (ADB):** USB Hata Ayıklama açık bağlı Android cihazlar — paket listeleme, ekrandaki aktif uygulamayı yakalama, APK çekme, IL2CPP / Hermes / DEX analizi ve JADX ile Java/Smali koduna çevirme.

## İpuçları
- **Derin Düşünme** kapalıyken yanıtlar çok daha hızlı gelir; karmaşık decompile analizlerinde açabilirsiniz.
- Sağ paneldeki **Kod Sepetim** sekmesinden topladığınız kod bloklarını tek bir `.md` dosyası olarak dışa aktarabilirsiniz (geliştirme modunda `workspace/exports/`, paketlenmiş modda `%APPDATA%\REA Studio\workspace\exports\`).

## Geliştirme Yol Haritası
- Ayrıntılı yol haritası: [`docs/ROADMAP.md`](docs/ROADMAP.md)
