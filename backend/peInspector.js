import { readFile } from "node:fs/promises";

const PE32 = 0x10b;
const PE32_PLUS = 0x20b;
const MACHINES = { 0x14c: "x86", 0x8664: "x64", 0x1c0: "arm", 0x1c4: "armnt", 0xaa64: "arm64" };
const INTERESTING = [
  /^https?:\/\//i,
  /Software\\/i,
  /^[A-Za-z]:\\|\\\\|\.(dll|exe|sys|ini)\b/i,
  /error|fail|invalid|licen[cs]e|warning|copyright|serial|register|trial/i,
];

function makeReader(buf) {
  const ok = (o, n) => Number.isInteger(o) && o >= 0 && o + n <= buf.length;
  return {
    ok,
    u16: (o) => (ok(o, 2) ? buf.readUInt16LE(o) : 0),
    u32: (o) => (ok(o, 4) ? buf.readUInt32LE(o) : 0),
    cstr(o, max = 256) {
      if (!ok(o, 1)) return "";
      const lim = Math.min(buf.length, o + max);
      let e = o;
      while (e < lim && buf[e] !== 0) e++;
      return buf.toString("latin1", o, e);
    },
  };
}

function shannon(buf, start, len) {
  const end = Math.min(buf.length, start + len);
  const n = end - start;
  if (start < 0 || n <= 0) return 0;
  const counts = new Array(256).fill(0);
  for (let i = start; i < end; i++) counts[buf[i]]++;
  let h = 0;
  for (const c of counts) {
    if (c) {
      const p = c / n;
      h -= p * Math.log2(p);
    }
  }
  return Math.round(h * 100) / 100;
}

function extractInterestingStrings(buf, maxStrings) {
  const out = [];
  const seen = new Set();
  const limit = Math.min(buf.length, 16 * 1024 * 1024);
  let start = -1;
  for (let i = 0; i <= limit && out.length < maxStrings; i++) {
    const b = i < limit ? buf[i] : 0;
    const printable = b >= 0x20 && b <= 0x7e;
    if (printable) {
      if (start < 0) start = i;
    } else if (start >= 0) {
      const len = i - start;
      if (len >= 6 && len <= 220) {
        const str = buf.toString("latin1", start, i).trim();
        if (str.length >= 6 && !seen.has(str) && INTERESTING.some((re) => re.test(str))) {
          seen.add(str);
          out.push(str);
        }
      }
      start = -1;
    }
  }
  return out;
}

export async function inspectPeBinary(filePath, { maxImports = 400, maxExports = 400, maxStrings = 120 } = {}) {
  let buf;
  try {
    buf = await readFile(filePath);
  } catch (err) {
    return { ok: false, reason: `read failed: ${err.message}` };
  }

  try {
    const r = makeReader(buf);
    if (buf.length < 64 || buf[0] !== 0x4d || buf[1] !== 0x5a) {
      return { ok: false, reason: "not an MZ executable" };
    }

    const lfanew = r.u32(0x3c);
    if (r.u32(lfanew) !== 0x00004550) return { ok: false, reason: "missing PE signature" };

    const coff = lfanew + 4;
    const machine = r.u16(coff);
    const numSections = Math.min(r.u16(coff + 2), 96);
    const timeDateStamp = r.u32(coff + 4);
    const sizeOfOpt = r.u16(coff + 16);

    const opt = lfanew + 24;
    const magic = r.u16(opt);
    if (magic !== PE32 && magic !== PE32_PLUS) {
      return { ok: false, reason: `unsupported optional header magic 0x${magic.toString(16)}` };
    }
    const is64 = magic === PE32_PLUS;
    const entryPointRva = r.u32(opt + 16);
    const imageBase = is64 ? r.u32(opt + 24) + r.u32(opt + 28) * 2 ** 32 : r.u32(opt + 28);
    const ddOff = opt + (is64 ? 112 : 96);
    const numDd = r.u32(opt + (is64 ? 108 : 92));
    const dataDir = (i) =>
      numDd > i
        ? { rva: r.u32(ddOff + i * 8), size: r.u32(ddOff + i * 8 + 4) }
        : { rva: 0, size: 0 };

    const sections = [];
    const secOff = opt + sizeOfOpt;
    for (let i = 0; i < numSections && r.ok(secOff + i * 40, 40); i++) {
      const o = secOff + i * 40;
      const rawOffset = r.u32(o + 20);
      const rawSize = r.u32(o + 16);
      sections.push({
        name: buf.toString("latin1", o, o + 8).replace(/\0[\s\S]*$/, ""),
        virtualSize: r.u32(o + 8),
        virtualAddress: r.u32(o + 12),
        rawSize,
        rawOffset,
        characteristics: r.u32(o + 36),
        entropy: shannon(buf, rawOffset, rawSize),
      });
    }
    const packedLikely = sections.some((s) => s.entropy >= 7.2 && s.rawSize >= 16384);

    const rvaToOffset = (rva) => {
      for (const s of sections) {
        const span = Math.max(s.virtualSize, s.rawSize);
        if (rva >= s.virtualAddress && rva < s.virtualAddress + span) {
          const off = s.rawOffset + (rva - s.virtualAddress);
          return r.ok(off, 1) ? off : -1;
        }
      }
      return -1;
    };

    const imports = [];
    const importedDlls = new Set();
    const impDir = dataDir(1);
    if (impDir.rva && impDir.size) {
      const thunkSize = is64 ? 8 : 4;
      for (let d = rvaToOffset(impDir.rva); d >= 0 && r.ok(d, 20) && imports.length < maxImports; d += 20) {
        const oft = r.u32(d);
        const nameRva = r.u32(d + 12);
        const ft = r.u32(d + 16);
        if (!oft && !nameRva && !ft) break;
        const dll = r.cstr(rvaToOffset(nameRva));
        if (!dll) continue;
        importedDlls.add(dll);
        for (let t = rvaToOffset(oft || ft); t >= 0 && r.ok(t, thunkSize) && imports.length < maxImports; t += thunkSize) {
          const lo = r.u32(t);
          const hi = is64 ? r.u32(t + 4) : 0;
          if (!lo && !hi) break;
          const byOrdinal = is64 ? (hi & 0x80000000) !== 0 : (lo & 0x80000000) !== 0;
          let fn;
          if (byOrdinal) {
            fn = `#${lo & 0xffff}`;
          } else {
            const h = rvaToOffset(lo);
            fn = h >= 0 ? r.cstr(h + 2) : "";
          }
          if (fn) imports.push({ dll, name: fn });
        }
      }
    }

    const exports = [];
    const expDir = dataDir(0);
    if (expDir.rva && expDir.size) {
      const e = rvaToOffset(expDir.rva);
      if (e >= 0 && r.ok(e, 40)) {
        const base = r.u32(e + 16);
        const numNames = Math.min(r.u32(e + 24), maxExports);
        const funcsOff = rvaToOffset(r.u32(e + 28));
        const namesOff = rvaToOffset(r.u32(e + 32));
        const ordsOff = rvaToOffset(r.u32(e + 36));
        if (funcsOff >= 0 && namesOff >= 0 && ordsOff >= 0) {
          for (let i = 0; i < numNames; i++) {
            const nameRva = r.u32(namesOff + i * 4);
            const ordIdx = r.u16(ordsOff + i * 2);
            const fnRva = r.u32(funcsOff + ordIdx * 4);
            const name = r.cstr(rvaToOffset(nameRva));
            if (name) exports.push({ name, ordinal: base + ordIdx, rva: `0x${fnRva.toString(16)}` });
          }
        }
      }
    }

    const strings = extractInterestingStrings(buf, maxStrings);
    const explorerProcedures = [
      ...exports.map((ex) => ({ name: ex.name, address: ex.rva, external: false })),
      ...imports.map((im) => ({
        name: `${im.dll}::${im.name}`,
        address: `EXTERNAL:${im.dll}!${im.name}`,
        external: true,
      })),
    ];

    return {
      ok: true,
      arch: MACHINES[machine] || `0x${machine.toString(16)}`,
      is64,
      imageBase,
      timeDateStamp,
      entryPointRva: `0x${entryPointRva.toString(16)}`,
      sections,
      packedLikely,
      importedDlls: [...importedDlls],
      imports,
      exports,
      strings,
      explorerProcedures,
    };
  } catch (err) {
    return { ok: false, reason: err?.message || String(err) };
  }
}

/**
 * Diskteki herhangi bir PE/native binary içinde hem ASCII hem UTF-16LE (Windows Unicode)
 * metin araması yapar. Stripped Windows C++/MFC uygulamalarında ~20-50 ms'de gerçek sonuç döner.
 */
export async function searchBinaryStrings(
  filePath,
  pattern = "",
  { limit = 60, maxBytes = 32 * 1024 * 1024, peInfo = null, procedures = [] } = {},
) {
  let buf;
  try {
    buf = await readFile(filePath);
  } catch (err) {
    return { ok: false, matches: [], error: err?.message || String(err) };
  }
  const rawNeedle = String(pattern || "").trim().toLowerCase();
  const scanLen = Math.min(buf.length, maxBytes);

  const offsetToVa = (off) => {
    if (!peInfo?.ok || !Array.isArray(peInfo.sections)) return null;
    for (const s of peInfo.sections) {
      if (off >= s.rawOffset && off < s.rawOffset + s.rawSize) {
        return peInfo.imageBase + s.virtualAddress + (off - s.rawOffset);
      }
    }
    return null;
  };

  const codeSections = peInfo?.ok
    ? peInfo.sections.filter((s) => (s.characteristics & 0x20000000) !== 0 || s.name === ".text")
    : [];

  const sortedFns = Array.isArray(procedures)
    ? procedures
        .filter((p) => p && typeof p === "object" && !p.external && p.address)
        .map((p) => ({
          name: p.name,
          address: p.address,
          start: Number.parseInt(String(p.address).replace(/^0x/i, ""), 16),
          size: Number(p.size || 0),
        }))
        .filter((p) => Number.isFinite(p.start))
    : [];

  const findContainingFn = (codeVa) => {
    for (const fn of sortedFns) {
      if (fn.size > 0 && codeVa >= fn.start && codeVa < fn.start + fn.size) {
        return `${fn.name} (${fn.address})`;
      }
    }
    return null;
  };

  const findXrefsForVa = (strVa) => {
    if (!strVa || !peInfo?.ok || peInfo.is64 || codeSections.length === 0) return [];
    const needle4 = Buffer.alloc(4);
    try {
      needle4.writeUInt32LE(strVa >>> 0, 0);
    } catch {
      return [];
    }
    const refs = [];
    for (const sec of codeSections) {
      let pos = sec.rawOffset;
      const end = Math.min(buf.length, sec.rawOffset + sec.rawSize);
      while (pos < end && refs.length < 3) {
        const hit = buf.indexOf(needle4, pos);
        if (hit < 0 || hit >= end) break;
        const codeVa = peInfo.imageBase + sec.virtualAddress + (hit - sec.rawOffset);
        const fn = findContainingFn(codeVa);
        refs.push(fn ? `${fn} @ 0x${codeVa.toString(16)}` : `0x${codeVa.toString(16)}`);
        pos = hit + 4;
      }
      if (refs.length >= 3) break;
    }
    return refs;
  };

  const runScan = (needles) => {
    const matches = [];
    const seen = new Set();

    const pushMatch = (str, offset, encoding) => {
      const clean = str.trim();
      if (clean.length < 4) return;
      const lower = clean.toLowerCase();
      if (needles.length > 0 && !needles.some((n) => lower.includes(n))) return;
      if (seen.has(lower)) return;
      seen.add(lower);
      const va = offsetToVa(offset);
      const xrefs = va && matches.length < 20 ? findXrefsForVa(va) : [];
      matches.push({
        value: clean.slice(0, 220),
        offset: `0x${offset.toString(16)}`,
        ...(va ? { va: `0x${va.toString(16)}` } : {}),
        ...(xrefs.length ? { code_xrefs: xrefs } : {}),
        encoding,
      });
    };

    // 1) ASCII taraması
    let start = -1;
    for (let i = 0; i <= scanLen && matches.length < limit; i++) {
      const b = i < scanLen ? buf[i] : 0;
      if (b >= 0x20 && b <= 0x7e) {
        if (start < 0) start = i;
      } else if (start >= 0) {
        const len = i - start;
        if (len >= 4 && len <= 300) {
          pushMatch(buf.toString("latin1", start, i), start, "ascii");
        }
        start = -1;
      }
    }

    // 2) UTF-16LE (Windows Unicode) taraması
    let uStart = -1;
    for (let i = 0; i + 1 < scanLen && matches.length < limit; i += 2) {
      const lo = buf[i];
      const hi = buf[i + 1];
      if (hi === 0 && lo >= 0x20 && lo <= 0x7e) {
        if (uStart < 0) uStart = i;
      } else if (uStart >= 0) {
        const byteLen = i - uStart;
        if (byteLen >= 8 && byteLen <= 600) {
          pushMatch(buf.toString("utf16le", uStart, i), uStart, "utf16le");
        }
        uStart = -1;
      }
    }
    return matches;
  };

  let matches = runScan(rawNeedle ? [rawNeedle] : []);
  // Çok kelimeli sorgularda ("queue resume pause batch" gibi) tam ifade 0 dönerse kelimelere bölüp OR ile ara.
  if (matches.length === 0 && rawNeedle.includes(" ")) {
    const tokens = rawNeedle
      .split(/\s+/)
      .map((t) => t.replace(/[^a-z0-9_.-]/gi, ""))
      .filter((t) => t.length >= 3)
      .slice(0, 6);
    if (tokens.length > 1) {
      matches = runScan(tokens);
    }
  }

  return { ok: true, matches, total: matches.length, scannedBytes: scanLen };
}
