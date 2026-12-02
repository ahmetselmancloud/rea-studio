import fs from "node:fs";
import path from "node:path";
import { pipeline } from "node:stream/promises";
import zlib from "node:zlib";

const EOCD_SIG = 0x06054b50;
const ZIP64_EOCD_LOCATOR_SIG = 0x07064b50;
const ZIP64_EOCD_SIG = 0x06064b50;
const CD_SIG = 0x02014b50;
const LFH_SIG = 0x04034b50;

function readExact(fd, length, position) {
  const buf = Buffer.allocUnsafe(length);
  let total = 0;
  while (total < length) {
    const n = fs.readSync(fd, buf, total, length - total, position + total);
    if (n <= 0) break;
    total += n;
  }
  return total === length ? buf : buf.subarray(0, total);
}

function parseZip64Extra(extraBuf, needUncomp, needComp, needOffset) {
  let off = 0;
  const out = {};
  while (off + 4 <= extraBuf.length) {
    const headerId = extraBuf.readUInt16LE(off);
    const dataSize = extraBuf.readUInt16LE(off + 2);
    off += 4;
    if (headerId === 0x0001 && off + dataSize <= extraBuf.length) {
      let cur = off;
      if (needUncomp && cur + 8 <= off + dataSize) {
        out.uncompressedSize = Number(extraBuf.readBigUInt64LE(cur));
        cur += 8;
      }
      if (needComp && cur + 8 <= off + dataSize) {
        out.compressedSize = Number(extraBuf.readBigUInt64LE(cur));
        cur += 8;
      }
      if (needOffset && cur + 8 <= off + dataSize) {
        out.localHeaderOffset = Number(extraBuf.readBigUInt64LE(cur));
      }
      break;
    }
    off += dataSize;
  }
  return out;
}

/**
 * APK / ZIP dosyasının tamamını belleğe yüklemeden sadece Central Directory'yi okur.
 */
export function listZipEntries(zipPath) {
  const fd = fs.openSync(zipPath, "r");
  try {
    const stat = fs.fstatSync(fd);
    const fileSize = stat.size;
    if (fileSize < 22) {
      throw new Error(`Geçersiz ZIP/APK boyutu: ${zipPath}`);
    }

    const tailLen = Math.min(fileSize, 65558);
    const tailPos = fileSize - tailLen;
    const tail = readExact(fd, tailLen, tailPos);

    let eocdOffsetInTail = -1;
    for (let i = tail.length - 22; i >= 0; i--) {
      if (tail.readUInt32LE(i) === EOCD_SIG) {
        const commentLen = tail.readUInt16LE(i + 20);
        if (i + 22 + commentLen === tail.length) {
          eocdOffsetInTail = i;
          break;
        }
      }
    }
    if (eocdOffsetInTail < 0) {
      throw new Error(`ZIP sonu (EOCD) bulunamadı: ${path.basename(zipPath)}`);
    }

    const totalEntries32 = tail.readUInt16LE(eocdOffsetInTail + 10);
    let cdSize = tail.readUInt32LE(eocdOffsetInTail + 12);
    let cdOffset = tail.readUInt32LE(eocdOffsetInTail + 16);
    let totalEntries = totalEntries32;

    if (
      totalEntries32 === 0xffff ||
      cdSize === 0xffffffff ||
      cdOffset === 0xffffffff
    ) {
      const locInTail = eocdOffsetInTail - 20;
      if (locInTail >= 0 && tail.readUInt32LE(locInTail) === ZIP64_EOCD_LOCATOR_SIG) {
        const z64Off = Number(tail.readBigUInt64LE(locInTail + 8));
        if (z64Off >= 0 && z64Off + 56 <= fileSize) {
          const z64 = readExact(fd, 56, z64Off);
          if (z64.readUInt32LE(0) === ZIP64_EOCD_SIG) {
            totalEntries = Number(z64.readBigUInt64LE(32));
            cdSize = Number(z64.readBigUInt64LE(40));
            cdOffset = Number(z64.readBigUInt64LE(48));
          }
        }
      }
    }

    if (cdOffset < 0 || cdSize < 0 || cdOffset + cdSize > fileSize) {
      throw new Error(`ZIP Central Directory aralığı bozuk: ${path.basename(zipPath)}`);
    }

    const cdBuf = readExact(fd, cdSize, cdOffset);
    const entries = [];
    let pos = 0;

    while (pos + 46 <= cdBuf.length && entries.length < Math.max(totalEntries, 500_000)) {
      if (cdBuf.readUInt32LE(pos) !== CD_SIG) break;
      const flags = cdBuf.readUInt16LE(pos + 8);
      const method = cdBuf.readUInt16LE(pos + 10);
      let compressedSize = cdBuf.readUInt32LE(pos + 20);
      let uncompressedSize = cdBuf.readUInt32LE(pos + 24);
      const nameLen = cdBuf.readUInt16LE(pos + 28);
      const extraLen = cdBuf.readUInt16LE(pos + 30);
      const commentLen = cdBuf.readUInt16LE(pos + 32);
      let localHeaderOffset = cdBuf.readUInt32LE(pos + 42);

      const utf8 = (flags & 0x0800) !== 0;
      const name = cdBuf
        .subarray(pos + 46, pos + 46 + nameLen)
        .toString(utf8 ? "utf8" : "latin1");

      if (
        compressedSize === 0xffffffff ||
        uncompressedSize === 0xffffffff ||
        localHeaderOffset === 0xffffffff
      ) {
        const extra = cdBuf.subarray(pos + 46 + nameLen, pos + 46 + nameLen + extraLen);
        const z64 = parseZip64Extra(
          extra,
          uncompressedSize === 0xffffffff,
          compressedSize === 0xffffffff,
          localHeaderOffset === 0xffffffff,
        );
        if (z64.compressedSize !== undefined) compressedSize = z64.compressedSize;
        if (z64.uncompressedSize !== undefined) uncompressedSize = z64.uncompressedSize;
        if (z64.localHeaderOffset !== undefined) localHeaderOffset = z64.localHeaderOffset;
      }

      entries.push({
        name,
        method,
        compressedSize,
        uncompressedSize,
        localHeaderOffset,
        encrypted: (flags & 0x0001) !== 0,
      });

      pos += 46 + nameLen + extraLen + commentLen;
    }

    return entries;
  } finally {
    fs.closeSync(fd);
  }
}

function resolveDataSpan(fd, entry) {
  const lfh = readExact(fd, 30, entry.localHeaderOffset);
  if (lfh.length < 30 || lfh.readUInt32LE(0) !== LFH_SIG) {
    throw new Error(`ZIP yerel başlık geçersiz: ${entry.name}`);
  }
  const fnameLen = lfh.readUInt16LE(26);
  const extraLen = lfh.readUInt16LE(28);
  return {
    dataStart: entry.localHeaderOffset + 30 + fnameLen + extraLen,
    compressedSize: entry.compressedSize,
  };
}

export function findZipEntry(zipPath, entryName) {
  const entries = listZipEntries(zipPath);
  const norm = String(entryName || "").replaceAll("\\", "/").replace(/^\/+/, "");
  return (
    entries.find((e) => e.name === norm) ||
    entries.find((e) => e.name.toLowerCase() === norm.toLowerCase()) ||
    null
  );
}

export function readZipEntryBuffer(zipPath, entryOrName, maxBytes = 128 * 1024 * 1024) {
  const entry =
    typeof entryOrName === "string" ? findZipEntry(zipPath, entryOrName) : entryOrName;
  if (!entry) {
    throw new Error(`Arşiv içinde dosya bulunamadı: ${entryOrName}`);
  }
  if (entry.encrypted) {
    throw new Error(`Arşiv girdisi şifreli: ${entry.name}`);
  }
  if (entry.uncompressedSize > maxBytes) {
    throw new Error(
      `Dosya bellek sınırını aşıyor (${entry.uncompressedSize} > ${maxBytes}): ${entry.name}`,
    );
  }

  const fd = fs.openSync(zipPath, "r");
  try {
    const { dataStart, compressedSize } = resolveDataSpan(fd, entry);
    const raw = readExact(fd, compressedSize, dataStart);
    if (entry.method === 0) {
      return raw;
    }
    if (entry.method === 8) {
      return zlib.inflateRawSync(raw);
    }
    throw new Error(`Desteklenmeyen ZIP sıkıştırma yöntemi (${entry.method}): ${entry.name}`);
  } finally {
    fs.closeSync(fd);
  }
}

export async function extractZipEntryToFile(zipPath, entryOrName, outFilePath) {
  const entry =
    typeof entryOrName === "string" ? findZipEntry(zipPath, entryOrName) : entryOrName;
  if (!entry) {
    throw new Error(`Arşiv içinde dosya bulunamadı: ${entryOrName}`);
  }
  if (entry.encrypted) {
    throw new Error(`Arşiv girdisi şifreli: ${entry.name}`);
  }

  fs.mkdirSync(path.dirname(outFilePath), { recursive: true });
  const tmpPath = `${outFilePath}.tmp_${process.pid}_${Date.now()}`;

  const fd = fs.openSync(zipPath, "r");
  let dataStart;
  let compressedSize;
  try {
    ({ dataStart, compressedSize } = resolveDataSpan(fd, entry));
  } finally {
    fs.closeSync(fd);
  }

  if (compressedSize === 0) {
    fs.writeFileSync(outFilePath, Buffer.alloc(0));
    return outFilePath;
  }

  if (entry.method !== 0 && entry.method !== 8) {
    throw new Error(`Desteklenmeyen ZIP sıkıştırma yöntemi (${entry.method}): ${entry.name}`);
  }

  try {
    const srcStream = fs.createReadStream(zipPath, {
      start: dataStart,
      end: dataStart + compressedSize - 1,
    });
    const dstStream = fs.createWriteStream(tmpPath);

    if (entry.method === 0) {
      await pipeline(srcStream, dstStream);
    } else {
      await pipeline(srcStream, zlib.createInflateRaw(), dstStream);
    }

    fs.renameSync(tmpPath, outFilePath);
    return outFilePath;
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // ignore
    }
    throw err;
  }
}
