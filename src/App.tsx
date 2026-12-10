import {useMemo, useState} from 'react';
import {
  Check,
  Copy,
  Download,
  FileCode2,
  FolderTree,
  ShieldCheck,
  Smartphone,
} from 'lucide-react';

const optionalKeystoreUrls = import.meta.glob<string>('/android/app/debug.keystore', {
  query: '?url',
  import: 'default',
  eager: true,
});
const debugKeystoreUrl: string | undefined = Object.values(optionalKeystoreUrls)[0];

const rawModules = import.meta.glob<string>(
  '/android/**/*.{kt,kts,xml,toml,properties,pro,md,example}',
  {
    query: '?raw',
    import: 'default',
    eager: true,
  },
);

const crcTable = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(bytes: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    c = crcTable[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function buildZipBlob(entries: Array<{path: string; data: Uint8Array}>): Blob {
  const encoder = new TextEncoder();
  const localParts: Uint8Array[] = [];
  const centralParts: Uint8Array[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBytes = encoder.encode(entry.path);
    const data = entry.data;
    const crc = crc32(data);

    const localHeader = new Uint8Array(30 + nameBytes.length);
    const lv = new DataView(localHeader.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true);
    lv.setUint16(6, 0x0800, true);
    lv.setUint16(8, 0, true);
    lv.setUint16(10, 0, true);
    lv.setUint16(12, 0, true);
    lv.setUint32(14, crc, true);
    lv.setUint32(18, data.length, true);
    lv.setUint32(22, data.length, true);
    lv.setUint16(26, nameBytes.length, true);
    lv.setUint16(28, 0, true);
    localHeader.set(nameBytes, 30);

    localParts.push(localHeader, data);

    const centralHeader = new Uint8Array(46 + nameBytes.length);
    const cv = new DataView(centralHeader.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true);
    cv.setUint16(6, 20, true);
    cv.setUint16(8, 0x0800, true);
    cv.setUint16(10, 0, true);
    cv.setUint16(12, 0, true);
    cv.setUint16(14, 0, true);
    cv.setUint32(16, crc, true);
    cv.setUint32(20, data.length, true);
    cv.setUint32(24, data.length, true);
    cv.setUint16(28, nameBytes.length, true);
    cv.setUint16(30, 0, true);
    cv.setUint16(32, 0, true);
    cv.setUint16(34, 0, true);
    cv.setUint16(36, 0, true);
    cv.setUint32(38, 0, true);
    cv.setUint32(42, offset, true);
    centralHeader.set(nameBytes, 46);

    centralParts.push(centralHeader);
    offset += localHeader.length + data.length;
  }

  const centralSize = centralParts.reduce((acc, p) => acc + p.length, 0);
  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(4, 0, true);
  ev.setUint16(6, 0, true);
  ev.setUint16(8, entries.length, true);
  ev.setUint16(10, entries.length, true);
  ev.setUint32(12, centralSize, true);
  ev.setUint32(16, offset, true);
  ev.setUint16(20, 0, true);

  return new Blob([...localParts, ...centralParts, eocd] as BlobPart[], {
    type: 'application/zip',
  });
}

export default function App() {
  const files = useMemo(() => {
    return Object.entries(rawModules)
      .map(([path, content]) => ({
        path: path.replace(/^\/android\//, ''),
        content,
      }))
      .sort((a, b) => a.path.localeCompare(b.path));
  }, []);

  const [selectedPath, setSelectedPath] = useState<string>(
    () =>
      files.find((f) => f.path.endsWith('app/build.gradle.kts'))?.path ??
      files[0]?.path ??
      '',
  );
  const [filter, setFilter] = useState('');
  const [copied, setCopied] = useState(false);
  const [downloading, setDownloading] = useState(false);

  const filteredFiles = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return files;
    return files.filter((f) => f.path.toLowerCase().includes(q));
  }, [files, filter]);

  const activeFile = useMemo(
    () => files.find((f) => f.path === selectedPath) ?? files[0],
    [files, selectedPath],
  );

  const handleCopy = async () => {
    if (!activeFile) return;
    await navigator.clipboard.writeText(activeFile.content);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const handleDownloadZip = async () => {
    setDownloading(true);
    try {
      const encoder = new TextEncoder();
      const entries: Array<{path: string; data: Uint8Array}> = files.map((f) => ({
        path: `0Virus-Android/${f.path}`,
        data: encoder.encode(f.content),
      }));

      if (debugKeystoreUrl) {
        const keystoreRes = await fetch(debugKeystoreUrl);
        if (keystoreRes.ok) {
          const buf = await keystoreRes.arrayBuffer();
          entries.push({
            path: '0Virus-Android/app/debug.keystore',
            data: new Uint8Array(buf),
          });
        }
      }

      const blob = buildZipBlob(entries);
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = '0Virus-Android-Kotlin-Compose.zip';
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    } finally {
      setDownloading(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      <header className="border-b border-slate-800 bg-slate-900/80 px-6 py-4 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="h-10 w-10 rounded-xl bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center text-emerald-400">
            <ShieldCheck className="h-6 w-6" />
          </div>
          <div>
            <h1 className="text-lg font-bold tracking-tight">
              0Virus — Código Fuente Nativo Android (Kotlin + Jetpack Compose)
            </h1>
            <p className="text-xs text-slate-400 flex items-center gap-1.5">
              <Smartphone className="h-3.5 w-3.5" />
              Explorador del proyecto Gradle en /android (no es una versión web/PWA)
            </p>
          </div>
        </div>

        <button
          type="button"
          onClick={handleDownloadZip}
          disabled={downloading}
          className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 disabled:opacity-60 text-slate-950 font-semibold text-sm px-4 py-2 transition-colors cursor-pointer"
        >
          <Download className="h-4 w-4" />
          {downloading
            ? 'Empaquetando...'
            : `Descargar proyecto Android (.zip) · ${files.length + (debugKeystoreUrl ? 1 : 0)} archivos`}
        </button>
      </header>

      <div className="flex-1 grid grid-cols-1 lg:grid-cols-[340px_1fr] min-h-0">
        <aside className="border-r border-slate-800 bg-slate-900/40 flex flex-col min-h-0">
          <div className="p-3 border-b border-slate-800 space-y-2">
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
              <FolderTree className="h-4 w-4 text-emerald-400" />
              Estructura Android ({files.length} archivos{debugKeystoreUrl ? ' + debug.keystore' : ''})
            </div>
            <input
              type="text"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              placeholder="Filtrar archivo (ej. LinkAnalyzer, Room)..."
              className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-1.5 text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-emerald-500"
            />
          </div>

          <div className="overflow-y-auto p-2 space-y-0.5 max-h-[40vh] lg:max-h-[calc(100vh-145px)]">
            {filteredFiles.map((file) => {
              const isSelected = activeFile?.path === file.path;
              return (
                <button
                  key={file.path}
                  type="button"
                  onClick={() => setSelectedPath(file.path)}
                  className={`w-full text-left px-2.5 py-2 rounded-lg text-xs font-mono flex items-center gap-2 transition-colors cursor-pointer ${
                    isSelected
                      ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                      : 'text-slate-300 hover:bg-slate-800/70'
                  }`}
                >
                  <FileCode2 className="h-3.5 w-3.5 shrink-0 opacity-75" />
                  <span className="truncate">{file.path}</span>
                </button>
              );
            })}
            {debugKeystoreUrl ? (
              <div className="px-2.5 py-2 rounded-lg text-xs font-mono text-amber-300/90 bg-amber-500/10 border border-amber-500/20 mt-2">
                app/debug.keystore (PKCS12 binario incluido en ZIP)
              </div>
            ) : null}
          </div>
        </aside>

        <main className="flex flex-col min-w-0 bg-slate-950">
          {activeFile ? (
            <>
              <div className="px-5 py-3 border-b border-slate-800 bg-slate-900/30 flex items-center justify-between gap-3">
                <span className="font-mono text-xs sm:text-sm text-emerald-300 truncate">
                  android/{activeFile.path}
                </span>
                <button
                  type="button"
                  onClick={handleCopy}
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 hover:bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 cursor-pointer shrink-0"
                >
                  {copied ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-emerald-400" />
                      Copiado
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5" />
                      Copiar archivo
                    </>
                  )}
                </button>
              </div>
              <pre className="flex-1 overflow-auto p-5 text-xs sm:text-[13px] leading-relaxed font-mono text-slate-200 max-h-[calc(100vh-145px)]">
                <code>{activeFile.content}</code>
              </pre>
            </>
          ) : null}
        </main>
      </div>
    </div>
  );
}
