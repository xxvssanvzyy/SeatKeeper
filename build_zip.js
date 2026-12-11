const fs = require('fs'), zlib = require('zlib'), path = require('path');
const base = path.join(__dirname, 'payload');
const privateDirectories = new Set(['__pycache__', 'backups', 'browser_profile', 'cache', 'temp']);
const appFiles = new Set([
  'bt_names.py', 'desktop_lock.py', 'icon-256.png', 'icon.ico', 'lan_presence.py',
  'local_pairing.py', 'maintenance.py', 'make_shortcuts.py', 'menu_lock.py', 'README.md',
  'sentinel.py', 'ui.html', 'uia.py', 'uninstall.ps1', 'wechat_state.py',
]);
const panelFiles = new Set([
  'SentinelPanel.exe', 'Microsoft.Web.WebView2.Core.dll', 'Microsoft.Web.WebView2.WinForms.dll',
  'WebView2Loader.dll', 'WEBVIEW2-LICENSE.txt',
]);
const segnoFiles = new Set([
  '__init__.py', 'consts.py', 'encoder.py', 'utils.py', 'writers.py', 'LICENSE', 'UPSTREAM.txt',
]);
const runtimeFiles = new Set([
  'python.exe', 'pythonw.exe', 'python3.dll', 'python313.dll', 'python313._pth',
  'vcruntime140.dll', 'vcruntime140_1.dll', 'LICENSE.txt',
]);
// The bundled runtime serves the app and its documented commands. These demos,
// developer utilities and mail/FTP/RPC server modules have no app entry point.
const unusedStdlib = new Set([
  '__hello__', '__phello__', 'antigravity', 'this', 'bdb', 'compileall', 'cProfile',
  'doctest', 'modulefinder', 'pdb', 'pickletools', 'profile', 'pstats', 'pyclbr',
  'symtable', 'tabnanny', 'timeit', 'trace', 'zipapp', 'ftplib', 'imaplib',
  'mailbox', 'poplib', 'smtplib', 'wsgiref', 'xmlrpc',
]);

function ships(relativePath) {
  const parts = relativePath.split(path.sep);
  const [group, entry, module] = parts;
  const depth = parts.length;
  if (depth === 1) return appFiles.has(group);
  if (group === 'panel') return depth === 2 && panelFiles.has(entry);
  if (group === 'segno') return depth === 2 && segnoFiles.has(entry);
  if (group !== 'runtime') return false;
  if (depth === 2) return runtimeFiles.has(entry);
  if (entry === 'DLLs') return depth === 3 && /\.(dll|pyd)$/i.test(module);
  const stem = module.replace(/\.py$/, '');
  return entry === 'Lib' && relativePath.endsWith('.py') && !unusedStdlib.has(stem);
}

const files = [];
(function walk(d) {
  for (const e of fs.readdirSync(d, { withFileTypes: true })) {
    const p = path.join(d, e.name);
    if (e.isDirectory()) {
      if (!privateDirectories.has(e.name.toLowerCase())) walk(p);
    } else if (e.isFile() && ships(path.relative(base, p))) {
      files.push(p);
    }
  }
})(base);
files.sort();
const chunks = [], central = [];
let offset = 0;
const crcTable = [];
for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; crcTable[n] = c >>> 0; }
const crc32 = b => { let c = 0xFFFFFFFF; for (let i = 0; i < b.length; i++) c = crcTable[(c ^ b[i]) & 0xFF] ^ (c >>> 8); return (c ^ 0xFFFFFFFF) >>> 0; };
for (const f of files) {
  const name = path.relative(base, f).split(path.sep).join('/');
  const content = fs.readFileSync(f);
  const comp = zlib.deflateRawSync(content, { level: 9 });
  const useComp = comp.length < content.length;
  const data = useComp ? comp : content;
  const crc = crc32(content);
  const nameBuf = Buffer.from(name, 'utf8');
  const lh = Buffer.alloc(30);
  lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(0x0800, 6);
  lh.writeUInt16LE(useComp ? 8 : 0, 8); lh.writeUInt16LE(0, 10); lh.writeUInt16LE(0x5021, 12);
  lh.writeUInt32LE(crc, 14); lh.writeUInt32LE(data.length, 18); lh.writeUInt32LE(content.length, 22);
  lh.writeUInt16LE(nameBuf.length, 26); lh.writeUInt16LE(0, 28);
  chunks.push(lh, nameBuf, data);
  const ch = Buffer.alloc(46);
  ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6); ch.writeUInt16LE(0x0800, 8);
  ch.writeUInt16LE(useComp ? 8 : 0, 10); ch.writeUInt16LE(0, 12); ch.writeUInt16LE(0x5021, 14);
  ch.writeUInt32LE(crc, 16); ch.writeUInt32LE(data.length, 20); ch.writeUInt32LE(content.length, 24);
  ch.writeUInt16LE(nameBuf.length, 28); ch.writeUInt32LE(offset, 42);
  central.push(Buffer.concat([ch, nameBuf]));
  offset += 30 + nameBuf.length + data.length;
}
const cd = Buffer.concat(central);
const eocd = Buffer.alloc(22);
eocd.writeUInt32LE(0x06054b50, 0); eocd.writeUInt16LE(files.length, 8); eocd.writeUInt16LE(files.length, 10);
eocd.writeUInt32LE(cd.length, 12); eocd.writeUInt32LE(offset, 16);
fs.writeFileSync(path.join(__dirname, 'payload.zip'), Buffer.concat([...chunks, cd, eocd]));
console.log('payload.zip files:', files.length, 'size:', offset + cd.length + 22);
