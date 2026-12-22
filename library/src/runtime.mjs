// The library is proven on the Node.js versions named by "engines" in package.json, and on no older one. On an older
// Node.js the installation only warns, then some parts work and others fail deep inside with an obscure error (no
// ML-DSA-65, for instance). A security library that half-works is worse than one that says no: it refuses to load.
// 24.24.0 (December 2026) is the newest security release of the 24 line (OpenSSL 3.5.10, crypto fixes such as no prompt
// when parsing a public PEM key); tools/check-updates.mjs fails when a newer security release is published.
export const MINIMUM_NODE='24.24.0';
export function assertSupportedNode(version=process.versions.node) {
  const got=/^(\d+)\.(\d+)\.(\d+)/.exec(String(version)), need=MINIMUM_NODE.split('.').map(Number);
  const have=got?got.slice(1).map(Number):null;
  const older=!have||have[0]<need[0]||(have[0]===need[0]&&(have[1]<need[1]||(have[1]===need[1]&&have[2]<need[2])));
  if(older) throw new Error('hua-proof needs Node.js '+MINIMUM_NODE+' or newer; this is Node.js '+version);
}
assertSupportedNode();
