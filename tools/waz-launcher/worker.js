// Serves run.ps1 directly instead of redirecting to GitHub: old Windows 10 PowerShell starts on TLS 1.0, which
// raw.githubusercontent.com refuses.
const SRC = 'https://raw.githubusercontent.com/afu-it/wa-zip-cleaner/main/run.ps1';

export default {
  async fetch() {
    const r = await fetch(SRC, { cf: { cacheTtl: 60, cacheEverything: true } });
    if (!r.ok) return new Response(`Write-Host 'waz.afuit.dev: GitHub error ${r.status}, try again in a minute.'`, { status: 502, headers: { 'content-type': 'text/plain; charset=utf-8' } });
    return new Response(r.body, { headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' } });
  },
};
