// Servidor local mínimo para testar (o site em produção é o GitHub Pages).
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';

const raiz = new URL('..', import.meta.url).pathname.replace(/^\/(\w:)/, '$1');
const tipos = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.woff2': 'font/woff2' };
const porta = Number(process.env.PORT || 8644);
createServer(async (req, res) => {
  let caminho = decodeURIComponent(new URL(req.url, 'http://x').pathname);
  if (caminho.endsWith('/')) caminho += 'index.html';
  const arquivo = normalize(join(raiz, caminho));
  if (!arquivo.startsWith(normalize(raiz))) { res.writeHead(403).end(); return; }
  try {
    const dados = await readFile(arquivo);
    res.writeHead(200, { 'content-type': tipos[extname(arquivo)] || 'application/octet-stream', 'cache-control': 'no-store' }).end(dados);
  } catch { res.writeHead(404).end('404'); }
}).listen(porta, () => console.log(`http://localhost:${porta}`));
