// Gera js/exemplos.js com os arquivos de exemplos/, para a página abrir sem buscar nada na rede.
// Uma pasta vira um exemplo de várias partes (o Check Point manda Gaia e regras juntos).
// O rótulo de cada exemplo vem de js/textos.js, na chave ex_<nome sem extensão>.
import { readdirSync, readFileSync, writeFileSync, statSync } from 'node:fs';

const raiz = new URL('..', import.meta.url);
const pasta = new URL('exemplos/', raiz);
const ORDEM = [
  'mikrotik-inseguro.rsc',
  'mikrotik-endurecido.rsc',
  'fortigate-inseguro.conf',
  'pfsense-inseguro.xml',
  'opnsense-inseguro.xml',
  'ipfire-inseguro.txt',
  'sophos-inseguro.xml',
  'checkpoint-inseguro',
  'paloalto-inseguro.xml',
  'asa-inseguro.cfg',
];
const ler = (url) => readFileSync(url, 'utf8').replace(/\r\n/g, '\n');
const exemplos = ORDEM.filter((n) => readdirSync(pasta).includes(n)).map((nome) => {
  const url = new URL(nome, pasta);
  if (!statSync(url).isDirectory()) return { nome, texto: ler(url) };
  const sub = new URL(`${nome}/`, pasta);
  return { nome, partes: readdirSync(sub).sort().map((p) => ({ nome: p, texto: ler(new URL(p, sub)) })) };
});
const saida = `// Gerado por ferramentas/montar-exemplos.js. Não edite à mão.\nexport const EXEMPLOS = ${JSON.stringify(exemplos, null, 1)};\n`;
writeFileSync(new URL('js/exemplos.js', raiz), saida);
console.log(`${exemplos.length} exemplos em js/exemplos.js`);
