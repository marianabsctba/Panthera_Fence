// Gera js/exemplos.js com os arquivos de exemplos/, para a página abrir sem buscar nada na rede.
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

const raiz = new URL('..', import.meta.url);
const pasta = new URL('exemplos/', raiz);
const ROTULOS = {
  'mikrotik-inseguro.rsc': 'MikroTik com problemas',
  'mikrotik-endurecido.rsc': 'MikroTik bem configurado',
  'fortigate-inseguro.conf': 'FortiGate com problemas',
  'pfsense-inseguro.xml': 'pfSense com problemas',
  'sophos-inseguro.xml': 'Sophos com problemas',
};
const exemplos = readdirSync(pasta).filter((n) => ROTULOS[n]).sort((a, b) => Object.keys(ROTULOS).indexOf(a) - Object.keys(ROTULOS).indexOf(b))
  .map((nome) => ({ nome, rotulo: ROTULOS[nome], texto: readFileSync(new URL(nome, pasta), 'utf8') }));
const saida = `// Gerado por ferramentas/montar-exemplos.js. Não edite à mão.\nexport const EXEMPLOS = ${JSON.stringify(exemplos, null, 1)};\n`;
writeFileSync(new URL('js/exemplos.js', raiz), saida);
console.log(`${exemplos.length} exemplos em js/exemplos.js`);
