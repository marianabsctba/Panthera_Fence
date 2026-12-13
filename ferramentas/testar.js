// Testes do núcleo: node ferramentas/testar.js
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { analisar, detectar } from '../js/analisar.js';
import { abrir } from '../js/arquivo.js';
import { mascarar } from '../js/achado.js';
import { lerFaixa, ipParaNumero, textoFaixa, lerPortas } from '../js/rede.js';
import { comparar } from '../js/versao.js';

let falhas = 0;
const conferir = (nome, ok) => {
  console.log(ok ? 'ok   ' : 'FALHA', nome);
  if (!ok) falhas++;
};
const raiz = new URL('..', import.meta.url);
const exemplo = (n) => readFileSync(new URL(`exemplos/${n}`, raiz), 'utf8');
const ids = (r) => new Set(r.achados.map((a) => a.id));
const ip = ipParaNumero;

// Rede e versão.
conferir('faixa com máscara', textoFaixa(lerFaixa('10.1.2.3 255.255.0.0')) === '10.1.0.0/16');
conferir('faixa com traço', textoFaixa(lerFaixa('10.0.0.1-10.0.0.9')) === '10.0.0.1-10.0.0.9');
conferir('portas', JSON.stringify(lerPortas('22,80-81')) === '[{"de":22,"ate":22},{"de":80,"ate":81}]');
conferir('versão 6.49.10 > 6.49.7', comparar('6.49.10', '6.49.7') > 0);
conferir('máscara de segredo', !mascarar('add name=joao password=Joao@2024 service=pptp').includes('Joao@2024'));
conferir('máscara de ENC', !mascarar('set psksecret ENC abcdef123456').includes('abcdef123456'));
conferir('máscara em XML', !mascarar('<pre-shared-key>segredo123</pre-shared-key>').includes('segredo123'));

// Detecção.
const esperado = { 'mikrotik-inseguro.rsc': 'mikrotik', 'mikrotik-endurecido.rsc': 'mikrotik', 'fortigate-inseguro.conf': 'fortigate', 'pfsense-inseguro.xml': 'pfsense', 'sophos-inseguro.xml': 'sophos' };
for (const [n, f] of Object.entries(esperado)) conferir(`detecta ${n}`, detectar(exemplo(n)) === f);
let erroBinario = false;
try { detectar('\0\x01\x02lixo'); } catch { erroBinario = true; }
conferir('recusa binário', erroBinario);

// MikroTik.
const mi = analisar(exemplo('mikrotik-inseguro.rsc'));
for (const id of ['MT-SERVICO-EXPOSTO-WINBOX', 'MT-DNS-ABERTO', 'MT-SOCKS', 'MT-PPTP', 'MT-CVE-2018-14847', 'GE-REGRA-ABRE-TUDO', 'GE-NAT-PORTA-PERIGOSA']) conferir(`MikroTik inseguro: ${id}`, ids(mi).has(id));
conferir('MikroTik inseguro: nota 0', mi.nota === 0);
const me = analisar(exemplo('mikrotik-endurecido.rsc'));
conferir('MikroTik endurecido: só informação', me.achados.every((a) => a.severidade === 'info'));
const wan = (m, porta, proto = 'tcp') => m.modelo.simular({ origem: ip('203.0.113.9'), destino: 'equipamento', protocolo: proto, porta, entrada: 'ether1' });
conferir('MikroTik endurecido: Winbox bloqueado da internet', wan(me, 8291).decisao === 'bloqueia');
conferir('MikroTik endurecido: DNS bloqueado da internet', wan(me, 53, 'udp').decisao === 'bloqueia');
conferir('MikroTik endurecido: LAN chega no Winbox', me.modelo.simular({ origem: ip('192.168.88.10'), destino: 'equipamento', protocolo: 'tcp', porta: 8291, entrada: 'bridge' }).decisao === 'passa');
conferir('MikroTik inseguro: RDP redirecionado passa', wan(mi, 3389).decisao === 'passa');

// FortiGate.
const fg = analisar(exemplo('fortigate-inseguro.conf'));
for (const id of ['FG-GERENCIA-WAN-HTTP', 'FG-CVE-2024-21762', 'FG-ADMIN-SEM-TRUSTHOST', 'FG-IPSEC-FRACO', 'FG-VPN-SEM-2FA', 'GE-REGRA-ABRE-TUDO', 'GE-NAT-PORTA-PERIGOSA']) conferir(`FortiGate: ${id}`, ids(fg).has(id));
conferir('FortiGate: 7.2.4 fora da CVE-2022-42475', !ids(fg).has('FG-CVE-2022-42475'));
const fgSim = fg.modelo.simular({ origem: ip('203.0.113.9'), destino: 'equipamento', protocolo: 'tcp', porta: 3389, entrada: 'wan1' });
conferir('FortiGate: RDP pela VIP passa na política 2', fgSim.decisao === 'passa' && fgSim.regra.id === '2');
conferir('FortiGate: porta qualquer na WAN bloqueada', fg.modelo.simular({ origem: ip('203.0.113.9'), destino: 'equipamento', protocolo: 'tcp', porta: 9999, entrada: 'wan1' }).decisao === 'bloqueia');

// pfSense.
const pf = analisar(exemplo('pfsense-inseguro.xml'));
for (const id of ['PF-GERENCIA-WAN-WEB', 'PF-GERENCIA-WAN-SSH', 'PF-DNS-ABERTO', 'PF-IPSEC-AGRESSIVO', 'GE-REGRA-NUNCA-VALE', 'GE-NAT-PORTA-PERIGOSA']) conferir(`pfSense: ${id}`, ids(pf).has(id));
conferir('pfSense: SMTP da LAN passa (a regra de bloqueio vem depois)', pf.modelo.simular({ origem: ip('10.10.0.5'), destino: ip('8.8.8.8'), protocolo: 'tcp', porta: 25, entrada: 'lan' }).decisao === 'passa');
conferir('pfSense: porta qualquer na WAN bloqueada', pf.modelo.simular({ origem: ip('203.0.113.9'), destino: 'equipamento', protocolo: 'tcp', porta: 9999, entrada: 'wan' }).decisao === 'bloqueia');
conferir('pfSense: evidência mascarada', !JSON.stringify(pf.achados).includes('segredo123'));

// Sophos.
const so = analisar(exemplo('sophos-inseguro.xml'));
for (const id of ['SO-ACESSO-WAN-HTTPS', 'SO-ACESSO-WAN-USERPORTAL', 'SO-IPSEC-FRACO', 'SO-SEM-BLOQUEIO-LOGIN', 'GE-NAT-PORTA-PERIGOSA']) conferir(`Sophos: ${id}`, ids(so).has(id));
conferir('Sophos: admin pela WAN na porta 4444 passa', so.modelo.simular({ origem: ip('203.0.113.9'), destino: 'equipamento', protocolo: 'tcp', porta: 4444, entrada: 'WAN' }).decisao === 'passa');

// Pacote .tar e .tar.gz do Sophos.
function tar(nome, conteudo) {
  const dados = Buffer.from(conteudo, 'utf8');
  const cab = Buffer.alloc(512);
  cab.write(nome, 0);
  cab.write('0000644\0', 100);
  cab.write(`${dados.length.toString(8).padStart(11, '0')}\0`, 124);
  cab.write('0', 156);
  cab.write('ustar\0', 257);
  const corpo = Buffer.alloc(Math.ceil(dados.length / 512) * 512);
  dados.copy(corpo);
  return Buffer.concat([cab, corpo, Buffer.alloc(1024)]);
}
const pacote = tar('API-123/Entities.xml', exemplo('sophos-inseguro.xml'));
conferir('abre .tar do Sophos', detectar(await abrir(new Uint8Array(pacote))) === 'sophos');
conferir('abre .tar.gz do Sophos', detectar(await abrir(new Uint8Array(gzipSync(pacote)))) === 'sophos');

// Nada de travessão nos textos do projeto.
const TRAVESSAO = new RegExp(`[${String.fromCharCode(0x2013, 0x2014)}]`);
function arquivos(pasta) {
  return readdirSync(pasta).flatMap((n) => {
    const p = new URL(n, pasta);
    if (n.startsWith('.') || ['fontes', 'node_modules'].includes(n)) return [];
    return statSync(p).isDirectory() ? arquivos(new URL(`${n}/`, pasta)) : [p];
  });
}
const comTravessao = arquivos(raiz).filter((p) => /\.(js|html|css|md|xml|rsc|conf)$/.test(p.pathname) && TRAVESSAO.test(readFileSync(p, 'utf8')));
conferir(`sem travessão${comTravessao.length ? `: ${comTravessao.map((p) => p.pathname).join(', ')}` : ''}`, !comTravessao.length);

console.log(falhas ? `\n${falhas} falha(s)` : '\ntudo certo');
process.exit(falhas ? 1 : 0);
