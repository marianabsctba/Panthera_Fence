// Testes do núcleo: node ferramentas/testar.js
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { analisar, detectar } from '../js/analisar.js';
import { abrir } from '../js/arquivo.js';
import { mascarar } from '../js/achado.js';
import { lerFaixa, ipParaNumero, textoFaixa, lerPortas } from '../js/rede.js';
import { comparar } from '../js/versao.js';
import { definirLingua, LINGUAS } from '../js/i18n.js';
import { TEXTOS } from '../js/textos.js';
import { EXEMPLOS } from '../js/exemplos.js';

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
const esperado = { 'mikrotik-inseguro.rsc': 'mikrotik', 'mikrotik-endurecido.rsc': 'mikrotik', 'fortigate-inseguro.conf': 'fortigate', 'pfsense-inseguro.xml': 'pfsense', 'opnsense-inseguro.xml': 'opnsense', 'ipfire-inseguro.txt': 'ipfire', 'sophos-inseguro.xml': 'sophos', 'checkpoint-inseguro/gaia.txt': 'checkpoint', 'checkpoint-inseguro/regras.json': 'checkpoint', 'paloalto-inseguro.xml': 'paloalto', 'asa-inseguro.cfg': 'asa' };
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

// OPNsense.
const op = analisar(exemplo('opnsense-inseguro.xml'));
for (const id of ['PF-GERENCIA-WAN-WEB', 'PF-SSH-ROOT', 'PF-SNMP-PUBLIC', 'PF-ADMIN-PADRAO', 'GE-NAT-PORTA-PERIGOSA']) conferir(`OPNsense: ${id}`, ids(op).has(id));
conferir('OPNsense: fabricante', op.modelo.equipamento.fabricante === 'OPNsense');

// Check Point: as duas partes juntas, e cada uma sozinha.
const partesCp = ['gaia.txt', 'regras.json'].map((n) => ({ nome: n, texto: exemplo(`checkpoint-inseguro/${n}`) }));
const cp = analisar(partesCp);
for (const id of ['CP-GATEWAY-EXPOSTO-HTTPS', 'CP-SEM-REGRA-FURTIVA', 'CP-TELNET', 'CP-GAIA-CLIENTES-LIVRES', 'CP-SNMP-FRACO', 'CP-CVE-2024-24919', 'GE-REGRA-ABRE-TUDO', 'GE-REGRA-PORTA-PERIGOSA', 'GE-REGRA-NUNCA-VALE']) conferir(`Check Point: ${id}`, ids(cp).has(id));
conferir('Check Point: sem alerta de parte faltando', !ids(cp).has('CP-SEM-GAIA') && !ids(cp).has('CP-SEM-BASE-DE-REGRAS'));
conferir('Check Point: só regras avisa do Gaia', ids(analisar([partesCp[1]])).has('CP-SEM-GAIA'));
conferir('Check Point: só Gaia avisa das regras', ids(analisar([partesCp[0]])).has('CP-SEM-BASE-DE-REGRAS'));
const cpRdp = cp.modelo.simular({ origem: ip('203.0.113.9'), destino: ip('10.10.0.20'), protocolo: 'tcp', porta: 3389, entrada: 'eth0' });
conferir('Check Point: RDP da internet passa na regra 3', cpRdp.decisao === 'passa' && cpRdp.regra.id === '3');
conferir('Check Point: hash de senha mascarado', !JSON.stringify(cp.achados).includes('Qk1c9v0WmZ8sT2yH4nB6rP0qL3xJ5dF7gS9aE1uC'));
let erroMistura = false;
try { analisar([partesCp[0], { nome: 'x.rsc', texto: exemplo('mikrotik-inseguro.rsc') }]); } catch { erroMistura = true; }
conferir('recusa fabricantes misturados', erroMistura);

// Palo Alto.
const pa = analisar(exemplo('paloalto-inseguro.xml'));
for (const id of ['PA-GERENCIA-WAN-HTTPS', 'PA-CVE-2024-3400', 'PA-CVE-2024-0012', 'PA-REGRA-SEM-PERFIL', 'PA-VPN-FRACA', 'PA-SNMP-COMUNIDADE', 'GE-NAT-PORTA-PERIGOSA']) conferir(`Palo Alto: ${id}`, ids(pa).has(id));
conferir('Palo Alto: RDP publicado não vira achado duplicado', !ids(pa).has('GE-REGRA-PORTA-PERIGOSA'));
const paRdp = pa.modelo.simular({ origem: ip('203.0.113.9'), destino: ip('203.0.113.31'), protocolo: 'tcp', porta: 3389, entrada: 'untrust' });
conferir('Palo Alto: RDP pelo NAT passa na regra rdp-fornecedor', paRdp.decisao === 'passa' && paRdp.regra.id === 'rdp-fornecedor');
conferir('Palo Alto: SMB da internet bloqueado entre zonas', pa.modelo.simular({ origem: ip('203.0.113.9'), destino: ip('10.30.0.25'), protocolo: 'tcp', porta: 445, entrada: 'untrust' }).decisao === 'bloqueia');
conferir('Palo Alto: 10.2.12-h2 fora da CVE-2024-0012', !analisar(exemplo('paloalto-inseguro.xml').replace('detail-version="10.2.7"', 'detail-version="10.2.12-h2"')).achados.some((a) => a.id === 'PA-CVE-2024-0012'));

// Cisco ASA.
const as = analisar(exemplo('asa-inseguro.cfg'));
for (const id of ['ASA-GERENCIA-WAN-HTTP', 'ASA-GERENCIA-WAN-SSH', 'ASA-VPN-REMOTA', 'ASA-SSH-V1', 'ASA-IKE-FRACO', 'ASA-IKE-AGRESSIVO', 'GE-NAT-PORTA-PERIGOSA', 'GE-REGRA-REDUNDANTE']) conferir(`ASA: ${id}`, ids(as).has(id));
const asRdp = as.modelo.simular({ origem: ip('203.0.113.9'), destino: 'equipamento', protocolo: 'tcp', porta: 3389, entrada: 'outside' });
conferir('ASA: RDP pelo NAT da interface passa na ACL', asRdp.decisao === 'passa' && asRdp.regra?.acl === 'OUTSIDE_IN');
conferir('ASA: SMB da internet cai no deny', as.modelo.simular({ origem: ip('203.0.113.9'), destino: ip('10.50.0.30'), protocolo: 'tcp', porta: 445, entrada: 'outside' }).decisao === 'bloqueia');
conferir('ASA: versão lida', as.modelo.equipamento.versao === '9.12.4');

// IPFire.
const ipf = analisar(exemplo('ipfire-inseguro.txt'));
for (const id of ['IF-SSH-WAN', 'IF-WEB-WAN', 'IF-SSH-SENHA', 'IF-SSH-TUNEL', 'IF-ENCAMINHAMENTO-LIBERADO', 'GE-NAT-PORTA-PERIGOSA']) conferir(`IPFire: ${id}`, ids(ipf).has(id));
conferir('IPFire: RDP da internet passa pelo DNAT', ipf.modelo.simular({ origem: ip('203.0.113.9'), destino: 'equipamento', protocolo: 'tcp', porta: 3389, entrada: 'RED' }).decisao === 'passa');
conferir('IPFire: porta qualquer da RED bloqueada', ipf.modelo.simular({ origem: ip('203.0.113.9'), destino: 'equipamento', protocolo: 'tcp', porta: 9999, entrada: 'RED' }).decisao === 'bloqueia');
const ipfSmb = ipf.modelo.simular({ origem: ip('10.40.0.50'), destino: ip('10.40.0.17'), protocolo: 'tcp', porta: 445, entrada: 'GREEN' });
conferir('IPFire: notebook da TI chega no SMB pelo objeto', ipfSmb.decisao === 'passa' && ipfSmb.regra?.chave === 2);
conferir('IPFire: SMB da internet bloqueado', ipf.modelo.simular({ origem: ip('203.0.113.9'), destino: ip('10.40.0.17'), protocolo: 'tcp', porta: 445, entrada: 'RED' }).decisao === 'bloqueia');

// Línguas: todo texto de achado muda quando a língua muda.
const chaves = (l) => Object.keys(TEXTOS[l]).sort().join(',');
for (const l of LINGUAS) conferir(`textos da tela completos em ${l}`, chaves(l) === chaves('pt'));
const rodarExemplo = (ex) => analisar(ex.partes ?? ex.texto);
const iguais = [];
for (const ex of EXEMPLOS) {
  definirLingua('pt');
  const base = rodarExemplo(ex);
  for (const l of ['en', 'es']) {
    definirLingua(l);
    const outro = rodarExemplo(ex);
    base.achados.forEach((a, i) => {
      const b = outro.achados[i];
      if (a.titulo === b.titulo) iguais.push(`${l} ${a.id} titulo`);
      if (a.porque === b.porque && a.porque.length > 40) iguais.push(`${l} ${a.id} porque`);
    });
    const sim = outro.modelo.simular({ origem: ip('203.0.113.9'), destino: 'equipamento', protocolo: 'tcp', porta: 9999, entrada: outro.modelo.pontosDeEntrada[0] });
    if (sim.passos.some((x) => /\b(linha|nenhuma|regra|padrão)\b/.test(x))) iguais.push(`${l} ${ex.nome} passos`);
  }
}
definirLingua('pt');
conferir(`achados traduzidos${iguais.length ? `: ${iguais.join('; ')}` : ''}`, !iguais.length);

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

// Backup .ipf do IPFire: tar.gz com /var/ipfire.
const partesIf = exemplo('ipfire-inseguro.txt').split(/^### \/(.+)$/m).slice(1);
const tarIf = [];
for (let i = 0; i < partesIf.length; i += 2) tarIf.push(tar(partesIf[i], partesIf[i + 1].replace(/^\n/, '')).subarray(0, -1024));
tarIf.push(tar('var/ipfire/backup/lixo.bin', 'x'), Buffer.alloc(1024));
const textoIpf = await abrir(new Uint8Array(gzipSync(Buffer.concat(tarIf))));
conferir('abre backup .ipf do IPFire', detectar(textoIpf) === 'ipfire' && ids(analisar(textoIpf)).has('IF-SSH-WAN'));

// Nada de travessão nos textos do projeto.
const TRAVESSAO = new RegExp(`[${String.fromCharCode(0x2013, 0x2014)}]`);
function arquivos(pasta) {
  return readdirSync(pasta).flatMap((n) => {
    const p = new URL(n, pasta);
    if (n.startsWith('.') || ['fontes', 'node_modules'].includes(n)) return [];
    return statSync(p).isDirectory() ? arquivos(new URL(`${n}/`, pasta)) : [p];
  });
}
const comTravessao = arquivos(raiz).filter((p) => /\.(js|html|css|md|xml|rsc|conf|cfg|json|txt)$/.test(p.pathname) && TRAVESSAO.test(readFileSync(p, 'utf8')));
conferir(`sem travessão${comTravessao.length ? `: ${comTravessao.map((p) => p.pathname).join(', ')}` : ''}`, !comTravessao.length);

console.log(falhas ? `\n${falhas} falha(s)` : '\ntudo certo');
process.exit(falhas ? 1 : 0);
