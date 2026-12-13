// Leitor do "show running-config" do Cisco ASA.

import { lerFaixa, lerPortas, ipParaNumero, ehPrivado, faixaContem, numeroParaIp, IP_INTERNET, QUALQUER } from '../rede.js';
import { casaFaixas, casaServico } from '../simulador.js';
import { tr, lin, qualquer } from '../i18n.js';

export function pareceAsa(t) {
  const inicio = t.slice(0, 20000);
  return /^:?\s*ASA Version \d/m.test(inicio) || (/^nameif \S+/m.test(inicio.replace(/^ +/gm, '')) && /^access-(list|group) /m.test(t));
}

// Nomes de porta que o ASA aceita no lugar do número.
const NOMES_PORTA = {
  ftp: 21, ssh: 22, telnet: 23, smtp: 25, domain: 53, www: 80, http: 80, pop3: 110, sunrpc: 111, nntp: 119, netbios: 139, 'netbios-ssn': 139,
  imap4: 143, snmp: 161, ldap: 389, https: 443, smb: 445, ldaps: 636, sqlnet: 1521, pptp: 1723, rdp: 3389, 'citrix-ica': 1494, h323: 1720,
  kerberos: 88, ntp: 123, isakmp: 500, syslog: 514, lpd: 515, 'netbios-ns': 137, 'netbios-dgm': 138, tftp: 69, bgp: 179,
};
const porta = (x) => (/^\d+$/.test(x) ? Number(x) : NOMES_PORTA[x] ?? null);

export function lerAsa(fonte) {
  const linhas = fonte.split(/\r?\n/);
  // Blocos: linha sem recuo abre, linhas com recuo pertencem a ela.
  const blocos = [];
  let atual = null;
  linhas.forEach((bruta, i) => {
    const l = bruta.replace(/\s+$/, '');
    if (!l.trim() || /^\s*!/.test(l) || /^:/.test(l)) {
      if (/^!/.test(l)) atual = null;
      return;
    }
    if (/^\s/.test(l) && atual) atual.filhos.push({ texto: l.trim(), p: l.trim().split(/\s+/), linha: i + 1 });
    else {
      atual = { texto: l.trim(), p: l.trim().split(/\s+/), linha: i + 1, filhos: [] };
      blocos.push(atual);
    }
  });
  const achar = (re) => blocos.find((b) => re.test(b.texto));
  const todos = (re) => blocos.filter((b) => re.test(b.texto));

  const versao = (fonte.match(/ASA Version ([\d.()]+)/)?.[1] ?? '').replace(/\((\d+)\)/, '.$1').replace(/[()]/g, '');
  const hostname = achar(/^hostname /)?.p[1] ?? '';

  // Interfaces.
  const interfaces = [];
  for (const b of todos(/^interface /)) {
    const nameif = b.filhos.find((f) => f.p[0] === 'nameif')?.p[1];
    if (!nameif) continue;
    const nivel = Number(b.filhos.find((f) => f.p[0] === 'security-level')?.p[1] ?? (nameif === 'inside' ? 100 : 0));
    const ip = b.filhos.find((f) => f.p[0] === 'ip' && f.p[1] === 'address');
    const enderecos = ip && ipParaNumero(ip.p[2]) !== null ? [`${ip.p[2]}/${ip.p[3]}`] : [];
    const dhcp = ip?.p[2] === 'dhcp' || ip?.p[2] === 'pppoe';
    interfaces.push({ nome: nameif, fisica: b.p[1], descricao: b.filhos.find((f) => f.p[0] === 'description')?.texto.slice(12) ?? '', enderecos, nivel, dhcp, linha: b.linha, papel: 'lan' });
  }
  const rota = achar(/^route \S+ 0\.0\.0\.0 0\.0\.0\.0 /);
  for (const it of interfaces) {
    const publico = it.enderecos.some((e) => !ehPrivado(ipParaNumero(e.split('/')[0]) ?? 0));
    if (it.nivel === 0 || it.dhcp || publico || rota?.p[1] === it.nome || /^(outside|internet|wan|external)/i.test(it.nome)) it.papel = 'wan';
  }
  const porNome = new Map(interfaces.map((i) => [i.nome, i]));

  // Objetos e grupos.
  const objRede = new Map();
  const objServ = new Map();
  const grupoRede = new Map();
  const grupoServ = new Map();
  const nats = [];
  for (const b of todos(/^object /)) {
    if (b.p[1] === 'network') {
      // O mesmo objeto aparece de novo mais abaixo, só com o NAT: junta os dois.
      const antes = objRede.get(b.p[2]);
      objRede.set(b.p[2], antes ? { ...antes, filhos: [...antes.filhos, ...b.filhos] } : b);
      for (const f of b.filhos) if (f.p[0] === 'nat') nats.push({ objeto: b.p[2], f, bloco: b });
    } else if (b.p[1] === 'service') objServ.set(b.p[2], b);
  }
  for (const b of todos(/^object-group /)) {
    if (b.p[1] === 'network') grupoRede.set(b.p[2], b);
    else grupoServ.set(b.p[2], b);
  }

  function faixasDoObjeto(nome, vistos = new Set()) {
    const r = { faixas: [], incerto: false };
    if (vistos.has(nome)) return r;
    vistos.add(nome);
    const o = objRede.get(nome);
    if (o) {
      for (const f of o.filhos) {
        if (f.p[0] === 'host') r.faixas.push(lerFaixa(f.p[1]));
        else if (f.p[0] === 'subnet') r.faixas.push(lerFaixa(`${f.p[1]} ${f.p[2]}`));
        else if (f.p[0] === 'range') r.faixas.push(lerFaixa(`${f.p[1]}-${f.p[2]}`));
        else if (f.p[0] === 'fqdn') r.incerto = true;
      }
      r.faixas = r.faixas.filter(Boolean);
      return r;
    }
    const g = grupoRede.get(nome);
    if (g) {
      for (const f of g.filhos) {
        if (f.p[0] === 'network-object') {
          if (f.p[1] === 'host') r.faixas.push(lerFaixa(f.p[2]));
          else if (f.p[1] === 'object') { const s = faixasDoObjeto(f.p[2], vistos); r.faixas.push(...s.faixas); r.incerto ||= s.incerto; }
          else r.faixas.push(lerFaixa(`${f.p[1]} ${f.p[2]}`));
        } else if (f.p[0] === 'group-object') { const s = faixasDoObjeto(f.p[1], vistos); r.faixas.push(...s.faixas); r.incerto ||= s.incerto; }
      }
      r.faixas = r.faixas.filter(Boolean);
      return r;
    }
    return { faixas: [], incerto: true };
  }

  // Lê um endereço na lista de palavras a partir de i. Devolve { faixas, qualquer, incerto, texto, proximo }.
  function lerEndereco(p, i) {
    const w = p[i];
    if (w === 'any' || w === 'any4') return { faixas: [], qualquer: true, texto: w, proximo: i + 1 };
    if (w === 'any6') return { faixas: [], qualquer: false, ipv6: true, texto: w, proximo: i + 1 };
    if (w === 'host') return { faixas: [lerFaixa(p[i + 1])].filter(Boolean), texto: `host ${p[i + 1]}`, proximo: i + 2 };
    if (w === 'object' || w === 'object-group') {
      const r = faixasDoObjeto(p[i + 1]);
      return { ...r, texto: p[i + 1], proximo: i + 2 };
    }
    if (w === 'interface') return { faixas: [], equipamento: p[i + 1], texto: `interface ${p[i + 1]}`, proximo: i + 2 };
    if (ipParaNumero(w) !== null && ipParaNumero(p[i + 1]) !== null) return { faixas: [lerFaixa(`${w} ${p[i + 1]}`)], texto: `${w} ${p[i + 1]}`, proximo: i + 2 };
    return { faixas: [], incerto: true, texto: w ?? '?', proximo: i + 1 };
  }

  // Lê um operador de porta: eq, range, gt, lt, neq, object-group.
  function lerOperador(p, i) {
    const w = p[i];
    if (w === 'eq') { const n = porta(p[i + 1]); return { portas: n ? [{ de: n, ate: n }] : null, incerto: !n, proximo: i + 2, texto: p[i + 1] }; }
    if (w === 'range') { const a = porta(p[i + 1]); const b = porta(p[i + 2]); return { portas: a && b ? [{ de: a, ate: b }] : null, incerto: !(a && b), proximo: i + 3, texto: `${p[i + 1]}-${p[i + 2]}` }; }
    if (w === 'gt') { const n = porta(p[i + 1]); return { portas: n ? [{ de: n + 1, ate: 65535 }] : null, incerto: !n, proximo: i + 2, texto: `>${p[i + 1]}` }; }
    if (w === 'lt') { const n = porta(p[i + 1]); return { portas: n ? [{ de: 1, ate: n - 1 }] : null, incerto: !n, proximo: i + 2, texto: `<${p[i + 1]}` }; }
    if (w === 'neq') { const n = porta(p[i + 1]); return { portas: n ? [{ de: 1, ate: n - 1 }, { de: n + 1, ate: 65535 }] : null, incerto: !n, proximo: i + 2, texto: `!${p[i + 1]}` }; }
    if (w === 'object-group' && grupoServ.has(p[i + 1])) {
      const g = grupoServ.get(p[i + 1]);
      const lista = [];
      let incerto = false;
      for (const f of g.filhos) {
        if (f.p[0] === 'port-object') { const o = lerOperador(f.p, 1); if (o.portas) lista.push(...o.portas); else incerto = true; }
      }
      return { portas: lista.length ? lista : null, incerto, proximo: i + 2, texto: p[i + 1] };
    }
    return null;
  }

  // Serviço de um object/object-group de serviço usado como protocolo.
  function servicosDoGrupo(nome, vistos = new Set()) {
    const r = { lista: [], incerto: false };
    if (vistos.has(nome)) return r;
    vistos.add(nome);
    const o = objServ.get(nome);
    const linhasS = o ? o.filhos.filter((f) => f.p[0] === 'service').map((f) => f.p.slice(1)) : grupoServ.get(nome)?.filhos.map((f) => {
      if (f.p[0] === 'service-object') return f.p.slice(1);
      if (f.p[0] === 'group-object') { const s = servicosDoGrupo(f.p[1], vistos); r.lista.push(...s.lista); r.incerto ||= s.incerto; }
      return null;
    }).filter(Boolean);
    if (!linhasS) return { lista: [], incerto: true };
    for (const p of linhasS) {
      if (p[0] === 'object') { const s = servicosDoGrupo(p[1], vistos); r.lista.push(...s.lista); r.incerto ||= s.incerto; continue; }
      const proto = p[0] === 'tcp-udp' ? 'tcp/udp' : p[0];
      const iDst = p.indexOf('destination');
      const op = iDst >= 0 ? lerOperador(p, iDst + 1) : (p[1] && p[1] !== 'source' ? lerOperador(p, 1) : null);
      r.lista.push({ protocolo: proto === 'ip' ? 'qualquer' : proto, portas: op?.portas ?? null });
      if (op?.incerto) r.incerto = true;
    }
    return r;
  }

  // Listas de acesso aplicadas.
  const aplicada = new Map();
  for (const b of todos(/^access-group /)) {
    if (b.p[2] === 'in' && b.p[3] === 'interface') aplicada.set(b.p[1], { iface: b.p[4], linha: b.linha });
    else if (b.p[2] === 'global') aplicada.set(b.p[1], { iface: 'global', linha: b.linha });
  }
  const regras = [];
  const comentario = new Map();
  for (const b of todos(/^access-list \S+ (extended|remark) /)) {
    const acl = b.p[1];
    if (b.p[2] === 'remark') { comentario.set(acl, b.texto.split(/ remark /)[1] ?? ''); continue; }
    const p = b.p;
    let i = 3;
    const acao = p[i++];
    let servicos;
    let incerto = false;
    let protoTexto = p[i];
    let protocolo = p[i++];
    if (protocolo === 'object' || protocolo === 'object-group') {
      const nome = p[i++];
      protoTexto = nome;
      if (grupoServ.has(nome) && !grupoServ.get(nome).filhos.some((f) => f.p[0] === 'service-object' || f.p[0] === 'group-object') && grupoServ.get(nome).p[3]) protocolo = grupoServ.get(nome).p[3];
      else {
        const s = servicosDoGrupo(nome);
        servicos = s.lista;
        incerto ||= s.incerto;
        protocolo = null;
      }
    }
    const origem = lerEndereco(p, i);
    i = origem.proximo;
    if (protocolo && ['tcp', 'udp', 'tcp-udp'].includes(protocolo)) { const o = lerOperador(p, i); if (o) i = o.proximo; }
    const destino = lerEndereco(p, i);
    i = destino.proximo;
    let portasDst = null;
    let textoPorta = '';
    if (protocolo && ['tcp', 'udp', 'tcp-udp'].includes(protocolo)) {
      const o = lerOperador(p, i);
      if (o) { portasDst = o.portas; incerto ||= o.incerto; i = o.proximo; textoPorta = ` ${o.texto}`; }
    }
    if (!servicos) {
      const proto = protocolo === 'ip' ? 'qualquer' : protocolo === 'tcp-udp' ? 'tcp/udp' : protocolo;
      servicos = proto === 'qualquer' ? [] : [{ protocolo: proto, portas: portasDst }];
    }
    const resto = p.slice(i);
    const ap = aplicada.get(acl);
    const iface = ap ? porNome.get(ap.iface) : null;
    const daInternet = ap?.iface === 'global' ? null : iface ? iface.papel === 'wan' : null;
    incerto ||= !!(origem.incerto || destino.incerto);
    const extras = [];
    if (resto.includes('time-range')) extras.push('time-range');
    if (p.includes('user') || p.includes('user-group') || p.includes('security-group')) extras.push('user');
    if (incerto) extras.push('ilegivel');
    const textoEnd = (e) => (e.qualquer ? qualquer() : e.texto);
    regras.push({
      indice: regras.length,
      linha: b.linha,
      id: `${acl} #${regras.filter((r) => r.acl === acl).length + 1}`,
      acl,
      comando: b.texto,
      contexto: ap ? `${acl} (${ap.iface})` : `${acl} (${tr('não aplicada', 'not applied', 'no aplicada')})`,
      descricao: comentario.get(acl) ?? '',
      acao: acao === 'permit' ? 'aceitar' : 'bloquear',
      acaoOriginal: acao,
      ativa: !resto.includes('inactive'),
      aplicada: !!ap,
      log: resto.includes('log'),
      origem: origem.faixas,
      origemNegada: false,
      destino: destino.faixas,
      destinoNegado: false,
      servicos,
      condicoes: extras.join(' '),
      ipv6: !!(origem.ipv6 || destino.ipv6),
      daInternet,
      paraInternet: !!destino.qualquer && daInternet === false,
      paraEquipamento: destino.equipamento ?? null,
      iface: ap?.iface ?? null,
      textoEntrada: ap?.iface ?? '',
      textoOrigem: textoEnd(origem),
      textoDestino: textoEnd(destino),
      textoServico: `${protoTexto === 'ip' ? qualquer() : protoTexto}${textoPorta}`,
    });
    comentario.delete(acl);
  }

  // NAT estático de objeto: "nat (inside,outside) static <mapeado> [service tcp <real> <mapeada>]".
  const natBruto = nats.map(({ objeto, f, bloco }) => {
    const m = f.texto.match(/^nat \(([^,]+),([^)]+)\) static (\S+)(?: service (tcp|udp) (\S+) (\S+))?/);
    if (!m) return null;
    const real = faixasDoObjeto(objeto).faixas[0];
    const saidaIf = m[2] === 'any' ? interfaces.find((i) => i.papel === 'wan') : porNome.get(m[2]);
    let mapeado = null;
    if (m[3] === 'interface') mapeado = 'interface';
    else mapeado = lerFaixa(m[3]) ?? faixasDoObjeto(m[3]).faixas[0] ?? null;
    return {
      linha: f.linha, linhaObjeto: bloco.linha, objeto,
      dentro: m[1], fora: saidaIf?.nome ?? m[2],
      real, mapeado,
      protocolo: m[4] ?? null,
      portaReal: m[5] ? porta(m[5]) : null,
      portaMapeada: m[6] ? porta(m[6]) : null,
    };
  }).filter((n) => n && n.real);

  const equipamento = { fabricante: 'Cisco ASA', nome: hostname, versao, modelo: '' };
  const modelo = {
    fabricante: 'asa',
    equipamento,
    linhas,
    interfaces,
    pontosDeEntrada: interfaces.map((i) => i.nome),
    regras,
    nat: [],
    publicaPorRegra: true,
    bruto: { blocos, achar, todos, porNome, aplicada, natBruto },
  };
  modelo.simular = (pacote) => simular(modelo, pacote);

  modelo.nat = natBruto.map((n) => {
    const fora = porNome.get(n.fora);
    const daInternet = fora?.papel === 'wan';
    const destino = n.mapeado === 'interface' ? 'equipamento' : n.mapeado?.de ?? null;
    const portaTeste = n.portaMapeada ?? 3389;
    const r = destino !== null && fora ? simular(modelo, { origem: IP_INTERNET, destino, protocolo: n.protocolo ?? 'tcp', porta: portaTeste, entrada: fora.nome }) : null;
    return {
      linha: n.linha,
      ativa: true,
      descricao: n.objeto,
      protocolo: n.protocolo ?? 'tcp',
      portas: n.portaMapeada ? [{ de: n.portaMapeada, ate: n.portaMapeada }] : null,
      destinoInterno: numeroParaIp(n.real.de),
      destinoPublico: n.mapeado && n.mapeado !== 'interface' ? numeroParaIp(n.mapeado.de) : '',
      portaInterna: n.portaReal ? String(n.portaReal) : '',
      origemRestrita: false,
      daInternet,
      liberado: r ? r.decisao === 'passa' && r.cadeia !== 'local' : null,
    };
  });
  return modelo;
}

function ifaceDoIp(modelo, ip) {
  for (const it of modelo.interfaces) if (it.enderecos.some((e) => { const f = lerFaixa(e); return f && faixaContem(f, ip); })) return it;
  return modelo.interfaces.find((i) => i.papel === 'wan') ?? null;
}

export function simular(modelo, pacote) {
  const passos = [];
  let incerto = false;
  const b = modelo.bruto;
  const entrada = b.porNome.get(pacote.entrada);
  let destinoReal = pacote.destino;
  let p = pacote;

  // NAT estático: o pacote para o IP mapeado vira o IP real.
  const nat = b.natBruto.find((n) => {
    if (n.fora !== pacote.entrada && n.fora !== 'any') return false;
    const casaIp = n.mapeado === 'interface' ? pacote.destino === 'equipamento' : pacote.destino !== 'equipamento' && n.mapeado && faixaContem(n.mapeado, pacote.destino);
    if (!casaIp) return false;
    if (n.protocolo) return n.protocolo === pacote.protocolo && n.portaMapeada === pacote.porta;
    return true;
  });
  if (nat) {
    destinoReal = nat.real.de;
    if (nat.portaReal) p = { ...pacote, porta: nat.portaReal };
    passos.push(`${lin(nat.linha)}: NAT ${nat.objeto} ${tr('leva para', 'maps to', 'lleva a')} ${numeroParaIp(destinoReal)}${nat.portaReal ? `:${nat.portaReal}` : ''}`);
  } else if (pacote.destino === 'equipamento') return simularLocal(modelo, pacote);

  const saida = ifaceDoIp(modelo, destinoReal);
  const acls = [...b.aplicada.entries()].filter(([, a]) => a.iface === pacote.entrada || a.iface === 'global').map(([n]) => n);
  const daIface = modelo.regras.filter((r) => r.ativa && acls.includes(r.acl) && !r.ipv6);
  if (!daIface.length) {
    const passa = entrada && saida && entrada.nivel > saida.nivel;
    passos.push(passa
      ? tr(`sem lista de acesso em ${pacote.entrada}: do nível ${entrada.nivel} para o ${saida.nivel} o ASA deixa passar`, `no access list on ${pacote.entrada}: from level ${entrada.nivel} to ${saida.nivel} the ASA lets it through`, `sin lista de acceso en ${pacote.entrada}: del nivel ${entrada.nivel} al ${saida.nivel} el ASA deja pasar`)
      : tr(`sem lista de acesso em ${pacote.entrada}: de nível de segurança menor para maior o ASA bloqueia`, `no access list on ${pacote.entrada}: from a lower to a higher security level the ASA blocks`, `sin lista de acceso en ${pacote.entrada}: de nivel de seguridad menor a mayor el ASA bloquea`));
    return { decisao: passa ? 'passa' : 'bloqueia', regra: null, padrao: true, incerto, passos, cadeia: 'encaminhado' };
  }
  for (const r of daIface) {
    if (!casaFaixas(r.origem, pacote.origem)) continue;
    if (r.paraEquipamento) continue;
    if (!casaFaixas(r.destino, destinoReal)) continue;
    if (!casaServico(r.servicos, p)) continue;
    if (r.condicoes) {
      incerto = true;
      if (/time-range|user/.test(r.condicoes)) continue;
    }
    passos.push(`${lin(r.linha)}: ${r.acl} ${r.acaoOriginal}`);
    return { decisao: r.acao === 'aceitar' ? 'passa' : 'bloqueia', regra: r, padrao: false, incerto, passos, cadeia: 'encaminhado' };
  }
  passos.push(tr('nenhuma linha casou: a lista de acesso termina com um bloqueio implícito', 'no line matched: the access list ends with an implicit deny', 'ninguna línea coincidió: la lista de acceso termina con un bloqueo implícito'));
  return { decisao: 'bloqueia', regra: null, padrao: true, incerto, passos, cadeia: 'encaminhado' };
}

// Pacote para o próprio ASA: http (ASDM), ssh, telnet, WebVPN, SNMP e ping.
function simularLocal(modelo, pacote) {
  const passos = [];
  const b = modelo.bruto;
  const servidorHttp = b.achar(/^http server enable/);
  const portaHttp = Number(servidorHttp?.p[3] ?? 443);
  const tipos = [];
  if (pacote.protocolo === 'tcp' && pacote.porta === 22) tipos.push('ssh');
  if (pacote.protocolo === 'tcp' && pacote.porta === 23) tipos.push('telnet');
  if (pacote.protocolo === 'tcp' && servidorHttp && pacote.porta === portaHttp) tipos.push('http');
  for (const tipo of tipos) {
    for (const l of b.todos(new RegExp(`^${tipo} \\d`))) {
      if (l.p[3] !== pacote.entrada) continue;
      const f = lerFaixa(`${l.p[1]} ${l.p[2]}`);
      if (!f || !faixaContem(f, pacote.origem)) continue;
      passos.push(`${lin(l.linha)}: ${l.texto}`);
      return { decisao: 'passa', regra: { linha: l.linha, id: l.texto }, padrao: false, incerto: false, passos, cadeia: 'local', servico: tipo, linhaServidor: tipo === 'http' ? servidorHttp?.linha : null };
    }
  }
  const webvpn = b.achar(/^webvpn$/);
  if (webvpn && pacote.protocolo === 'tcp' && pacote.porta === 443 && webvpn.filhos.some((f) => f.texto === `enable ${pacote.entrada}`)) {
    const f = webvpn.filhos.find((x) => x.texto === `enable ${pacote.entrada}`);
    passos.push(`${lin(f.linha)}: webvpn enable ${pacote.entrada}`);
    return { decisao: 'passa', regra: { linha: f.linha, id: 'webvpn' }, padrao: false, incerto: false, passos, cadeia: 'local', servico: 'webvpn' };
  }
  if (pacote.protocolo === 'icmp') {
    const regrasIcmp = b.todos(/^icmp (permit|deny) /).filter((l) => l.p[l.p.length - 1] === pacote.entrada);
    const casou = regrasIcmp.find((l) => l.p[2] === 'any' || (lerFaixa(`${l.p[2]} ${l.p[3]}`) && faixaContem(lerFaixa(`${l.p[2]} ${l.p[3]}`), pacote.origem)));
    if (!regrasIcmp.length || casou?.p[1] === 'permit') {
      passos.push(casou ? `${lin(casou.linha)}: ${casou.texto}` : tr('sem regra icmp: o ASA responde ping por padrão', 'no icmp rule: the ASA answers ping by default', 'sin regla icmp: el ASA responde ping por defecto'));
      return { decisao: 'passa', regra: casou ? { linha: casou.linha } : null, padrao: !casou, incerto: false, passos, cadeia: 'local', servico: 'ping' };
    }
  }
  if (pacote.protocolo === 'udp' && pacote.porta === 161) {
    const h = b.todos(/^snmp-server host /).find((l) => l.p[2] === pacote.entrada && faixaContem(lerFaixa(l.p[3]) ?? { de: -1, ate: -1 }, pacote.origem));
    if (h) {
      passos.push(`${lin(h.linha)}: ${h.texto}`);
      return { decisao: 'passa', regra: { linha: h.linha }, padrao: false, incerto: false, passos, cadeia: 'local', servico: 'snmp' };
    }
  }
  passos.push(tr(`o ASA não aceita esse serviço de gerência pela interface ${pacote.entrada}`, `the ASA does not accept this management service on interface ${pacote.entrada}`, `el ASA no acepta este servicio de gestión por la interfaz ${pacote.entrada}`));
  return { decisao: 'bloqueia', regra: null, padrao: true, incerto: false, passos, cadeia: 'local' };
}
