// Leitor do backup de configuração em texto do FortiGate (FortiOS).

import { lerFaixa, lerPortas, faixaContem, ipParaNumero, ehPrivado, QUALQUER } from '../rede.js';
import { casaFaixas, casaServico } from '../simulador.js';
import { tr, lin } from '../i18n.js';

function palavras(linha) {
  const saida = [];
  const re = /"((?:[^"\\]|\\.)*)"|'([^']*)'|(\S+)/g;
  let m;
  while ((m = re.exec(linha))) saida.push(m[1] !== undefined ? m[1].replace(/\\(.)/g, '$1') : m[2] ?? m[3]);
  return saida;
}

export function pareceFortigate(texto) {
  return /^#config-version=F/m.test(texto.slice(0, 300)) || (/^config system global/m.test(texto) && /^\s*set hostname/m.test(texto));
}

// Árvore: config { nome, linha, sets, linhas, edits: [edit], configs: {nome: config} }; edit { nome, linha, sets, linhas, configs }.
function lerArvore(linhas) {
  const raiz = { nome: '', linha: 0, sets: {}, linhas: {}, edits: [], configs: {} };
  const pilha = [raiz];
  for (let i = 0; i < linhas.length; i++) {
    const t = linhas[i].trim();
    if (!t || t.startsWith('#')) continue;
    const ps = palavras(t);
    const topo = pilha[pilha.length - 1];
    switch (ps[0]) {
      case 'config': {
        const nome = ps.slice(1).join(' ');
        const no = { nome, linha: i + 1, sets: {}, linhas: {}, edits: [], configs: {} };
        if (topo.configs[nome]) {
          // Mesma seção repetida (comum com VDOMs): junta.
          const velho = topo.configs[nome];
          velho.extra = velho.extra ?? [];
          velho.extra.push(no);
        } else topo.configs[nome] = no;
        pilha.push(no);
        break;
      }
      case 'edit': {
        const no = { nome: ps.slice(1).join(' '), linha: i + 1, sets: {}, linhas: {}, configs: {} };
        (topo.edits ?? (topo.edits = [])).push(no);
        pilha.push(no);
        break;
      }
      case 'next':
        if (pilha.length > 1 && pilha[pilha.length - 1].edits === undefined) pilha.pop();
        break;
      case 'end':
        while (pilha.length > 1 && pilha[pilha.length - 1].edits === undefined) pilha.pop();
        if (pilha.length > 1) pilha.pop();
        break;
      case 'set':
        topo.sets[ps[1]] = ps.slice(2);
        topo.linhas[ps[1]] = i + 1;
        break;
      default:
        break;
    }
  }
  return raiz;
}

export function lerFortigate(texto) {
  const linhas = texto.split(/\r?\n/);
  const raiz = lerArvore(linhas);

  // Procura a seção na raiz, em "global" e em cada VDOM.
  const todas = (nome) => {
    const lugares = [raiz, raiz.configs.global].filter(Boolean);
    for (const v of raiz.configs.vdom?.edits ?? []) lugares.push(v);
    const achadas = [];
    for (const l of lugares) {
      const c = l.configs[nome];
      if (c) achadas.push(c, ...(c.extra ?? []));
    }
    return achadas;
  };
  const config = (nome) => todas(nome)[0] ?? null;
  const edits = (nome) => todas(nome).flatMap((c) => c.edits ?? []);
  const um = (sets, chave) => sets?.[chave]?.[0];

  const cab = texto.match(/#config-version=([A-Z0-9]+)-(\d+\.\d+\.\d+)/);
  const global = config('system global');
  const equipamento = {
    fabricante: 'Fortinet FortiGate',
    nome: um(global?.sets, 'hostname') ?? '',
    versao: cab?.[2] ?? '',
    modelo: cab?.[1] ?? '',
  };

  // Interfaces e zonas.
  const interfaces = edits('system interface').map((e) => {
    const ip = e.sets.ip ? `${e.sets.ip[0]}/${e.sets.ip[1] ?? '255.255.255.255'}` : '';
    const modo = um(e.sets, 'mode') ?? 'static';
    const papelDeclarado = um(e.sets, 'role');
    const n = ip ? ipParaNumero(e.sets.ip[0]) : null;
    const ipPublico = n !== null && n !== 0 && !ehPrivado(n);
    const wan = papelDeclarado === 'wan' || ['dhcp', 'pppoe'].includes(modo) || /^wan/i.test(e.nome) || ipPublico;
    return {
      nome: e.nome,
      enderecos: ip && !ip.startsWith('0.0.0.0') ? [ip] : [],
      papel: wan ? 'wan' : 'lan',
      acesso: e.sets.allowaccess ?? [],
      linha: e.linha,
      linhaAcesso: e.linhas.allowaccess ?? e.linha,
      no: e,
    };
  });
  const zonas = new Map();
  for (const z of edits('system zone')) zonas.set(z.nome, z.sets.interface ?? []);
  const zonaDe = (iface) => [...zonas.entries()].filter(([, ifs]) => ifs.includes(iface)).map(([z]) => z);

  // Objetos de endereço.
  const enderecos = new Map();
  for (const e of edits('firewall address')) {
    const tipo = um(e.sets, 'type') ?? 'ipmask';
    let faixa = null;
    if (tipo === 'ipmask' || e.sets.subnet) faixa = e.sets.subnet ? lerFaixa(`${e.sets.subnet[0]} ${e.sets.subnet[1] ?? '255.255.255.255'}`) : QUALQUER;
    else if (tipo === 'iprange') faixa = lerFaixa(`${um(e.sets, 'start-ip')}-${um(e.sets, 'end-ip')}`);
    enderecos.set(e.nome, faixa ? { faixas: [faixa] } : { faixas: [], incerto: true });
  }
  if (!enderecos.has('all')) enderecos.set('all', { faixas: [QUALQUER] });
  enderecos.set('none', { faixas: [] });
  const grupos = new Map();
  for (const g of edits('firewall addrgrp')) grupos.set(g.nome, g.sets.member ?? []);
  const vips = new Map();
  for (const v of edits('firewall vip')) {
    vips.set(v.nome, {
      nome: v.nome,
      linha: v.linha,
      extip: um(v.sets, 'extip') ?? '',
      mapeado: (v.sets.mappedip ?? [])[0] ?? '',
      extintf: um(v.sets, 'extintf') ?? 'any',
      portforward: um(v.sets, 'portforward') === 'enable',
      protocolo: um(v.sets, 'protocol') ?? 'tcp',
      extport: um(v.sets, 'extport') ?? '',
      mappedport: um(v.sets, 'mappedport') ?? '',
    });
  }
  for (const g of edits('firewall vipgrp')) grupos.set(g.nome, g.sets.member ?? []);

  function resolverEnderecos(nomes, visitados = new Set()) {
    const saida = { faixas: [], vips: [], incerto: false };
    for (const n of nomes ?? []) {
      if (visitados.has(n)) continue;
      visitados.add(n);
      if (vips.has(n)) saida.vips.push(n);
      else if (grupos.has(n)) {
        const r = resolverEnderecos(grupos.get(n), visitados);
        saida.faixas.push(...r.faixas);
        saida.vips.push(...r.vips);
        saida.incerto ||= r.incerto;
      } else if (enderecos.has(n)) {
        const e = enderecos.get(n);
        saida.faixas.push(...e.faixas);
        saida.incerto ||= !!e.incerto;
      } else {
        const f = lerFaixa(n);
        if (f) saida.faixas.push(f);
        else saida.incerto = true;
      }
    }
    return saida;
  }

  // Serviços.
  const servicos = new Map(Object.entries(SERVICOS_DE_FABRICA));
  for (const s of edits('firewall service custom')) {
    const lista = [];
    const proto = (um(s.sets, 'protocol') ?? 'TCP/UDP/SCTP').toUpperCase();
    for (const [chave, p] of [['tcp-portrange', 'tcp'], ['udp-portrange', 'udp']]) {
      for (const faixa of s.sets[chave] ?? []) {
        const portas = lerPortas(faixa.split(':')[0]);
        if (portas) lista.push({ protocolo: p, portas });
      }
    }
    if (!lista.length) {
      if (proto === 'ICMP') lista.push({ protocolo: 'icmp', portas: null });
      else if (proto === 'IP') {
        const n = um(s.sets, 'protocol-number');
        lista.push({ protocolo: !n || n === '0' ? 'qualquer' : n, portas: null });
      }
    }
    servicos.set(s.nome, lista);
  }
  const gruposServico = new Map();
  for (const g of edits('firewall service group')) gruposServico.set(g.nome, g.sets.member ?? []);
  function resolverServicos(nomes, visitados = new Set()) {
    const saida = [];
    let incerto = false;
    for (const n of nomes ?? []) {
      if (visitados.has(n)) continue;
      visitados.add(n);
      if (gruposServico.has(n)) {
        const r = resolverServicos(gruposServico.get(n), visitados);
        saida.push(...r.lista);
        incerto ||= r.incerto;
      } else if (servicos.has(n)) saida.push(...servicos.get(n));
      else incerto = true;
    }
    return { lista: saida, incerto };
  }

  const ifacesWan = interfaces.filter((i) => i.papel === 'wan').map((i) => i.nome);
  const ehWan = (lista) => (lista ?? []).some((x) => x === 'any' || ifacesWan.includes(x) || (zonas.get(x) ?? []).some((i) => ifacesWan.includes(i)));

  const politicas = edits('firewall policy').map((p, indice) => {
    const s = p.sets;
    const origem = resolverEnderecos(s.srcaddr);
    const destino = resolverEnderecos(s.dstaddr);
    const serv = resolverServicos(s.service);
    const extras = [];
    if (um(s, 'schedule') && um(s, 'schedule') !== 'always') extras.push(`schedule=${um(s, 'schedule')}`);
    for (const k of ['internet-service', 'internet-service-src', 'groups', 'users', 'srcaddr-negate', 'dstaddr-negate', 'service-negate']) if (s[k] && um(s, k) !== 'disable') extras.push(`${k}=${s[k].join(',')}`);
    if (origem.incerto || destino.incerto || serv.incerto) extras.push('ilegivel');
    if (destino.vips.length) extras.push(`vip=${destino.vips.join(',')}`);
    const acao = um(s, 'action') ?? 'deny';
    return {
      indice,
      linha: p.linha,
      id: p.nome,
      contexto: `${(s.srcintf ?? ['?']).join(',')} → ${(s.dstintf ?? ['?']).join(',')}`,
      descricao: um(s, 'name') ?? um(s, 'comments') ?? '',
      acao: acao === 'accept' || acao === 'ipsec' ? 'aceitar' : 'bloquear',
      ativa: um(s, 'status') !== 'disable',
      log: um(s, 'logtraffic') !== 'disable',
      origem: origem.faixas,
      origemNegada: um(s, 'srcaddr-negate') === 'enable',
      destino: destino.faixas,
      destinoNegado: um(s, 'dstaddr-negate') === 'enable',
      servicos: serv.lista,
      condicoes: extras.join(' '),
      daInternet: ehWan(s.srcintf),
      paraInternet: ehWan(s.dstintf),
      textoEntrada: (s.srcintf ?? []).join(', '),
      textoOrigem: (s.srcaddr ?? []).join(', '),
      textoDestino: (s.dstaddr ?? []).join(', '),
      textoServico: (s.service ?? []).join(', '),
      srcintf: s.srcintf ?? [],
      dstintf: s.dstintf ?? [],
      vips: destino.vips,
      seguranca: ['ips-sensor', 'av-profile', 'webfilter-profile', 'application-list', 'utm-status'].some((k) => s[k] && um(s, k) !== 'disable'),
      sets: s,
    };
  });

  // Redirecionamentos (VIP) que alguma política aceita.
  const nat = [...vips.values()].map((v) => {
    const usada = politicas.some((p) => p.ativa && p.acao === 'aceitar' && p.vips.includes(v.nome));
    return {
      linha: v.linha,
      ativa: true,
      descricao: v.nome,
      protocolo: v.protocolo,
      portas: v.portforward ? lerPortas(v.extport) : null,
      destinoInterno: v.mapeado,
      portaInterna: v.mappedport || v.extport,
      origemRestrita: false,
      daInternet: v.extintf === 'any' || ifacesWan.includes(v.extintf),
      liberado: usada,
    };
  });

  const localIn = edits('firewall local-in-policy').map((p) => ({
    linha: p.linha,
    intf: p.sets.intf ?? ['any'],
    origem: resolverEnderecos(p.sets.srcaddr),
    servicos: resolverServicos(p.sets.service).lista,
    acao: um(p.sets, 'action') ?? 'deny',
    ativa: um(p.sets, 'status') !== 'disable',
  }));

  const modelo = {
    fabricante: 'fortigate',
    equipamento,
    linhas,
    interfaces,
    pontosDeEntrada: interfaces.map((i) => i.nome),
    regras: politicas,
    nat,
    bruto: { raiz, config, edits, um, zonas, zonaDe, vips, ifacesWan, localIn, global },
  };
  modelo.simular = (pacote) => simular(modelo, pacote);
  return modelo;
}

// Serviços que o FortiOS já traz. O backup costuma trazer todos; isto cobre arquivos recortados.
const SERVICOS_DE_FABRICA = {
  ALL: [{ protocolo: 'qualquer', portas: null }],
  ALL_TCP: [{ protocolo: 'tcp', portas: [{ de: 1, ate: 65535 }] }],
  ALL_UDP: [{ protocolo: 'udp', portas: [{ de: 1, ate: 65535 }] }],
  ALL_ICMP: [{ protocolo: 'icmp', portas: null }],
  PING: [{ protocolo: 'icmp', portas: null }],
  HTTP: [{ protocolo: 'tcp', portas: [{ de: 80, ate: 80 }] }],
  HTTPS: [{ protocolo: 'tcp', portas: [{ de: 443, ate: 443 }] }],
  SSH: [{ protocolo: 'tcp', portas: [{ de: 22, ate: 22 }] }],
  TELNET: [{ protocolo: 'tcp', portas: [{ de: 23, ate: 23 }] }],
  FTP: [{ protocolo: 'tcp', portas: [{ de: 21, ate: 21 }] }],
  DNS: [{ protocolo: 'tcp', portas: [{ de: 53, ate: 53 }] }, { protocolo: 'udp', portas: [{ de: 53, ate: 53 }] }],
  NTP: [{ protocolo: 'udp', portas: [{ de: 123, ate: 123 }] }],
  SNMP: [{ protocolo: 'udp', portas: [{ de: 161, ate: 162 }] }],
  RDP: [{ protocolo: 'tcp', portas: [{ de: 3389, ate: 3389 }] }],
  SMB: [{ protocolo: 'tcp', portas: [{ de: 445, ate: 445 }] }],
  SAMBA: [{ protocolo: 'tcp', portas: [{ de: 139, ate: 139 }] }],
  MYSQL: [{ protocolo: 'tcp', portas: [{ de: 3306, ate: 3306 }] }],
  'MS-SQL': [{ protocolo: 'tcp', portas: [{ de: 1433, ate: 1434 }] }],
  VNC: [{ protocolo: 'tcp', portas: [{ de: 5900, ate: 5900 }] }],
  SMTP: [{ protocolo: 'tcp', portas: [{ de: 25, ate: 25 }] }],
};

// Portas de gerência e o nome no allowaccess.
export function portasDeGerencia(modelo) {
  const g = modelo.bruto.global?.sets ?? {};
  const n = (k, padrao) => Number(g[k]?.[0]) || padrao;
  return {
    https: { protocolo: 'tcp', porta: n('admin-sport', 443) },
    http: { protocolo: 'tcp', porta: n('admin-port', 80) },
    ssh: { protocolo: 'tcp', porta: n('admin-ssh-port', 22) },
    telnet: { protocolo: 'tcp', porta: n('admin-telnet-port', 23) },
    snmp: { protocolo: 'udp', porta: 161 },
    fgfm: { protocolo: 'tcp', porta: 541 },
    ping: { protocolo: 'icmp', porta: 0 },
  };
}

function ifacePorIp(modelo, ip) {
  for (const it of modelo.interfaces) {
    for (const e of it.enderecos) {
      const f = lerFaixa(e);
      if (f && faixaContem(f, ip)) return it.nome;
    }
  }
  return modelo.bruto.ifacesWan[0] ?? 'wan1';
}

function casaIntf(modelo, lista, iface) {
  return lista.includes('any') || lista.includes(iface) || modelo.bruto.zonaDe(iface).some((z) => lista.includes(z));
}

export function simular(modelo, pacote) {
  const passos = [];
  let incerto = false;
  let destinoIp;
  let vip = null;
  let p = pacote;
  if (pacote.destino === 'equipamento') {
    // VIP: o pacote para o IP externo vira encaminhado.
    vip = [...modelo.bruto.vips.values()].find((v) => {
      if (v.extintf !== 'any' && v.extintf !== pacote.entrada) return false;
      if (!v.portforward) return true;
      if (v.protocolo !== pacote.protocolo && !(v.protocolo === 'tcp' && pacote.protocolo === 'tcp')) return false;
      return lerPortas(v.extport)?.some((f) => pacote.porta >= f.de && pacote.porta <= f.ate);
    }) ?? null;
    if (!vip) return simularLocal(modelo, pacote);
    destinoIp = ipParaNumero(vip.mapeado.split('-')[0]);
    if (vip.portforward && vip.mappedport) p = { ...pacote, porta: Number(vip.mappedport.split('-')[0]) || pacote.porta };
    const para = `${vip.mapeado}${vip.mappedport ? `:${vip.mappedport}` : ''}`;
    passos.push(`${lin(vip.linha)}: VIP ${vip.nome} ${tr('leva para', 'maps to', 'lleva a')} ${para}`);
  } else destinoIp = pacote.destino;
  const saida = destinoIp === null ? null : ifacePorIp(modelo, destinoIp);
  for (const r of modelo.regras) {
    if (!r.ativa) continue;
    if (!casaIntf(modelo, r.srcintf, pacote.entrada)) continue;
    if (saida && !casaIntf(modelo, r.dstintf, saida)) continue;
    if (!casaFaixas(r.origem, pacote.origem, r.origemNegada)) continue;
    if (vip) {
      if (!r.vips.includes(vip.nome)) continue;
    } else if (!r.destino.length || !casaFaixas(r.destino, destinoIp, r.destinoNegado)) continue;
    if (!casaServico(r.servicos, p)) continue;
    if (r.condicoes.includes('internet-service') || r.condicoes.includes('groups') || r.condicoes.includes('users')) {
      incerto = true;
      continue;
    }
    if (r.condicoes.includes('schedule') || r.condicoes.includes('ilegivel')) incerto = true;
    passos.push(`${lin(r.linha)}: ${tr('política', 'policy', 'política')} ${r.id}${r.descricao ? ` (${r.descricao})` : ''}, ${r.acao === 'aceitar' ? tr('aceita', 'accept', 'acepta') : tr('nega', 'deny', 'deniega')}`);
    return { decisao: r.acao === 'aceitar' ? 'passa' : 'bloqueia', regra: r, padrao: false, incerto, passos, cadeia: 'encaminhado' };
  }
  passos.push(tr('nenhuma política casou: o FortiGate nega por padrão', 'no policy matched: FortiGate denies by default', 'ninguna política coincidió: FortiGate deniega por defecto'));
  return { decisao: 'bloqueia', regra: null, padrao: true, incerto, passos, cadeia: 'encaminhado' };
}

// Pacote para o próprio FortiGate: local-in-policy, depois allowaccess e VPN SSL.
function simularLocal(modelo, pacote) {
  const passos = [];
  for (const l of modelo.bruto.localIn) {
    if (!l.ativa) continue;
    if (!l.intf.includes('any') && !l.intf.includes(pacote.entrada)) continue;
    if (!casaFaixas(l.origem.faixas, pacote.origem)) continue;
    if (!casaServico(l.servicos, pacote)) continue;
    passos.push(`${lin(l.linha)}: local-in-policy ${l.acao === 'accept' ? tr('aceita', 'accept', 'acepta') : tr('nega', 'deny', 'deniega')}`);
    if (l.acao !== 'accept') return { decisao: 'bloqueia', regra: { linha: l.linha }, padrao: false, incerto: l.origem.incerto, passos, cadeia: 'local' };
    break;
  }
  const it = modelo.interfaces.find((i) => i.nome === pacote.entrada);
  const portas = portasDeGerencia(modelo);
  for (const nome of it?.acesso ?? []) {
    const s = portas[nome];
    if (!s) continue;
    if (s.protocolo === pacote.protocolo && (s.protocolo === 'icmp' || s.porta === pacote.porta)) {
      passos.push(`${lin(it.linhaAcesso)}: allowaccess ${nome} ${tr('na interface', 'on interface', 'en la interfaz')} ${it.nome}`);
      return { decisao: 'passa', regra: { linha: it.linhaAcesso, id: `allowaccess ${nome}` }, padrao: false, incerto: false, passos, cadeia: 'local', servico: nome };
    }
  }
  const ssl = modelo.bruto.config('vpn ssl settings');
  if (ssl && sslVpnLigada(modelo)) {
    const porta = Number(ssl.sets.port?.[0]) || 443;
    const ifs = ssl.sets['source-interface'] ?? [];
    if (pacote.protocolo === 'tcp' && pacote.porta === porta && ifs.includes(pacote.entrada)) {
      passos.push(`${lin(ssl.linhas.port ?? ssl.linha)}: ${tr('VPN SSL escuta na porta', 'SSL VPN listens on port', 'VPN SSL escucha en el puerto')} ${porta}`);
      return { decisao: 'passa', regra: { linha: ssl.linha, id: 'VPN SSL' }, padrao: false, incerto: false, passos, cadeia: 'local', servico: 'sslvpn' };
    }
  }
  passos.push(tr(`a interface ${pacote.entrada} não aceita esse serviço de gerência`, `interface ${pacote.entrada} does not allow this management service`, `la interfaz ${pacote.entrada} no acepta este servicio de gestión`));
  return { decisao: 'bloqueia', regra: null, padrao: true, incerto: false, passos, cadeia: 'local' };
}

export function sslVpnLigada(modelo) {
  const ssl = modelo.bruto.config('vpn ssl settings');
  if (!ssl) return false;
  const status = ssl.sets.status?.[0];
  if (status === 'disable') return false;
  return status === 'enable' || (ssl.sets['source-interface'] ?? []).length > 0;
}
