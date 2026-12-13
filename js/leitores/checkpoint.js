// Leitor do Check Point: configuração do Gaia (clish "show configuration")
// e base de regras de acesso exportada pelo mgmt_cli em JSON. Aceita um, outro ou os dois.

import { lerFaixa, lerPortas, ipParaNumero, ehPrivado, faixaContem, QUALQUER } from '../rede.js';
import { casaFaixas, casaServico } from '../simulador.js';
import { tr, lin, qualquer } from '../i18n.js';

export function pareceGaia(t) {
  const inicio = t.slice(0, 20000);
  return /^# Language version:/m.test(inicio) || (/^set hostname \S+/m.test(inicio) && /^set (interface|static-route|user) /m.test(inicio));
}

export function pareceRegrasCheckpoint(t) {
  const inicio = t.trimStart().slice(0, 20000);
  return inicio.startsWith('{') && /"rulebase"/.test(inicio) && /"(access-rule|access-section|objects-dictionary|rule-number)"/.test(inicio);
}

export function pareceCheckpoint(t) {
  return pareceGaia(t) || pareceRegrasCheckpoint(t);
}

const TIPOS_GATEWAY = /^(simple-gateway|simple-cluster|CpmiGatewayCluster|CpmiClusterMember|CpmiGatewayPlain|CpmiHostCkp|checkpoint-host|CpmiVsClusterNetobj|CpmiVsxClusterNetobj)$/i;
const TIPOS_INCERTOS = /^(access-role|dns-domain|dynamic-object|updatable-object|security-zone|wildcard|group-with-exclusion|CpmiGroupWithExclusion|application-site|application-site-category|application-site-group|service-other|service-dce-rpc|service-rpc|service-sctp|service-gtp|service-citrix-tcp|service-compound-tcp|data-type)/i;

function lerGaia(linhas, desloc) {
  const cmds = [];
  linhas.forEach((l, i) => {
    const m = l.trim().match(/^(set|add|delete)\s+(.*)$/);
    if (m) cmds.push({ verbo: m[1], resto: m[2], linha: i + 1 + desloc, p: m[2].match(/"[^"]*"|\S+/g).map((x) => x.replace(/^"|"$/g, '')) });
  });
  const achar = (re) => cmds.find((c) => re.test(c.resto));
  const todos = (re) => cmds.filter((c) => re.test(c.resto));
  const versao = linhas.join('\n').match(/Gaia\s+R(\d+(?:\.\d+)?)/i)?.[1] ?? '';
  const interfaces = new Map();
  for (const c of todos(/^interface \S+ /)) {
    const nome = c.p[1];
    const it = interfaces.get(nome) ?? { nome, descricao: '', enderecos: [], papel: 'lan', linha: c.linha };
    const iv4 = c.p.indexOf('ipv4-address');
    if (iv4 > 0) it.enderecos.push(`${c.p[iv4 + 1]}/${c.p[c.p.indexOf('mask-length') + 1]}`);
    const ic = c.p.indexOf('comments');
    if (ic > 0) it.descricao = c.p[ic + 1];
    interfaces.set(nome, it);
  }
  const rota = achar(/^static-route default nexthop gateway address /);
  const gw = rota ? ipParaNumero(rota.p[5]) : null;
  for (const it of interfaces.values()) {
    const faixas = it.enderecos.map(lerFaixa).filter(Boolean);
    const publico = it.enderecos.some((e) => !ehPrivado(ipParaNumero(e.split('/')[0]) ?? 0));
    if ((gw !== null && faixas.some((f) => faixaContem(f, gw))) || publico || /wan|internet|extern|outside/i.test(it.descricao)) it.papel = 'wan';
  }
  return { cmds, achar, todos, versao, interfaces: [...interfaces.values()], hostname: achar(/^hostname /)?.p[1] ?? '' };
}

function lerRegras(texto, linhas, desloc) {
  let doc;
  try {
    doc = JSON.parse(texto);
  } catch (e) {
    throw new Error(tr(`o JSON da base de regras está quebrado (${e.message})`, `the rulebase JSON is broken (${e.message})`, `el JSON de la base de reglas está roto (${e.message})`));
  }
  const dic = new Map();
  for (const o of doc['objects-dictionary'] ?? []) dic.set(o.uid, o);
  const obj = (x) => (typeof x === 'string' ? dic.get(x) ?? { uid: x, name: x, type: '?' } : x ?? {});
  // Linha de cada regra: onde o uid dela aparece pela primeira vez.
  const linhaDoUid = (uid) => {
    if (!uid) return desloc + 1;
    const i = linhas.findIndex((l) => l.includes(`"${uid}"`));
    return i < 0 ? desloc + 1 : i + 1 + desloc;
  };

  function enderecos(lista, visitados = new Set()) {
    const r = { faixas: [], incerto: false, gateway: false, qualquer: false, internet: false, nomes: [] };
    for (const x of lista ?? []) {
      const o = obj(x);
      r.nomes.push(o.name ?? '?');
      if (visitados.has(o.uid)) continue;
      visitados.add(o.uid);
      const tipo = o.type ?? '';
      if (tipo === 'CpmiAnyObject' || o.name === 'Any') { r.qualquer = true; continue; }
      if (/^Internet$/i.test(tipo) || (o.name === 'Internet' && !o['ipv4-address'])) { r.internet = true; r.faixas.push(QUALQUER); continue; }
      if (TIPOS_GATEWAY.test(tipo)) {
        r.gateway = true;
        if (o['ipv4-address']) r.faixas.push(lerFaixa(o['ipv4-address']));
        continue;
      }
      if (/group/i.test(tipo) && Array.isArray(o.members) && !TIPOS_INCERTOS.test(tipo)) {
        const sub = enderecos(o.members, visitados);
        r.faixas.push(...sub.faixas);
        r.incerto ||= sub.incerto;
        r.gateway ||= sub.gateway;
        r.qualquer ||= sub.qualquer;
        continue;
      }
      let f = null;
      if (o['ipv4-address']) f = lerFaixa(o['ipv4-address']);
      else if (o.subnet4) f = lerFaixa(`${o.subnet4}/${o['mask-length4'] ?? o['subnet-mask'] ?? 32}`);
      else if (o['ipv4-address-first']) f = lerFaixa(`${o['ipv4-address-first']}-${o['ipv4-address-last']}`);
      if (f) r.faixas.push(f);
      else if (!o['ipv6-address'] && !o.subnet6) r.incerto = true;
    }
    if (r.qualquer) r.faixas = [];
    return r;
  }

  function portas(txt) {
    const t = String(txt ?? '').trim();
    if (!t) return null;
    let m = t.match(/^>(\d+)$/);
    if (m) return [{ de: Number(m[1]) + 1, ate: 65535 }];
    m = t.match(/^<(\d+)$/);
    if (m) return [{ de: 1, ate: Number(m[1]) - 1 }];
    return lerPortas(t);
  }

  function servicos(lista, visitados = new Set()) {
    const r = { lista: [], incerto: false, qualquer: false, nomes: [] };
    for (const x of lista ?? []) {
      const o = obj(x);
      r.nomes.push(o.name ?? '?');
      if (visitados.has(o.uid)) continue;
      visitados.add(o.uid);
      const tipo = o.type ?? '';
      if (tipo === 'CpmiAnyObject' || o.name === 'Any') { r.qualquer = true; continue; }
      if (tipo === 'service-tcp' || tipo === 'service-udp') {
        const p = portas(o.port);
        if (p) r.lista.push({ protocolo: tipo === 'service-tcp' ? 'tcp' : 'udp', portas: p });
        else r.incerto = true;
        continue;
      }
      if (tipo === 'service-icmp') { r.lista.push({ protocolo: 'icmp', portas: null }); continue; }
      if (tipo === 'service-group' && Array.isArray(o.members)) {
        const sub = servicos(o.members, visitados);
        r.lista.push(...sub.lista);
        r.incerto ||= sub.incerto;
        r.qualquer ||= sub.qualquer;
        continue;
      }
      r.incerto = true;
    }
    if (r.qualquer) r.lista = [];
    return r;
  }

  const camada = doc.name ?? 'Network';
  const regras = [];
  const comunidades = new Set();
  const percorrer = (lista, secao) => {
    for (const item of lista ?? []) {
      if (item.type === 'access-section' || (Array.isArray(item.rulebase) && item.type !== 'access-rule')) {
        percorrer(item.rulebase, item.name ?? secao);
        continue;
      }
      if (item.type && item.type !== 'access-rule') continue;
      const origem = enderecos(item.source);
      const destino = enderecos(item.destination);
      const serv = servicos(item.service);
      const acaoObj = obj(item.action);
      const nomeAcao = acaoObj.name ?? String(item.action ?? '');
      const acao = /^(accept|ask|inform)$/i.test(nomeAcao) ? 'aceitar' : /^(drop|reject)$/i.test(nomeAcao) ? 'bloquear' : 'outra';
      const trilha = item.track && typeof item.track === 'object' && !item.track.uid ? obj(item.track.type) : obj(item.track);
      const extras = [];
      const naoQualquer = (l) => (l ?? []).some((x) => { const o = obj(x); return o.type !== 'CpmiAnyObject' && o.name !== 'Any'; });
      if (naoQualquer(item.vpn)) {
        const nomes = item.vpn.map((x) => obj(x));
        for (const o of nomes) comunidades.add(`${o.type ?? ''}|${o.name ?? ''}`);
        extras.push(`vpn=${nomes.map((o) => o.name).join(',')}`);
      }
      if (naoQualquer(item.time)) extras.push('time');
      if (naoQualquer(item.content)) extras.push('content');
      if (item['service-negate']) extras.push('service-negate');
      if (origem.incerto || destino.incerto || serv.incerto) extras.push('ilegivel');
      if (acao === 'outra') extras.push(`acao=${nomeAcao}`);
      const privada = (f) => ehPrivado(f.de) && ehPrivado(f.ate);
      const daInternet = item['source-negate'] ? true : origem.qualquer || origem.internet ? true : origem.faixas.length && origem.faixas.every(privada) ? false : null;
      const texto = (r) => (r.qualquer ? qualquer() : r.nomes.join(', '));
      regras.push({
        indice: regras.length,
        linha: linhaDoUid(item.uid),
        id: String(item['rule-number'] ?? regras.length + 1),
        uid: item.uid,
        camada,
        contexto: camada,
        secao: secao ?? '',
        descricao: item.name || item.comments || '',
        acao,
        acaoOriginal: nomeAcao,
        ativa: item.enabled !== false,
        log: !/^none$/i.test(trilha.name ?? 'Log'),
        origem: origem.faixas,
        origemNegada: !!item['source-negate'],
        destino: destino.faixas,
        destinoNegado: !!item['destination-negate'],
        servicos: serv.lista,
        condicoes: extras.join(' '),
        daInternet,
        paraInternet: destino.internet || (destino.qualquer && daInternet === false),
        paraEquipamento: destino.gateway ? 'todas' : null,
        destinoQualquer: destino.qualquer && !item['destination-negate'],
        textoEntrada: secao ?? '',
        textoOrigem: `${item['source-negate'] ? tr('não ', 'not ', 'no ') : ''}${texto(origem)}`,
        textoDestino: `${item['destination-negate'] ? tr('não ', 'not ', 'no ') : ''}${texto(destino)}`,
        textoServico: texto(serv),
      });
    }
  };
  percorrer(doc.rulebase, null);
  const temGateway = [...dic.values()].some((o) => TIPOS_GATEWAY.test(o.type ?? ''));
  return { regras, camada, comunidades, temGateway, total: doc.total };
}

export function lerCheckpoint(partes) {
  const lista = typeof partes === 'string' ? [{ nome: '', texto: partes }] : partes;
  const linhas = [];
  let gaia = null;
  let base = null;
  for (const p of lista) {
    const texto = p.texto.replace(/^﻿/, '');
    let suas = texto.split(/\r?\n/);
    if (lista.length > 1) linhas.push(`# ===== ${p.nome} =====`);
    const desloc = linhas.length;
    if (pareceRegrasCheckpoint(texto)) {
      // JSON numa linha só: reformata para a evidência ficar legível.
      if (suas.length < 5) {
        try { suas = JSON.stringify(JSON.parse(texto), null, 2).split('\n'); } catch { /* o erro aparece em lerRegras */ }
      }
      base = lerRegras(texto, suas, desloc);
    } else if (pareceGaia(texto)) {
      gaia = lerGaia(suas, desloc);
    } else {
      throw new Error(tr(`não reconheci ${p.nome || 'o arquivo'} como parte de um Check Point`, `${p.nome || 'the file'} does not look like part of a Check Point configuration`, `no reconocí ${p.nome || 'el archivo'} como parte de un Check Point`));
    }
    linhas.push(...suas);
  }

  const interfaces = gaia?.interfaces ?? [];
  const regras = base?.regras ?? [];
  const pontos = interfaces.length ? interfaces.map((i) => i.nome) : ['internet', tr('rede interna', 'internal network', 'red interna')];
  const equipamento = {
    fabricante: 'Check Point',
    nome: gaia?.hostname ?? '',
    versao: gaia?.versao ? `R${gaia.versao}` : '',
    modelo: base ? `${tr('camada', 'layer', 'capa')} ${base.camada}` : 'Gaia',
  };
  const modelo = {
    fabricante: 'checkpoint',
    equipamento,
    linhas,
    interfaces,
    pontosDeEntrada: pontos,
    regras,
    nat: [],
    publicaPorRegra: true,
    bruto: { gaia, base },
  };
  modelo.resumos = new Map(regras.map((r) => [r.linha, `${tr('regra', 'rule', 'regla')} ${r.id}${r.descricao ? ` "${r.descricao}"` : ''}: ${r.textoOrigem} → ${r.textoDestino} · ${r.textoServico} · ${r.acaoOriginal}${r.log ? ' · log' : ''}${r.ativa ? '' : ` · ${tr('desativada', 'disabled', 'desactivada')}`}`]));
  modelo.simular = (pacote) => simular(modelo, pacote);
  return modelo;
}

export function simular(modelo, pacote) {
  const passos = [];
  let incerto = false;
  const base = modelo.bruto.base;
  if (!base) {
    passos.push(tr('o arquivo não tem a base de regras: exporte também o JSON do mgmt_cli', 'the file has no rulebase: also export the mgmt_cli JSON', 'el archivo no tiene la base de reglas: exporta también el JSON de mgmt_cli'));
    return { decisao: 'bloqueia', regra: null, padrao: true, incerto: true, passos, cadeia: 'local' };
  }
  const local = pacote.destino === 'equipamento';
  for (const r of modelo.regras) {
    if (!r.ativa) continue;
    if (!casaFaixas(r.origem, pacote.origem, r.origemNegada)) continue;
    if (local) {
      if (r.destinoNegado ? r.paraEquipamento : !(r.paraEquipamento || r.destinoQualquer)) continue;
    } else if (!casaFaixas(r.destino, pacote.destino, r.destinoNegado)) continue;
    if (r.condicoes.includes('service-negate') ? casaServico(r.servicos, pacote) && r.servicos.length : !casaServico(r.servicos, pacote)) continue;
    if (/vpn=|time|content|ilegivel/.test(r.condicoes)) {
      incerto = true;
      if (/vpn=|time|content/.test(r.condicoes)) continue;
    }
    const regraTxt = `${lin(r.linha)}: ${tr('regra', 'rule', 'regla')} ${r.id}${r.descricao ? ` (${r.descricao})` : ''}, ${r.acaoOriginal}`;
    passos.push(regraTxt);
    if (r.acao === 'outra') {
      passos.push(tr('a decisão fica numa camada interna que não está no arquivo', 'the decision is made in an inline layer that is not in the file', 'la decisión queda en una capa interna que no está en el archivo'));
      return { decisao: 'bloqueia', regra: r, padrao: false, incerto: true, passos, cadeia: local ? 'local' : 'encaminhado' };
    }
    return { decisao: r.acao === 'aceitar' ? 'passa' : 'bloqueia', regra: r, padrao: false, incerto, passos, cadeia: local ? 'local' : 'encaminhado' };
  }
  passos.push(tr('nenhuma regra casou: o Check Point descarta (regra de limpeza implícita)', 'no rule matched: Check Point drops it (implicit cleanup rule)', 'ninguna regla coincidió: Check Point lo descarta (regla de limpieza implícita)'));
  return { decisao: 'bloqueia', regra: null, padrao: true, incerto, passos, cadeia: local ? 'local' : 'encaminhado' };
}
