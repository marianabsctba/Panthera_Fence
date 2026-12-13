// Leitor do IPFire 2.x. Entra o backup (.ipf), que o Fence abre e junta num texto só,
// com uma linha "### /var/ipfire/<arquivo>" antes de cada arquivo de configuração.
// Regras: firewall/input (para o próprio IPFire), firewall/config (encaminhamento) e firewall/outgoing,
// uma por linha no formato "chave,campo0,campo1,...".

import { lerFaixa, lerPortas, ipParaNumero, ehPrivado, numeroParaIp, IP_INTERNET, QUALQUER } from '../rede.js';
import { casaFaixas, casaServico } from '../simulador.js';
import { tr, lin, qualquer } from '../i18n.js';

export function pareceIpfire(t) {
  return /^### \/var\/ipfire\/(firewall|ethernet|remote|fwhosts|optionsfw|main)\//m.test(t.slice(0, 200000));
}

const ZONAS = ['RED', 'GREEN', 'ORANGE', 'BLUE'];

export function lerIpfire(fonte) {
  const linhas = fonte.split(/\r?\n/);
  const arquivos = new Map();
  let atual = null;
  linhas.forEach((l, i) => {
    const m = l.match(/^### \/var\/ipfire\/(\S+)$/);
    if (m) {
      atual = { nome: m[1], linhas: [] };
      arquivos.set(m[1], atual);
    } else if (atual && l.trim()) atual.linhas.push({ texto: l, linha: i + 1 });
  });
  if (!arquivos.size) throw new Error(tr('não encontrei os arquivos de /var/ipfire', 'could not find the /var/ipfire files', 'no encontré los archivos de /var/ipfire'));

  // KEY=valor
  const chaves = (nome) => {
    const r = { linhas: {} };
    for (const { texto, linha } of arquivos.get(nome)?.linhas ?? []) {
      const m = texto.match(/^([A-Za-z0-9_]+)=(.*)$/);
      if (m) { r[m[1]] = m[2].replace(/^'|'$/g, ''); r.linhas[m[1]] = linha; }
    }
    return r;
  };
  // chave,campo0,campo1,... (só chaves numéricas, como o próprio IPFire lê)
  const tabela = (nome) => (arquivos.get(nome)?.linhas ?? []).map(({ texto, linha }) => {
    const [chave, ...campos] = texto.split(',');
    return /^\d+$/.test(chave) ? { chave: Number(chave), campos, linha } : null;
  }).filter(Boolean).sort((a, b) => a.chave - b.chave);

  const eth = chaves('ethernet/settings');
  const fw = chaves('firewall/settings');
  const opcoes = chaves('optionsfw/settings');
  const remoto = chaves('remote/settings');
  const principal = chaves('main/settings');

  // Zonas.
  const interfaces = [];
  for (const z of ZONAS) {
    const ip = eth[`${z}_ADDRESS`];
    const mascara = eth[`${z}_NETMASK`];
    const existe = ip || eth[`${z}_DEV`] || (z === 'RED' && eth.RED_TYPE);
    if (!existe) continue;
    const enderecos = ip && ipParaNumero(ip) !== null ? [`${ip}/${mascara || '255.255.255.0'}`] : [];
    interfaces.push({ nome: z, zona: z, descricao: z === 'RED' ? (eth.RED_TYPE ?? '') : '', enderecos, papel: z === 'RED' ? 'wan' : 'lan', linha: eth.linhas[`${z}_ADDRESS`] ?? eth.linhas[`${z}_DEV`] ?? eth.linhas.RED_TYPE });
  }
  if (!interfaces.some((i) => i.nome === 'RED')) interfaces.unshift({ nome: 'RED', zona: 'RED', descricao: '', enderecos: [], papel: 'wan', linha: null });
  const redeDaZona = (z) => {
    const it = interfaces.find((i) => i.nome === z.replace(/\d+$/, ''));
    return it?.enderecos[0] ? lerFaixa(it.enderecos[0]) : null;
  };

  // Objetos.
  const hosts = new Map(tabela('fwhosts/customhosts').map((h) => [h.campos[0], h]));
  const redes = new Map(tabela('fwhosts/customnetworks').map((h) => [h.campos[0], h]));
  const grupos = new Map();
  for (const g of tabela('fwhosts/customgroups')) grupos.set(g.campos[0], [...(grupos.get(g.campos[0]) ?? []), g.campos[2]]);
  const servicos = new Map(tabela('fwhosts/customservices').map((s) => [s.campos[0], s]));
  const gruposServ = new Map();
  for (const g of tabela('fwhosts/customservicegrp')) gruposServ.set(g.campos[0], [...(gruposServ.get(g.campos[0]) ?? []), g.campos[2]]);

  const faixaDeObjeto = (nome) => {
    const h = hosts.get(nome);
    if (h) {
      const f = h.campos.slice(1).map((c) => lerFaixa(c)).find(Boolean);
      return f ?? null;
    }
    const r = redes.get(nome);
    if (r) return lerFaixa(`${r.campos[1]}/${r.campos[2]}`);
    return null;
  };

  // Lado de uma regra (tipo + valor) para { faixas, qualquer, internet, equipamento, zona, incerto, texto }.
  function lado(tipo = '', valor = '') {
    const r = { faixas: [], qualquer: false, internet: false, equipamento: false, zona: null, incerto: false, texto: valor };
    if (/^ipfire/.test(tipo)) { r.equipamento = true; r.zona = valor; r.texto = `IPFire${valor && valor !== 'ALL' ? ` (${valor})` : ''}`; return r; }
    if (/^std_net/.test(tipo) || !tipo) {
      if (!valor || valor === 'ALL') { r.qualquer = true; r.texto = qualquer(); return r; }
      if (/^RED/.test(valor)) { r.internet = true; r.zona = 'RED'; r.faixas = [QUALQUER]; return r; }
      if (valor === 'IPFire') { r.equipamento = true; return r; }
      const z = ZONAS.find((x) => valor.startsWith(x));
      const f = z ? redeDaZona(z) : null;
      if (f) { r.faixas = [f]; r.zona = z; } else r.incerto = true;
      return r;
    }
    if (/^(src|tgt)_addr/.test(tipo)) {
      if (/^(0\.0\.0\.0\/0|0\/0|0\.0\.0\.0\/0\.0\.0\.0)$/.test(valor)) { r.qualquer = true; r.texto = qualquer(); return r; }
      const f = lerFaixa(valor);
      if (f) r.faixas = [f]; else r.incerto = true;
      return r;
    }
    if (/^cust_(host|net)/.test(tipo)) {
      const f = faixaDeObjeto(valor);
      if (f) r.faixas = [f]; else r.incerto = true;
      return r;
    }
    if (/^cust_grp/.test(tipo)) {
      for (const m of grupos.get(valor) ?? []) {
        const f = faixaDeObjeto(m);
        if (f) r.faixas.push(f); else r.incerto = true;
      }
      if (!r.faixas.length) r.incerto = true;
      return r;
    }
    r.incerto = true;
    return r;
  }

  const portas = (txt) => lerPortas(String(txt ?? '').replace(/\|/g, ',').replace(/\*/g, '1:65535'));
  const proto = (p) => (/^(tcp|udp|icmp|gre|esp|ah)$/i.test(p ?? '') ? p.toLowerCase() : 'qualquer');
  function servico(c) {
    const r = { lista: [], incerto: false, texto: '' };
    const p = proto(c[8]);
    if (c[11] !== 'ON') {
      r.lista = p === 'qualquer' ? [] : [{ protocolo: p, portas: null }];
      r.texto = p === 'qualquer' ? qualquer() : p;
      return r;
    }
    if (c[14] === 'TGT_PORT') {
      const ps = portas(c[15]);
      r.lista = [{ protocolo: p, portas: ps }];
      if (!ps) r.incerto = true;
      r.texto = `${p === 'qualquer' ? qualquer() : p} ${String(c[15] ?? '').replace(/\|/g, ',')}`;
      return r;
    }
    const nomes = c[14] === 'cust_srvgrp' ? gruposServ.get(c[15]) ?? [] : [c[15]];
    for (const n of nomes) {
      const s = servicos.get(n);
      const ps = s ? portas(s.campos[1]) : null;
      if (s && ps) r.lista.push({ protocolo: proto(s.campos[2]), portas: ps });
      else r.incerto = true;
    }
    r.texto = c[15] ?? '';
    return r;
  }

  const ACOES = { ACCEPT: 'aceitar', DROP: 'bloquear', REJECT: 'bloquear' };
  const regras = [];
  for (const [arquivo, cadeia] of [['firewall/input', 'input'], ['firewall/config', 'forward'], ['firewall/outgoing', 'outgoing']]) {
    for (const t of tabela(arquivo)) {
      const c = t.campos;
      const origem = lado(c[3], c[4]);
      const destino = lado(c[5], c[6]);
      const serv = servico(c);
      const nat = c[28] === 'ON' && /dnat/i.test(c[31] ?? '');
      const extras = [];
      if (c[18] === 'ON') extras.push('time');
      if (origem.incerto || destino.incerto || serv.incerto) extras.push('ilegivel');
      if (nat) extras.push('dnat');
      const daInternet = origem.qualquer || origem.internet ? true : origem.faixas.length && origem.faixas.every((f) => ehPrivado(f.de) && ehPrivado(f.ate)) ? false : origem.zona && origem.zona !== 'RED' ? false : null;
      regras.push({
        indice: regras.length,
        linha: t.linha,
        id: `${cadeia} #${t.chave}`,
        chave: t.chave,
        cadeia,
        contexto: cadeia === 'input' ? tr('para o IPFire', 'to IPFire', 'hacia IPFire') : cadeia === 'forward' ? tr('encaminhamento', 'forward', 'reenvío') : tr('saída do IPFire', 'IPFire outgoing', 'salida de IPFire'),
        descricao: c[16] ?? '',
        acao: ACOES[c[0]] ?? 'outra',
        acaoOriginal: c[0] ?? '',
        ativa: c[2] === 'ON',
        log: c[17] === 'ON',
        origem: origem.faixas,
        origemZona: origem.zona,
        origemQualquer: origem.qualquer,
        origemNegada: false,
        destino: destino.faixas,
        destinoNegado: false,
        destinoZona: destino.zona,
        paraEquipamento: cadeia === 'input' || destino.equipamento ? 'todas' : null,
        servicos: serv.lista,
        condicoes: extras.join(' '),
        daInternet,
        paraInternet: destino.internet || (destino.qualquer && daInternet === false),
        nat: nat ? { portaExterna: portas(c[30] || c[15]), interno: destino.faixas[0] ?? null, portaInterna: c[15] ?? '', endereco: c[29] ?? '' } : null,
        textoEntrada: origem.zona ?? '',
        textoOrigem: origem.texto || qualquer(),
        textoDestino: destino.equipamento && !destino.texto ? 'IPFire' : destino.texto || qualquer(),
        textoServico: serv.texto,
      });
    }
  }

  const modelo = {
    fabricante: 'ipfire',
    equipamento: { fabricante: 'IPFire', nome: [principal.HOSTNAME, principal.DOMAINNAME].filter(Boolean).join('.'), versao: '', modelo: '' },
    linhas,
    interfaces,
    pontosDeEntrada: interfaces.map((i) => i.nome),
    regras,
    nat: [],
    bruto: { arquivos, eth, fw, opcoes, remoto, principal },
  };
  // Resumo legível de cada regra, para a evidência (a linha crua é só vírgula).
  modelo.resumos = new Map(regras.map((r) => [r.linha, [
    `${r.id}:`, r.acaoOriginal, `${r.textoOrigem} -> ${r.textoDestino}`, r.textoServico,
    r.nat ? `DNAT ${r.nat.endereco || 'RED'}:${(r.nat.portaExterna ?? []).map((p) => (p.de === p.ate ? p.de : `${p.de}-${p.ate}`)).join(',')}` : '',
    r.ativa ? '' : 'off', r.log ? 'log' : '', r.descricao ? `"${r.descricao}"` : '',
  ].filter(Boolean).join('  ')]));
  modelo.simular = (pacote) => simular(modelo, pacote);
  modelo.nat = regras.filter((r) => r.nat && r.ativa).map((r) => {
    const porta = r.nat.portaExterna?.[0]?.de ?? r.servicos[0]?.portas?.[0]?.de ?? 3389;
    const s = simular(modelo, { origem: IP_INTERNET, destino: 'equipamento', protocolo: r.servicos[0]?.protocolo === 'udp' ? 'udp' : 'tcp', porta, entrada: 'RED' });
    return {
      linha: r.linha,
      ativa: true,
      descricao: r.descricao || r.id,
      protocolo: r.servicos[0]?.protocolo ?? 'tcp',
      portas: r.nat.portaExterna ?? (r.servicos.length ? r.servicos.flatMap((x) => x.portas ?? []) : null),
      destinoInterno: r.nat.interno ? numeroParaIp(r.nat.interno.de) : r.textoDestino,
      portaInterna: r.nat.portaInterna.replace(/\|/g, ','),
      origemRestrita: !r.origemQualquer && r.origemZona !== 'RED',
      daInternet: r.daInternet !== false,
      liberado: s.decisao === 'passa' && s.regra === r,
    };
  });
  return modelo;
}

function casaOrigem(r, pacote) {
  if (r.origemZona && r.origemZona !== 'RED' && r.origemZona !== pacote.entrada) return false;
  if (r.origemZona === 'RED' && pacote.entrada !== 'RED') return false;
  return r.origemQualquer || r.origemZona === 'RED' || casaFaixas(r.origem, pacote.origem);
}

export function simular(modelo, pacote) {
  const passos = [];
  let incerto = false;
  const local = pacote.destino === 'equipamento';
  const fw = modelo.bruto.fw;

  // Redirecionamento (DNAT): regra de encaminhamento com NAT, que já é o filtro.
  if (local) {
    for (const r of modelo.regras) {
      if (!r.ativa || !r.nat || !casaOrigem(r, pacote)) continue;
      const servExterno = r.nat.portaExterna ? [{ protocolo: r.servicos[0]?.protocolo ?? 'tcp', portas: r.nat.portaExterna }] : r.servicos;
      if (!casaServico(servExterno, pacote)) continue;
      if (r.condicoes.includes('time')) incerto = true;
      passos.push(`${lin(r.linha)}: ${tr('regra', 'rule', 'regla')} ${r.id}, DNAT ${tr('para', 'to', 'a')} ${r.textoDestino} ${r.acaoOriginal}`);
      return { decisao: r.acao === 'aceitar' ? 'passa' : 'bloqueia', regra: r, padrao: false, incerto, passos, cadeia: 'nat' };
    }
  }
  const cadeia = local ? 'input' : 'forward';
  for (const r of modelo.regras) {
    if (!r.ativa || r.nat || r.cadeia === 'outgoing') continue;
    if (local ? !r.paraEquipamento : r.paraEquipamento || r.cadeia !== 'forward') continue;
    if (!casaOrigem(r, pacote)) continue;
    if (!local && r.destinoZona !== 'RED' && !casaFaixas(r.destino, pacote.destino)) continue;
    if (!local && r.destinoZona === 'RED' && pacote.destino !== null && ehPrivado(pacote.destino)) continue;
    if (!casaServico(r.servicos, pacote)) continue;
    if (r.condicoes) {
      incerto = true;
      if (r.condicoes.includes('time')) continue;
    }
    passos.push(`${lin(r.linha)}: ${tr('regra', 'rule', 'regla')} ${r.id}${r.descricao ? ` (${r.descricao})` : ''}, ${r.acaoOriginal}`);
    return { decisao: r.acao === 'aceitar' ? 'passa' : 'bloqueia', regra: r, padrao: false, incerto, passos, cadeia };
  }
  if (pacote.entrada === 'RED') {
    passos.push(tr('nenhuma regra casou: o IPFire bloqueia o que chega pela RED', 'no rule matched: IPFire blocks what comes in on RED', 'ninguna regla coincidió: IPFire bloquea lo que entra por RED'));
    return { decisao: 'bloqueia', regra: null, padrao: true, incerto, passos, cadeia };
  }
  if (local) {
    passos.push(tr('nenhuma regra casou: das redes internas o IPFire costuma aceitar a própria administração', 'no rule matched: from internal networks IPFire usually accepts its own administration', 'ninguna regla coincidió: desde las redes internas IPFire suele aceptar su propia administración'));
    return { decisao: 'passa', regra: null, padrao: true, incerto: true, passos, cadeia };
  }
  const liberado = fw.POLICY === 'MODE2';
  passos.push(liberado
    ? tr('nenhuma regra casou: a política de encaminhamento está liberada', 'no rule matched: the forward policy is set to allowed', 'ninguna regla coincidió: la política de reenvío está permitida')
    : tr('nenhuma regra casou: a política de encaminhamento bloqueia', 'no rule matched: the forward policy blocks', 'ninguna regla coincidió: la política de reenvío bloquea'));
  return { decisao: liberado ? 'passa' : 'bloqueia', regra: null, padrao: true, incerto: true, passos, cadeia };
}
