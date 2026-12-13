// Leitor da saída de /export do RouterOS (MikroTik).

import { lerFaixa, ehPrivado, lerPortas, faixaContem, ipParaNumero } from '../rede.js';
import { casaFaixas, casaServico } from '../simulador.js';
import { tr, lin, qualquer } from '../i18n.js';

const COMANDOS = new Set(['add', 'set', 'remove', 'unset', 'move', 'disable', 'enable']);

// Quebra uma linha lógica em palavras, respeitando aspas e colchetes.
function palavras(linha) {
  const saida = [];
  let atual = '';
  let aspas = false;
  let colchete = 0;
  for (let i = 0; i < linha.length; i++) {
    const c = linha[i];
    if (aspas) {
      if (c === '\\' && i + 1 < linha.length) {
        atual += linha[++i];
        continue;
      }
      if (c === '"') aspas = false;
      else atual += c;
      continue;
    }
    if (c === '"') {
      aspas = true;
      continue;
    }
    if (c === '[') colchete++;
    if (c === ']') colchete--;
    if (/\s/.test(c) && colchete <= 0) {
      if (atual) saida.push(atual);
      atual = '';
      continue;
    }
    atual += c;
  }
  if (atual) saida.push(atual);
  return saida;
}

function lerComando(palavrasDaLinha) {
  const [comando, ...resto] = palavrasDaLinha;
  const props = {};
  const posicionais = [];
  for (const p of resto) {
    const eq = p.indexOf('=');
    if (eq > 0 && !p.startsWith('[')) props[p.slice(0, eq)] = p.slice(eq + 1);
    else posicionais.push(p);
  }
  return { comando, alvo: posicionais.join(' '), props };
}

export function pareceMikrotik(texto) {
  return /by RouterOS/i.test(texto.slice(0, 400)) || /^\/(ip|interface|system)\b/m.test(texto);
}

export function lerMikrotik(texto) {
  const linhas = texto.split(/\r?\n/);
  const secoes = new Map();
  const equipamento = { fabricante: 'MikroTik', nome: '', versao: '', modelo: '' };
  let caminho = '';
  for (let i = 0; i < linhas.length; i++) {
    const inicio = i + 1;
    let linha = linhas[i];
    const cab = linha.match(/by RouterOS\s+([\d.]+\S*)/i);
    if (cab) equipamento.versao = cab[1];
    const mod = linha.match(/^#\s*model\s*=\s*(.+)$/i);
    if (mod) equipamento.modelo = mod[1].trim();
    if (/^\s*#/.test(linha) || !linha.trim()) continue;
    while (/\\\s*$/.test(linha) && i + 1 < linhas.length) {
      linha = linha.replace(/\\\s*$/, '') + linhas[++i].replace(/^\s+/, '');
    }
    let ps = palavras(linha.trim());
    if (ps[0]?.startsWith('/')) {
      const k = ps.findIndex((p, idx) => idx > 0 && (COMANDOS.has(p) || p.includes('=')));
      const fim = k < 0 ? ps.length : k;
      caminho = ps.slice(0, fim).join(' ').replace(/^\//, '').replace(/\s+/g, ' ');
      ps = ps.slice(fim);
      if (!ps.length) continue;
    }
    if (!COMANDOS.has(ps[0])) continue;
    const cmd = lerComando(ps);
    cmd.linha = inicio;
    if (!secoes.has(caminho)) secoes.set(caminho, []);
    secoes.get(caminho).push(cmd);
  }

  const secao = (c) => secoes.get(c) ?? [];
  const adicionados = (c) => secao(c).filter((x) => x.comando === 'add');
  // Último "set" de uma seção (ou de um item, se alvo for dado).
  const ajuste = (c, alvo) => {
    const lista = secao(c).filter((x) => x.comando === 'set' && (alvo === undefined || x.alvo === alvo || x.alvo.includes(`name=${alvo}`)));
    return lista.length ? lista.reduce((a, b) => ({ ...b, props: { ...a.props, ...b.props } })) : null;
  };

  equipamento.nome = ajuste('system identity')?.props.name ?? '';

  // Listas de interfaces.
  const listas = new Map();
  for (const a of adicionados('interface list')) if (a.props.name) listas.set(a.props.name, new Set());
  for (const a of adicionados('interface list member')) {
    if (!listas.has(a.props.list)) listas.set(a.props.list, new Set());
    listas.get(a.props.list).add(a.props.interface);
  }

  // Interfaces e endereços.
  const interfaces = new Map();
  const garantir = (nome) => {
    if (!nome) return null;
    if (!interfaces.has(nome)) interfaces.set(nome, { nome, enderecos: [], papel: '' });
    return interfaces.get(nome);
  };
  for (const s of secao('interface ethernet')) if (s.props.name) garantir(s.props.name);
  for (const a of adicionados('interface bridge')) garantir(a.props.name);
  for (const a of adicionados('interface vlan')) garantir(a.props.name);
  for (const [, membros] of listas) for (const m of membros) garantir(m);
  for (const a of adicionados('ip address')) {
    const it = garantir(a.props.interface);
    if (it && a.props.address) it.enderecos.push(a.props.address);
  }
  const ondeWan = new Set();
  for (const [nome, membros] of listas) if (/wan|internet|link|isp/i.test(nome)) for (const m of membros) ondeWan.add(m);
  for (const a of adicionados('ip dhcp-client')) {
    if (!a.props.interface) continue;
    ondeWan.add(a.props.interface);
    garantir(a.props.interface);
  }
  for (const a of adicionados('interface pppoe-client')) {
    if (a.props.name) ondeWan.add(a.props.name);
    garantir(a.props.name);
  }
  for (const it of interfaces.values()) {
    if (it.enderecos.some((e) => {
      const n = ipParaNumero(e.split('/')[0]);
      return n !== null && !ehPrivado(n);
    })) ondeWan.add(it.nome);
  }
  let wanPresumida = false;
  if (!ondeWan.size) {
    wanPresumida = true;
    ondeWan.add('ether1');
    garantir('ether1');
  }
  for (const it of interfaces.values()) it.papel = ondeWan.has(it.nome) ? 'wan' : 'lan';
  const listaWan = [...listas.entries()].find(([n]) => /wan/i.test(n))?.[0] ?? null;
  const listaLan = [...listas.entries()].find(([n]) => /lan/i.test(n))?.[0] ?? null;

  // Listas de endereços estáticas.
  const listasEndereco = new Map();
  for (const a of adicionados('ip firewall address-list')) {
    if (a.props.disabled === 'yes') continue;
    const f = lerFaixa(a.props.address);
    if (!listasEndereco.has(a.props.list)) listasEndereco.set(a.props.list, []);
    if (f) listasEndereco.get(a.props.list).push(f);
  }

  const regrasBrutas = adicionados('ip firewall filter').map((r, indice) => ({ ...r, indice }));
  const natBruto = adicionados('ip firewall nat').map((r, indice) => ({ ...r, indice }));

  const modelo = {
    fabricante: 'mikrotik',
    equipamento,
    linhas,
    interfaces: [...interfaces.values()],
    pontosDeEntrada: [...interfaces.values()].map((i) => i.nome),
    wanPresumida,
    regras: regrasBrutas.map((r) => normalizarRegra(r)),
    nat: natBruto.filter((r) => r.props.chain === 'dstnat' && ['dst-nat', 'netmap'].includes(r.props.action)).map(normalizarNat),
    bruto: { secoes, secao, adicionados, ajuste, listas, listasEndereco, regrasBrutas, natBruto, listaWan, listaLan, ondeWan },
  };
  modelo.simular = (pacote) => simular(modelo, pacote);
  return modelo;
}

const CAMPOS_BASICOS = new Set(['chain', 'action', 'comment', 'disabled', 'log', 'log-prefix', 'src-address', 'dst-address', 'protocol', 'dst-port', 'jump-target', 'reject-with', 'place-before']);

function faixaComNegacao(valor) {
  if (!valor) return { faixas: [], negado: false };
  const negado = valor.startsWith('!');
  const f = lerFaixa(negado ? valor.slice(1) : valor);
  return { faixas: f ? [f] : [], negado, ilegivel: !f };
}

function normalizarRegra(r) {
  const p = r.props;
  const origem = faixaComNegacao(p['src-address']);
  const destino = faixaComNegacao(p['dst-address']);
  const extras = Object.keys(p).filter((k) => !CAMPOS_BASICOS.has(k)).sort().map((k) => `${k}=${p[k]}`).join(' ');
  const proto = p.protocol ?? 'qualquer';
  const portas = p['dst-port'] ? lerPortas(p['dst-port']) : null;
  const acao = p.action ?? 'accept';
  const entrada = p['in-interface'] ?? p['in-interface-list'] ?? '';
  return {
    indice: r.indice,
    linha: r.linha,
    contexto: p.chain,
    descricao: p.comment ?? '',
    acao: acao === 'accept' ? 'aceitar' : ['drop', 'reject', 'tarpit'].includes(acao) ? 'bloquear' : 'outra',
    acaoOriginal: acao,
    ativa: p.disabled !== 'yes',
    log: p.log === 'yes',
    origem: origem.faixas,
    origemNegada: origem.negado,
    destino: destino.faixas,
    destinoNegado: destino.negado,
    servicos: [{ protocolo: proto.startsWith('!') ? 'qualquer' : proto, portas }],
    condicoes: extras + (proto.startsWith('!') ? ` protocol=${proto}` : '') + (origem.ilegivel || destino.ilegivel ? ' ilegivel' : ''),
    daInternet: !entrada || /wan|ether1|pppoe/i.test(entrada) ? (['input', 'forward'].includes(p.chain) ? true : null) : false,
    textoEntrada: entrada || qualquer(),
    textoOrigem: p['src-address'] ?? p['src-address-list'] ? `${p['src-address'] ?? ''}${p['src-address-list'] ? ` ${tr('lista', 'list', 'lista')} ${p['src-address-list']}` : ''}`.trim() : qualquer(),
    textoDestino: p['dst-address'] ?? p['dst-address-list'] ? `${p['dst-address'] ?? ''}${p['dst-address-list'] ? ` ${tr('lista', 'list', 'lista')} ${p['dst-address-list']}` : ''}`.trim() : qualquer(),
    textoServico: `${proto === 'qualquer' ? qualquer() : proto}${p['dst-port'] ? ` ${p['dst-port']}` : ''}`,
  };
}

function normalizarNat(r) {
  const p = r.props;
  const entrada = p['in-interface'] ?? p['in-interface-list'] ?? '';
  return {
    linha: r.linha,
    ativa: p.disabled !== 'yes',
    descricao: p.comment ?? '',
    protocolo: p.protocol ?? 'qualquer',
    portas: lerPortas(p['dst-port']),
    destinoInterno: p['to-addresses'] ?? '',
    portaInterna: p['to-ports'] ?? p['dst-port'] ?? '',
    origemRestrita: !!(p['src-address'] || p['src-address-list']),
    daInternet: !entrada || /wan|ether1|pppoe/i.test(entrada) || !!p['dst-address'],
  };
}

// --- Simulação ---

function interfacePorIp(modelo, ip) {
  for (const it of modelo.interfaces) {
    for (const e of it.enderecos) {
      const f = lerFaixa(e);
      if (f && faixaContem(f, ip)) return it.nome;
    }
  }
  return [...modelo.bruto.ondeWan][0];
}

function membroDaLista(modelo, lista, iface) {
  if (lista === 'all') return true;
  if (lista === 'none' || lista === 'dynamic') return false;
  return modelo.bruto.listas.get(lista)?.has(iface) ?? false;
}

// Avalia uma condição; devolve true, false ou 'incerto' (tratado como não casa).
function condicao(modelo, chave, valor, pacote, ctx) {
  const neg = valor.startsWith('!');
  const v = neg ? valor.slice(1) : valor;
  const res = (b) => (neg ? !b : b);
  switch (chave) {
    case 'in-interface': return res(v === ctx.entrada);
    case 'in-interface-list': return res(membroDaLista(modelo, v, ctx.entrada));
    case 'out-interface': return ctx.saida === null ? false : res(v === ctx.saida);
    case 'out-interface-list': return ctx.saida === null ? false : res(membroDaLista(modelo, v, ctx.saida));
    case 'src-address-list':
    case 'dst-address-list': {
      const ip = chave.startsWith('src') ? pacote.origem : ctx.destinoIp;
      const lista = modelo.bruto.listasEndereco.get(v);
      if (!lista) {
        ctx.incerto = true;
        return neg;
      }
      if (ip === null) return false;
      return res(lista.some((f) => faixaContem(f, ip)));
    }
    case 'connection-state': return res(v.split(',').includes('new'));
    case 'connection-nat-state': return res(ctx.dstnat ? v.split(',').includes('dstnat') : false);
    case 'connection-type': return res(false);
    case 'ipsec-policy': return res(/none/.test(v));
    case 'dst-address-type': return res(v.split(',').includes('local') ? ctx.local : !ctx.local && /unicast/.test(v));
    case 'src-address-type': return res(/unicast/.test(v));
    case 'tcp-flags': return pacote.protocolo !== 'tcp' ? false : res(v.split(',').includes('syn') && !v.includes('!syn'));
    case 'port': return pacote.protocolo === 'icmp' ? false : res(lerPortas(v)?.some((f) => pacote.porta >= f.de && pacote.porta <= f.ate) ?? false);
    case 'limit':
    case 'dst-limit':
    case 'connection-limit':
    case 'hw-offload':
    case 'log-prefix':
    case 'address-list-timeout':
    case 'address-list':
    case 'to-addresses':
    case 'to-ports':
      return true;
    default:
      ctx.incerto = true;
      return false;
  }
}

function casaRegra(modelo, bruta, pacote, ctx) {
  const p = bruta.props;
  if (p.disabled === 'yes') return false;
  for (const [k, v] of Object.entries(p)) {
    if (CAMPOS_BASICOS.has(k)) continue;
    if (!condicao(modelo, k, v, pacote, ctx)) return false;
  }
  const o = faixaComNegacao(p['src-address']);
  if (!casaFaixas(o.faixas, pacote.origem, o.negado)) return false;
  if (p['dst-address']) {
    if (ctx.destinoIp === null) return false;
    const d = faixaComNegacao(p['dst-address']);
    if (!casaFaixas(d.faixas, ctx.destinoIp, d.negado)) return false;
  }
  if (p.protocol) {
    const neg = p.protocol.startsWith('!');
    const proto = neg ? p.protocol.slice(1) : p.protocol;
    const casa = casaServico([{ protocolo: proto, portas: null }], pacote);
    if (neg ? casa : !casa) return false;
  }
  if (p['dst-port']) {
    if (pacote.protocolo === 'icmp') return false;
    const neg = p['dst-port'].startsWith('!');
    const portas = lerPortas(neg ? p['dst-port'].slice(1) : p['dst-port']);
    if (!portas) return false;
    const dentro = portas.some((f) => pacote.porta >= f.de && pacote.porta <= f.ate);
    if (neg ? dentro : !dentro) return false;
  }
  return true;
}

function avaliarCadeia(modelo, cadeia, pacote, ctx, profundidade = 0) {
  if (profundidade > 8) return null;
  for (const bruta of modelo.bruto.regrasBrutas) {
    if (bruta.props.chain !== cadeia) continue;
    if (!casaRegra(modelo, bruta, pacote, ctx)) continue;
    const acao = bruta.props.action ?? 'accept';
    const regra = modelo.regras[bruta.indice];
    ctx.passos.push(`${lin(bruta.linha)}: ${acao}${bruta.props.comment ? ` (${bruta.props.comment})` : ''}`);
    if (acao === 'accept') return { decisao: 'passa', regra };
    if (['drop', 'reject', 'tarpit'].includes(acao)) return { decisao: 'bloqueia', regra };
    if (acao === 'return') return null;
    if (acao === 'jump' && bruta.props['jump-target']) {
      const r = avaliarCadeia(modelo, bruta.props['jump-target'], pacote, ctx, profundidade + 1);
      if (r) return r;
    }
  }
  return null;
}

export function simular(modelo, pacote) {
  const ctx = { entrada: pacote.entrada, saida: null, dstnat: false, local: false, destinoIp: null, incerto: false, passos: [] };
  let cadeia;
  if (pacote.destino === 'equipamento') {
    const it = modelo.interfaces.find((i) => i.nome === pacote.entrada);
    const ipEquip = it?.enderecos[0] ? ipParaNumero(it.enderecos[0].split('/')[0]) : null;
    // Redirecionamento de porta transforma o pacote em encaminhado.
    const ctxNat = { ...ctx, local: true, destinoIp: ipEquip, passos: [] };
    const nat = modelo.bruto.natBruto.find((r) => r.props.chain === 'dstnat' && ['dst-nat', 'netmap'].includes(r.props.action) && casaRegra(modelo, r, pacote, ctxNat));
    if (nat && nat.props['to-addresses']) {
      const novo = ipParaNumero(nat.props['to-addresses'].split('-')[0]);
      ctx.passos.push(`${lin(nat.linha)}: ${tr('redireciona para', 'forwards to', 'redirige a')} ${nat.props['to-addresses']}${nat.props['to-ports'] ? `:${nat.props['to-ports']}` : ''}`);
      ctx.dstnat = true;
      ctx.destinoIp = novo;
      ctx.saida = novo === null ? null : interfacePorIp(modelo, novo);
      if (nat.props['to-ports']) pacote = { ...pacote, porta: Number(nat.props['to-ports']) || pacote.porta };
      cadeia = 'forward';
    } else {
      ctx.local = true;
      ctx.destinoIp = ipEquip;
      cadeia = 'input';
    }
  } else {
    ctx.destinoIp = pacote.destino;
    ctx.saida = interfacePorIp(modelo, pacote.destino);
    cadeia = 'forward';
  }
  const r = avaliarCadeia(modelo, cadeia, pacote, ctx);
  if (r) return { ...r, padrao: false, incerto: ctx.incerto, passos: ctx.passos, cadeia };
  ctx.passos.push(tr(`nenhuma regra da cadeia ${cadeia} casou: o RouterOS aceita por padrão`, `no rule in chain ${cadeia} matched: RouterOS accepts by default`, `ninguna regla de la cadena ${cadeia} coincidió: RouterOS acepta por defecto`));
  return { decisao: 'passa', regra: null, padrao: true, incerto: ctx.incerto, passos: ctx.passos, cadeia };
}

