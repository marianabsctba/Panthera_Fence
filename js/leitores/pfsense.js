// Leitor do config.xml do pfSense e do OPNsense (mesma origem, quase o mesmo formato).

import { lerXml, filho, filhos, texto, existe, caminho, mapaDeFins, buscar } from '../xml.js';
import { lerFaixa, lerPortas, ipParaNumero, ehPrivado, QUALQUER } from '../rede.js';
import { casaFaixas, casaServico } from '../simulador.js';
import { tr, lin, qualquer } from '../i18n.js';

export function parecePfsense(t) {
  return /<pfsense>/.test(t.slice(0, 2000));
}

export function pareceOpnsense(t) {
  return /<opnsense>/.test(t.slice(0, 2000));
}

export function pfsenseCifrado(t) {
  return /BEGIN config\.xml/.test(t.slice(0, 200));
}

export function lerPfsense(fonte) {
  const doc = lerXml(fonte);
  const raiz = filho(doc, 'pfsense') ?? filho(doc, 'opnsense');
  if (!raiz) throw new Error(tr('arquivo sem o elemento <pfsense> ou <opnsense>', 'file without a <pfsense> or <opnsense> element', 'archivo sin el elemento <pfsense> u <opnsense>'));
  const opn = raiz.nome === 'opnsense';
  const linhas = fonte.split(/\r?\n/);
  const sistema = filho(raiz, 'system');

  const equipamento = {
    fabricante: opn ? 'OPNsense' : 'pfSense',
    nome: [texto(sistema, 'hostname'), texto(sistema, 'domain')].filter(Boolean).join('.'),
    versao: '',
    modelo: texto(raiz, 'version') ? `config ${texto(raiz, 'version')}` : '',
  };

  // Interfaces.
  const interfaces = (filho(raiz, 'interfaces')?.filhos ?? []).map((no) => {
    const ip = texto(no, 'ipaddr');
    const sub = texto(no, 'subnet');
    const n = ipParaNumero(ip);
    const publico = n !== null && !ehPrivado(n);
    const wan = no.nome === 'wan' || ['dhcp', 'pppoe', 'pptp', 'l2tp'].includes(ip) || /wan|internet|link/i.test(texto(no, 'descr')) || publico;
    return {
      nome: no.nome,
      descricao: texto(no, 'descr') || no.nome.toUpperCase(),
      enderecos: n !== null ? [`${ip}/${sub || 32}`] : [],
      papel: wan ? 'wan' : 'lan',
      ativa: existe(no, 'enable'),
      bloqueiaBogons: existe(no, 'blockbogons'),
      bloqueiaPrivadas: existe(no, 'blockpriv'),
      linha: no.linha,
    };
  });
  const porNome = new Map(interfaces.map((i) => [i.nome, i]));

  // Aliases.
  const aliases = new Map();
  for (const a of filhos(filho(raiz, 'aliases'), 'alias')) {
    aliases.set(texto(a, 'name'), { tipo: texto(a, 'type'), itens: texto(a, 'address').split(/\s+/).filter(Boolean), linha: a.linha });
  }
  // OPNsense guarda os aliases em <OPNsense><Firewall><Alias>, com o conteúdo um por linha.
  for (const a of buscar(caminho(raiz, 'OPNsense', 'Firewall', 'Alias'), 'alias')) {
    if (!texto(a, 'name')) continue;
    aliases.set(texto(a, 'name'), { tipo: texto(a, 'type'), itens: texto(a, 'content').split(/\s+/).filter(Boolean), linha: a.linha });
  }
  function resolverAlias(nome, visitados = new Set()) {
    const a = aliases.get(nome);
    if (!a || visitados.has(nome)) return { faixas: [], portas: [], incerto: true };
    visitados.add(nome);
    const saida = { faixas: [], portas: [], incerto: /url/.test(a.tipo) };
    for (const item of a.itens) {
      if (aliases.has(item)) {
        const r = resolverAlias(item, visitados);
        saida.faixas.push(...r.faixas);
        saida.portas.push(...r.portas);
        saida.incerto ||= r.incerto;
      } else if (a.tipo === 'port') {
        const p = lerPortas(item.replace(':', '-'));
        if (p) saida.portas.push(...p);
        else saida.incerto = true;
      } else {
        const f = lerFaixa(item);
        if (f) saida.faixas.push(f);
        else saida.incerto = true;
      }
    }
    return saida;
  }

  // Ponta (origem ou destino) de uma regra.
  function lerPonta(no) {
    const r = { faixas: [], negado: existe(no, 'not'), equipamento: null, incerto: false, texto: qualquer(), portas: null };
    if (!no || existe(no, 'any')) r.faixas = [QUALQUER];
    else if (existe(no, 'address')) {
      const v = texto(no, 'address');
      r.texto = v;
      const f = lerFaixa(v);
      if (f) r.faixas = [f];
      else {
        const a = resolverAlias(v);
        r.faixas = a.faixas;
        r.incerto = a.incerto;
      }
    } else if (existe(no, 'network')) {
      const v = texto(no, 'network');
      r.texto = v;
      if (v === '(self)') r.equipamento = 'todas';
      else if (v.endsWith('ip')) {
        r.equipamento = v.slice(0, -2);
        const it = porNome.get(r.equipamento);
        if (it?.enderecos[0]) r.faixas = [lerFaixa(it.enderecos[0].split('/')[0])];
      } else {
        const it = porNome.get(v);
        if (it?.enderecos[0]) r.faixas = [lerFaixa(it.enderecos[0])];
        else r.incerto = true;
      }
    } else r.faixas = [QUALQUER];
    const porta = texto(no, 'port');
    if (porta) {
      r.textoPorta = porta;
      r.portas = lerPortas(porta.replace(':', '-'));
      if (!r.portas) {
        const a = resolverAlias(porta);
        r.portas = a.portas.length ? a.portas : null;
        r.incerto ||= a.incerto || !a.portas.length;
      }
    }
    return r;
  }

  const ehWan = (lista) => lista.some((n) => porNome.get(n)?.papel === 'wan');

  const regras = filhos(filho(raiz, 'filter'), 'rule').map((no, indice) => {
    const tipo = texto(no, 'type') || 'pass';
    const ifs = texto(no, 'interface').split(',').filter(Boolean);
    const flutuante = texto(no, 'floating') === 'yes';
    const origem = lerPonta(filho(no, 'source'));
    const destino = lerPonta(filho(no, 'destination'));
    const protocolo = texto(no, 'protocol') || 'qualquer';
    const familia = texto(no, 'ipprotocol') || 'inet';
    const extras = [];
    if (texto(no, 'sched')) extras.push(`agenda=${texto(no, 'sched')}`);
    if (texto(no, 'gateway')) extras.push(`gateway=${texto(no, 'gateway')}`);
    if (texto(no, 'tagged')) extras.push(`tag=${texto(no, 'tagged')}`);
    if (familia === 'inet6') extras.push('ipv6');
    if (origem.incerto || destino.incerto) extras.push('ilegivel');
    if (destino.equipamento) extras.push(`equipamento=${destino.equipamento}`);
    if (origem.portas) extras.push(`origem-porta=${origem.textoPorta}`);
    return {
      indice,
      linha: no.linha,
      id: texto(no, 'tracker') || String(indice + 1),
      contexto: flutuante ? `flutuante ${ifs.join(',')}` : ifs.join(','),
      interfaces: ifs,
      flutuante,
      rapida: !flutuante || existe(no, 'quick'),
      descricao: texto(no, 'descr'),
      acao: tipo === 'pass' ? 'aceitar' : 'bloquear',
      ativa: !existe(no, 'disabled'),
      log: existe(no, 'log'),
      origem: origem.faixas,
      origemNegada: origem.negado,
      destino: destino.faixas,
      destinoNegado: destino.negado,
      paraEquipamento: destino.equipamento,
      servicos: [{ protocolo: protocolo === 'any' ? 'qualquer' : protocolo, portas: destino.portas }],
      condicoes: extras.join(' '),
      daInternet: ehWan(ifs),
      ipv6: familia === 'inet6',
      textoEntrada: ifs.map((n) => porNome.get(n)?.descricao ?? n).join(', '),
      textoOrigem: `${origem.negado ? tr('não ', 'not ', 'no ') : ''}${origem.texto}`,
      textoDestino: `${destino.negado ? tr('não ', 'not ', 'no ') : ''}${destino.texto}`,
      textoServico: `${protocolo === 'qualquer' ? qualquer() : protocolo}${destino.textoPorta ? ` ${destino.textoPorta}` : ''}`,
      associada: texto(no, 'associated-rule-id'),
    };
  });

  // Redirecionamentos de porta.
  const nat = filhos(filho(raiz, 'nat'), 'rule').map((no) => {
    const destino = lerPonta(filho(no, 'destination'));
    const origem = lerPonta(filho(no, 'source'));
    const ifs = texto(no, 'interface').split(',').filter(Boolean);
    const assoc = texto(no, 'associated-rule-id');
    const alvo = texto(no, 'target');
    return {
      linha: no.linha,
      ativa: !existe(no, 'disabled'),
      descricao: texto(no, 'descr'),
      protocolo: texto(no, 'protocol') || 'tcp',
      portas: destino.portas,
      destinoInterno: alvo,
      alvoFaixa: lerFaixa(alvo) ?? resolverAlias(alvo).faixas[0] ?? null,
      portaInterna: texto(no, 'local-port') || destino.textoPorta || '',
      origemRestrita: !origem.faixas.some((f) => f === QUALQUER) || origem.negado,
      origem,
      destino,
      interfaces: ifs,
      daInternet: ehWan(ifs),
      associada: assoc,
      liberado: assoc === 'pass' || regras.some((r) => r.ativa && r.acao === 'aceitar' && assoc && r.associada === assoc) || !assoc,
    };
  });

  const modelo = {
    fabricante: opn ? 'opnsense' : 'pfsense',
    equipamento,
    linhas,
    fimDaLinha: mapaDeFins(doc),
    interfaces,
    pontosDeEntrada: interfaces.map((i) => i.nome),
    regras,
    nat,
    bruto: { raiz, sistema, porNome, aliases, opn, caminho: (...n) => caminho(raiz, ...n) },
  };
  modelo.simular = (pacote) => simular(modelo, pacote);
  return modelo;
}

function ipDaInterface(modelo, nome) {
  const it = modelo.bruto.porNome.get(nome);
  return it?.enderecos[0] ? ipParaNumero(it.enderecos[0].split('/')[0]) : null;
}

function casaRegra(modelo, r, pacote, destinoIp, local) {
  if (!r.ativa || r.ipv6) return false;
  if (!r.interfaces.includes(pacote.entrada)) return false;
  if (!casaFaixas(r.origem, pacote.origem, r.origemNegada)) return false;
  if (r.paraEquipamento) {
    if (!local) return false;
    if (r.paraEquipamento !== 'todas' && r.paraEquipamento !== pacote.entrada) return r.destinoNegado;
    if (r.destinoNegado) return false;
  } else if (local && destinoIp === null) {
    // Destino "qualquer" casa com o próprio firewall.
    if (!r.destino.some((f) => f === QUALQUER)) return false;
  } else if (!casaFaixas(r.destino, destinoIp, r.destinoNegado)) return false;
  return casaServico(r.servicos, pacote);
}

export function simular(modelo, pacote) {
  const passos = [];
  let incerto = false;
  const local = pacote.destino === 'equipamento';
  let destinoIp = local ? ipDaInterface(modelo, pacote.entrada) : pacote.destino;
  let p = pacote;
  let localEfetivo = local;

  if (local) {
    const nat = modelo.nat.find((n) => n.ativa && n.interfaces.includes(pacote.entrada) && casaServico([{ protocolo: n.protocolo, portas: n.portas }], pacote) && casaFaixas(n.origem.faixas, pacote.origem, n.origem.negado));
    if (nat && nat.alvoFaixa) {
      passos.push(`${lin(nat.linha)}: ${tr('redireciona para', 'forwards to', 'redirige a')} ${nat.destinoInterno}${nat.portaInterna ? `:${nat.portaInterna}` : ''}`);
      if (nat.associada === 'pass') {
        passos.push(tr('o redirecionamento libera a passagem sozinho (filtro "pass")', 'the port forward allows the traffic by itself (filter "pass")', 'la redirección permite el paso por sí sola (filtro "pass")'));
        return { decisao: 'passa', regra: { linha: nat.linha, id: 'NAT' }, padrao: false, incerto, passos, cadeia: 'nat' };
      }
      destinoIp = nat.alvoFaixa.de;
      localEfetivo = false;
      const porta = Number(String(nat.portaInterna).split(/[-:]/)[0]);
      if (porta) p = { ...pacote, porta };
    }
  }

  // Trava contra bloqueio acidental na LAN (padrão do pfSense).
  const sistema = modelo.bruto.sistema;
  if (localEfetivo && pacote.entrada === 'lan' && !existe(caminho(sistema, 'webgui'), 'noantilockout')) {
    const portas = [Number(texto(caminho(sistema, 'webgui'), 'port')) || (texto(caminho(sistema, 'webgui'), 'protocol') === 'http' ? 80 : 443), 80, 22];
    if (p.protocolo === 'tcp' && portas.includes(p.porta)) {
      passos.push(tr('regra automática anti-bloqueio da LAN aceita', 'automatic LAN anti-lockout rule allows it', 'la regla automática anti-bloqueo de la LAN lo acepta'));
      return { decisao: 'passa', regra: null, padrao: true, incerto, passos, cadeia: 'filtro' };
    }
  }

  const ordem = [...modelo.regras.filter((r) => r.flutuante && r.rapida), ...modelo.regras.filter((r) => !r.flutuante)];
  for (const r of ordem) {
    if (!casaRegra(modelo, r, p, destinoIp, localEfetivo)) continue;
    if (r.condicoes) incerto = true;
    passos.push(`${lin(r.linha)}: ${r.acao === 'aceitar' ? 'pass' : 'block'}${r.descricao ? ` (${r.descricao})` : ''}`);
    return { decisao: r.acao === 'aceitar' ? 'passa' : 'bloqueia', regra: r, padrao: false, incerto, passos, cadeia: localEfetivo ? 'local' : 'encaminhado' };
  }
  passos.push(tr(`nenhuma regra casou: o ${modelo.equipamento.fabricante} bloqueia por padrão`, `no rule matched: ${modelo.equipamento.fabricante} blocks by default`, `ninguna regla coincidió: ${modelo.equipamento.fabricante} bloquea por defecto`));
  return { decisao: 'bloqueia', regra: null, padrao: true, incerto, passos, cadeia: localEfetivo ? 'local' : 'encaminhado' };
}

