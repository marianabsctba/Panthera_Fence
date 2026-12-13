// Leitor do running-config.xml do Palo Alto (PAN-OS).

import { lerXml, filho, filhos, texto, caminho, mapaDeFins } from '../xml.js';
import { lerFaixa, lerPortas, ipParaNumero, ehPrivado, faixaContem, numeroParaIp, IP_INTERNET } from '../rede.js';
import { casaFaixas, casaServico } from '../simulador.js';
import { tr, lin, qualquer } from '../i18n.js';

export function parecePaloAlto(t) {
  const inicio = t.slice(0, 5000);
  return /<config\b[^>]*\bversion=/.test(inicio) && (/<devices>|<mgt-config>|<shared>/.test(t.slice(0, 200000)));
}

const membros = (no) => filhos(no, 'member').map((m) => m.texto.trim()).filter(Boolean);
const entradas = (no) => filhos(no, 'entry');

// Serviços de fábrica do PAN-OS.
const PREDEFINIDOS = {
  'service-http': [{ protocolo: 'tcp', portas: [{ de: 80, ate: 80 }, { de: 8080, ate: 8080 }] }],
  'service-https': [{ protocolo: 'tcp', portas: [{ de: 443, ate: 443 }] }],
};

// Serviço de gerência de um perfil de interface: campo no XML, protocolo e porta.
export const GERENCIA_PA = {
  https: { protocolo: 'tcp', porta: 443 },
  http: { protocolo: 'tcp', porta: 80 },
  ssh: { protocolo: 'tcp', porta: 22 },
  telnet: { protocolo: 'tcp', porta: 23 },
  snmp: { protocolo: 'udp', porta: 161 },
  ping: { protocolo: 'icmp', porta: 0 },
  'response-pages': { protocolo: 'tcp', porta: 6081 },
  'userid-service': { protocolo: 'tcp', porta: 5007 },
};

export function lerPaloAlto(fonte) {
  const doc = lerXml(fonte);
  const raiz = filho(doc, 'config');
  if (!raiz) throw new Error(tr('arquivo sem o elemento <config>', 'file without a <config> element', 'archivo sin el elemento <config>'));
  const linhas = fonte.split(/\r?\n/);
  const disp = entradas(filho(raiz, 'devices'))[0];
  const sistema = caminho(disp, 'deviceconfig', 'system');
  const vsys = entradas(filho(disp, 'vsys'))[0];
  const shared = filho(raiz, 'shared');
  const rede = filho(disp, 'network');

  // Objetos: vsys primeiro, depois shared.
  const enderecos = new Map();
  const grupos = new Map();
  const servicos = new Map();
  const gruposServ = new Map();
  for (const lugar of [shared, vsys]) {
    for (const e of entradas(filho(lugar, 'address'))) enderecos.set(e.atributos.name, e);
    for (const e of entradas(filho(lugar, 'address-group'))) grupos.set(e.atributos.name, e);
    for (const e of entradas(filho(lugar, 'service'))) servicos.set(e.atributos.name, e);
    for (const e of entradas(filho(lugar, 'service-group'))) gruposServ.set(e.atributos.name, e);
  }

  function resolverEnd(nomes, vistos = new Set()) {
    const r = { faixas: [], incerto: false, qualquer: false };
    for (const n of nomes) {
      if (n === 'any') { r.qualquer = true; continue; }
      if (vistos.has(n)) continue;
      vistos.add(n);
      const e = enderecos.get(n);
      if (e) {
        const v = texto(e, 'ip-netmask') || texto(e, 'ip-range');
        const f = v ? lerFaixa(v) : null;
        if (f) r.faixas.push(f);
        else r.incerto = true;
        continue;
      }
      const g = grupos.get(n);
      if (g) {
        const est = filho(g, 'static');
        if (!est) { r.incerto = true; continue; }
        const sub = resolverEnd(membros(est), vistos);
        r.faixas.push(...sub.faixas);
        r.incerto ||= sub.incerto;
        r.qualquer ||= sub.qualquer;
        continue;
      }
      const f = lerFaixa(n);
      if (f) r.faixas.push(f);
      else r.incerto = true;
    }
    if (r.qualquer) r.faixas = [];
    return r;
  }

  function resolverServ(nomes, vistos = new Set()) {
    const r = { lista: [], incerto: false, qualquer: false, padraoApp: false };
    for (const n of nomes) {
      if (n === 'any') { r.qualquer = true; continue; }
      if (n === 'application-default') { r.padraoApp = true; continue; }
      if (PREDEFINIDOS[n]) { r.lista.push(...PREDEFINIDOS[n]); continue; }
      if (vistos.has(n)) continue;
      vistos.add(n);
      const s = servicos.get(n);
      if (s) {
        const proto = filho(s, 'protocol');
        const tcp = filho(proto, 'tcp');
        const udp = filho(proto, 'udp');
        const no = tcp ?? udp;
        const portas = no ? lerPortas(texto(no, 'port')) : null;
        if (no && portas) r.lista.push({ protocolo: tcp ? 'tcp' : 'udp', portas });
        else r.incerto = true;
        continue;
      }
      const g = gruposServ.get(n);
      if (g) {
        const sub = resolverServ(membros(filho(g, 'members')), vistos);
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

  // Perfis de gerência.
  const perfis = new Map();
  for (const p of entradas(caminho(rede, 'profiles', 'interface-management-profile'))) {
    const ligados = Object.keys(GERENCIA_PA).filter((k) => texto(p, k) === 'yes');
    const permitidos = filhos(filho(p, 'permitted-ip'), 'entry').map((e) => lerFaixa(e.atributos.name)).filter(Boolean);
    perfis.set(p.atributos.name, { nome: p.atributos.name, ligados, permitidos, linha: p.linha });
  }

  // Zonas e interfaces.
  const zonaDaIface = new Map();
  const zonas = new Map();
  for (const z of entradas(filho(vsys, 'zone'))) {
    const nome = z.atributos.name;
    const rede3 = caminho(z, 'network', 'layer3') ?? caminho(z, 'network', 'layer2') ?? caminho(z, 'network', 'virtual-wire');
    const ifs = membros(rede3);
    zonas.set(nome, { nome, ifs, linha: z.linha });
    for (const i of ifs) zonaDaIface.set(i, nome);
  }
  const interfaces = [];
  const coletar = (no, nome) => {
    const l3 = filho(no, 'layer3') ?? no;
    const ips = entradas(filho(l3, 'ip')).map((e) => e.atributos.name);
    const enderecosIf = ips.map((ip) => (lerFaixa(ip) ? ip : texto(enderecos.get(ip), 'ip-netmask'))).filter(Boolean);
    const dhcp = !!filho(l3, 'dhcp-client');
    const perfil = texto(l3, 'interface-management-profile');
    interfaces.push({ nome, zona: zonaDaIface.get(nome) ?? '', descricao: texto(no, 'comment'), enderecos: enderecosIf, dhcp, perfil, linha: no.linha, linhaPerfil: filho(l3, 'interface-management-profile')?.linha ?? no.linha, papel: 'lan' });
    for (const sub of entradas(caminho(l3, 'units'))) coletar(sub, sub.atributos.name);
  };
  for (const tipo of ['ethernet', 'aggregate-ethernet']) {
    for (const e of entradas(caminho(rede, 'interface', tipo))) coletar(e, e.atributos.name);
  }
  for (const e of entradas(caminho(rede, 'interface', 'loopback', 'units'))) coletar(e, e.atributos.name);
  for (const e of entradas(caminho(rede, 'interface', 'vlan', 'units'))) coletar(e, e.atributos.name);
  const rotaPadrao = entradas(caminho(rede, 'virtual-router')).flatMap((vr) => entradas(caminho(vr, 'routing-table', 'ip', 'static-route'))).find((r) => texto(r, 'destination') === '0.0.0.0/0');
  const proximo = rotaPadrao ? ipParaNumero(texto(filho(rotaPadrao, 'nexthop'), 'ip-address')) : null;
  const zonaWan = (z) => /^(untrust|outside|internet|wan|external|externa)/i.test(z);
  for (const it of interfaces) {
    const fs = it.enderecos.map(lerFaixa).filter(Boolean);
    const publico = it.enderecos.some((e) => !ehPrivado(ipParaNumero(e.split('/')[0]) ?? 0));
    if (it.dhcp || publico || zonaWan(it.zona) || (proximo !== null && fs.some((f) => faixaContem(f, proximo)))) it.papel = 'wan';
  }
  const zonasWan = new Set([...zonas.keys()].filter((z) => zonaWan(z) || interfaces.some((i) => i.zona === z && i.papel === 'wan')));

  // Regras de segurança.
  const regras = entradas(caminho(vsys, 'rulebase', 'security', 'rules')).map((e, indice) => {
    const de = membros(filho(e, 'from'));
    const para = membros(filho(e, 'to'));
    const origem = resolverEnd(membros(filho(e, 'source')));
    const destino = resolverEnd(membros(filho(e, 'destination')));
    const serv = resolverServ(membros(filho(e, 'service')));
    const apps = membros(filho(e, 'application'));
    const usuarios = membros(filho(e, 'source-user'));
    const acao = texto(e, 'action') || 'allow';
    const extras = [];
    if (apps.length && !apps.includes('any')) extras.push(`app=${apps.join(',')}`);
    if (usuarios.length && !usuarios.includes('any')) extras.push(`user=${usuarios.join(',')}`);
    if (serv.padraoApp && apps.length && !apps.includes('any')) extras.push('application-default');
    if (origem.incerto || destino.incerto || serv.incerto) extras.push('ilegivel');
    const ehAnyZona = (l) => l.includes('any');
    const nomeS = membros(filho(e, 'service'));
    return {
      indice,
      linha: e.linha,
      id: e.atributos.name,
      contexto: `${de.join(',')} → ${para.join(',')}`,
      descricao: texto(e, 'description'),
      acao: acao === 'allow' ? 'aceitar' : /deny|drop|reset/.test(acao) ? 'bloquear' : 'outra',
      acaoOriginal: acao,
      ativa: texto(e, 'disabled') !== 'yes',
      log: texto(e, 'log-end') !== 'no',
      origem: origem.faixas,
      origemNegada: texto(e, 'negate-source') === 'yes',
      destino: destino.faixas,
      destinoNegado: texto(e, 'negate-destination') === 'yes',
      servicos: serv.lista,
      condicoes: extras.join(' '),
      daInternet: ehAnyZona(de) || de.some((z) => zonasWan.has(z)),
      paraInternet: !ehAnyZona(para) && para.every((z) => zonasWan.has(z)),
      de,
      para,
      perfil: !!filho(e, 'profile-setting') && !!(caminho(e, 'profile-setting', 'group')?.filhos.length || caminho(e, 'profile-setting', 'profiles')?.filhos.length),
      textoEntrada: de.join(', '),
      textoOrigem: membros(filho(e, 'source')).map((x) => (x === 'any' ? qualquer() : x)).join(', '),
      textoDestino: membros(filho(e, 'destination')).map((x) => (x === 'any' ? qualquer() : x)).join(', '),
      textoServico: [...nomeS.map((x) => (x === 'any' ? qualquer() : x)), ...(apps.includes('any') ? [] : apps)].join(', '),
    };
  });

  // NAT de destino.
  const natBruto = entradas(caminho(vsys, 'rulebase', 'nat', 'rules')).filter((e) => filho(e, 'destination-translation') || filho(e, 'dynamic-destination-translation')).map((e) => {
    const dt = filho(e, 'destination-translation') ?? filho(e, 'dynamic-destination-translation');
    const nomeServ = texto(e, 'service') || 'any';
    const serv = resolverServ([nomeServ]);
    const internoNome = texto(dt, 'translated-address');
    const interno = resolverEnd([internoNome]);
    const destino = resolverEnd(membros(filho(e, 'destination')));
    const origem = resolverEnd(membros(filho(e, 'source')));
    return {
      linha: e.linha,
      nome: e.atributos.name,
      ativa: texto(e, 'disabled') !== 'yes',
      de: membros(filho(e, 'from')),
      destino: destino.faixas,
      servicos: serv.lista,
      todas: serv.qualquer,
      origemRestrita: !origem.qualquer,
      origem: origem.faixas,
      interno: interno.faixas[0] ?? null,
      internoNome,
      portaInterna: texto(dt, 'translated-port'),
    };
  });

  const versao = raiz.atributos['detail-version'] || raiz.atributos.version || '';
  const gp = caminho(vsys, 'global-protect');
  const equipamento = {
    fabricante: 'Palo Alto',
    nome: texto(sistema, 'hostname'),
    versao,
    modelo: 'PAN-OS',
  };
  const modelo = {
    fabricante: 'paloalto',
    equipamento,
    linhas,
    fimDaLinha: mapaDeFins(doc),
    interfaces,
    pontosDeEntrada: [...zonas.keys()],
    regras,
    nat: [],
    publicaPorRegra: true,
    bruto: { raiz, disp, sistema, vsys, shared, rede, perfis, zonas, zonasWan, natBruto, gp, caminho: (...n) => caminho(raiz, ...n) },
  };
  modelo.simular = (pacote) => simular(modelo, pacote);

  // Redirecionamentos publicados e se alguma regra de segurança deixa passar.
  modelo.nat = natBruto.filter((n) => n.ativa).map((n) => {
    const daInternet = n.de.includes('any') || n.de.some((z) => zonasWan.has(z));
    const ipPublico = n.destino[0]?.de ?? null;
    const amostra = n.servicos[0];
    const porta = amostra?.portas?.[0]?.de ?? 3389;
    const zona = n.de.find((z) => zonasWan.has(z)) ?? n.de[0];
    const r = ipPublico !== null ? simular(modelo, { origem: n.origemRestrita && n.origem[0] ? n.origem[0].de : IP_INTERNET, destino: ipPublico, protocolo: amostra?.protocolo ?? 'tcp', porta, entrada: zona }) : null;
    return {
      linha: n.linha,
      ativa: true,
      descricao: n.nome,
      protocolo: amostra?.protocolo ?? 'tcp',
      portas: n.todas ? null : n.servicos.flatMap((s) => s.portas ?? []),
      destinoInterno: n.interno ? numeroParaIp(n.interno.de) : n.internoNome,
      destinoPublico: ipPublico !== null ? numeroParaIp(ipPublico) : '',
      portaInterna: n.portaInterna || (amostra?.portas?.[0] ? String(amostra.portas[0].de) : ''),
      origemRestrita: n.origemRestrita,
      daInternet,
      liberado: r ? r.decisao === 'passa' : null,
    };
  });
  return modelo;
}

function zonaDoIp(modelo, ip) {
  for (const it of modelo.interfaces) if (it.enderecos.some((e) => { const f = lerFaixa(e); return f && faixaContem(f, ip); })) return it.zona;
  return [...modelo.bruto.zonasWan][0] ?? null;
}

export function simular(modelo, pacote) {
  const passos = [];
  let incerto = false;
  const b = modelo.bruto;
  let destinoReal = pacote.destino;
  let p = pacote;
  let destinoPre = pacote.destino;

  // NAT de destino (o pacote para um IP publicado, ou para o IP da interface).
  const ipsDaZona = modelo.interfaces.filter((i) => i.zona === pacote.entrada).flatMap((i) => i.enderecos.map((e) => ipParaNumero(e.split('/')[0])));
  const nat = b.natBruto.find((n) => {
    if (!n.ativa || !n.interno) return false;
    if (!n.de.includes('any') && !n.de.includes(pacote.entrada)) return false;
    const alvo = pacote.destino === 'equipamento' ? ipsDaZona : [pacote.destino];
    if (n.destino.length && !alvo.some((ip) => ip !== null && casaFaixas(n.destino, ip))) return false;
    return n.todas || casaServico(n.servicos, pacote);
  });
  if (nat) {
    destinoPre = pacote.destino === 'equipamento' ? (nat.destino[0]?.de ?? ipsDaZona[0]) : pacote.destino;
    destinoReal = nat.interno.de;
    if (nat.portaInterna) p = { ...pacote, porta: Number(nat.portaInterna) || pacote.porta };
    passos.push(`${lin(nat.linha)}: NAT ${nat.nome} ${tr('leva para', 'maps to', 'lleva a')} ${numeroParaIp(destinoReal)}${nat.portaInterna ? `:${nat.portaInterna}` : ''}`);
  } else if (pacote.destino === 'equipamento') {
    return simularLocal(modelo, pacote);
  }

  const zonaPara = zonaDoIp(modelo, destinoReal);
  for (const r of modelo.regras) {
    if (!r.ativa) continue;
    if (!r.de.includes('any') && !r.de.includes(pacote.entrada)) continue;
    if (!r.para.includes('any') && zonaPara && !r.para.includes(zonaPara)) continue;
    if (!casaFaixas(r.origem, pacote.origem, r.origemNegada)) continue;
    if (!casaFaixas(r.destino, destinoPre, r.destinoNegado)) continue;
    if (!casaServico(r.servicos, pacote)) continue;
    if (r.condicoes) incerto = true;
    passos.push(`${lin(r.linha)}: ${tr('regra', 'rule', 'regla')} "${r.id}", ${r.acaoOriginal}`);
    return { decisao: r.acao === 'aceitar' ? 'passa' : 'bloqueia', regra: r, padrao: false, incerto, passos, cadeia: 'encaminhado' };
  }
  const mesma = zonaPara === pacote.entrada;
  passos.push(mesma
    ? tr('nenhuma regra casou: tráfego dentro da mesma zona passa por padrão (intrazone-default)', 'no rule matched: traffic within the same zone is allowed by default (intrazone-default)', 'ninguna regla coincidió: el tráfico dentro de la misma zona pasa por defecto (intrazone-default)')
    : tr('nenhuma regra casou: tráfego entre zonas é negado por padrão (interzone-default)', 'no rule matched: traffic between zones is denied by default (interzone-default)', 'ninguna regla coincidió: el tráfico entre zonas se deniega por defecto (interzone-default)'));
  return { decisao: mesma ? 'passa' : 'bloqueia', regra: null, padrao: true, incerto, passos, cadeia: 'encaminhado' };
}

// Pacote para o próprio firewall: perfil de gerência da interface e GlobalProtect.
function simularLocal(modelo, pacote) {
  const passos = [];
  const b = modelo.bruto;
  const ifs = modelo.interfaces.filter((i) => i.zona === pacote.entrada);
  for (const it of ifs) {
    const perfil = b.perfis.get(it.perfil);
    if (!perfil) continue;
    for (const s of perfil.ligados) {
      const g = GERENCIA_PA[s];
      if (g.protocolo !== pacote.protocolo || (g.protocolo !== 'icmp' && g.porta !== pacote.porta)) continue;
      if (perfil.permitidos.length && !casaFaixas(perfil.permitidos, pacote.origem)) continue;
      passos.push(`${lin(it.linhaPerfil)}: ${tr(`a interface ${it.nome} usa o perfil de gerência`, `interface ${it.nome} uses management profile`, `la interfaz ${it.nome} usa el perfil de gestión`)} "${perfil.nome}" (${s})`);
      return { decisao: 'passa', regra: { linha: it.linhaPerfil, id: perfil.nome }, padrao: false, incerto: false, passos, cadeia: 'local', servico: s, interface: it };
    }
  }
  const gp = b.gp;
  const portal = entradas(filho(gp, 'global-protect-portal'))[0];
  const gw = entradas(filho(gp, 'global-protect-gateway'))[0];
  const ifGp = (no) => texto(caminho(no, 'portal-config', 'local-address'), 'interface') || texto(filho(no, 'local-address'), 'interface');
  for (const no of [portal, gw].filter(Boolean)) {
    if (pacote.protocolo === 'tcp' && pacote.porta === 443 && ifs.some((i) => i.nome === ifGp(no))) {
      passos.push(`${lin(no.linha)}: GlobalProtect ${no.atributos.name} ${tr('escuta na porta 443', 'listens on port 443', 'escucha en el puerto 443')}`);
      return { decisao: 'passa', regra: { linha: no.linha, id: 'GlobalProtect' }, padrao: false, incerto: false, passos, cadeia: 'local', servico: 'globalprotect' };
    }
  }
  passos.push(tr(`nenhuma interface da zona ${pacote.entrada} aceita esse serviço de gerência`, `no interface in zone ${pacote.entrada} allows this management service`, `ninguna interfaz de la zona ${pacote.entrada} acepta este servicio de gestión`));
  return { decisao: 'bloqueia', regra: null, padrao: true, incerto: false, passos, cadeia: 'local' };
}
