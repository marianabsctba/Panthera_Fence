// Leitor do Entities.xml da exportação de configuração do Sophos Firewall (SFOS).

import { lerXml, filho, filhos, texto, buscar, mapaDeFins } from '../xml.js';
import { lerFaixa, lerPortas, faixaContem, ipParaNumero, QUALQUER } from '../rede.js';
import { casaFaixas, casaServico } from '../simulador.js';
import { tr, lin, qualquer } from '../i18n.js';

export function pareceSophos(t) {
  const inicio = t.slice(0, 3000);
  return /<Configuration\b/.test(inicio) && (/APIVersion/.test(inicio) || /<FirewallRule\b/.test(t));
}

// Itens de uma lista (<Zones><Zone>A</Zone>...) ou vazio, que significa "qualquer".
const itens = (no, lista) => {
  const l = filho(no, lista);
  return l ? l.filhos.map((f) => f.texto.trim()).filter(Boolean) : [];
};
const ehQualquer = (lista) => !lista.length || lista.some((x) => /^any$/i.test(x));

// Serviços que o SFOS já traz (cobrem arquivos sem a definição).
const SERVICOS_PADRAO = {
  HTTP: [['tcp', 80]], HTTPS: [['tcp', 443]], SSH: [['tcp', 22]], TELNET: [['tcp', 23]], FTP: [['tcp', 21]],
  DNS: [['tcp', 53], ['udp', 53]], RDP: [['tcp', 3389]], SMB: [['tcp', 445]], SNMP: [['udp', 161]], SMTP: [['tcp', 25]],
  NTP: [['udp', 123]], MYSQL: [['tcp', 3306]], MSSQL: [['tcp', 1433]], VNC: [['tcp', 5900]], PING: [['icmp', 0]],
};

// Serviço de acesso ao equipamento -> porta.
export const ACESSO_EQUIPAMENTO = {
  HTTPS: { nome: ['administração web', 'web administration', 'administración web'], liberado: 'liberada', protocolo: 'tcp', porta: 4444, sev: 'alta' },
  SSH: { nome: ['SSH', 'SSH', 'SSH'], protocolo: 'tcp', porta: 22, sev: 'alta' },
  UserPortal: { nome: ['portal do usuário', 'user portal', 'portal del usuario'], protocolo: 'tcp', porta: 443, sev: 'alta' },
  SSLVPN: { nome: ['VPN SSL', 'SSL VPN', 'VPN SSL'], liberado: 'liberada', protocolo: 'tcp', porta: 8443, sev: 'media' },
  DNS: { nome: ['DNS', 'DNS', 'DNS'], protocolo: 'udp', porta: 53, sev: 'alta' },
  SNMP: { nome: ['SNMP', 'SNMP', 'SNMP'], protocolo: 'udp', porta: 161, sev: 'alta' },
  WebProxy: { nome: ['proxy web', 'web proxy', 'proxy web'], protocolo: 'tcp', porta: 3128, sev: 'critica' },
  SMTPRelay: { nome: ['relay de e-mail', 'mail relay', 'relay de correo'], protocolo: 'tcp', porta: 25, sev: 'alta' },
  Ping: { nome: ['ping', 'ping', 'ping'], protocolo: 'icmp', porta: 0, sev: 'info' },
};

export function lerSophos(fonte) {
  const doc = lerXml(fonte);
  const raiz = filho(doc, 'Configuration');
  if (!raiz) throw new Error(tr('arquivo sem o elemento <Configuration>', 'file without a <Configuration> element', 'archivo sin el elemento <Configuration>'));
  const linhas = fonte.split(/\r?\n/);
  const todos = (nome) => buscar(raiz, nome);

  const admin = todos('AdminSettings')[0] ?? null;
  const equipamento = {
    fabricante: 'Sophos Firewall',
    nome: texto(buscar(admin, 'HostName')[0] ?? null) || '',
    versao: '',
    modelo: raiz.atributos.APIVersion ? `API ${raiz.atributos.APIVersion}` : '',
  };
  const portaAdmin = Number(texto(buscar(admin, 'HTTPSport')[0] ?? null)) || 4444;
  const portaPortal = Number(texto(buscar(admin, 'UserPortalHTTPSPort')[0] ?? null)) || 443;

  // Zonas e o que cada uma pode acessar no equipamento.
  const zonas = new Map();
  for (const z of todos('Zone').filter((n) => filho(n, 'Name'))) {
    const acesso = filho(z, 'ApplianceAccess');
    const servicos = new Set();
    for (const grupo of acesso?.filhos ?? []) for (const s of grupo.filhos) if (s.texto.trim() || s.filhos.length === 0) servicos.add(s.nome);
    zonas.set(texto(z, 'Name'), { nome: texto(z, 'Name'), tipo: texto(z, 'Type') || texto(z, 'Name'), acesso: servicos, linha: z.linha, linhaAcesso: acesso?.linha ?? z.linha });
  }
  for (const padrao of ['LAN', 'WAN', 'DMZ', 'VPN', 'WiFi']) if (!zonas.has(padrao)) zonas.set(padrao, { nome: padrao, tipo: padrao, acesso: new Set(), linha: 0, padrao: true });

  // Interfaces físicas, com zona e endereço.
  const interfaces = todos('Interface').filter((i) => filho(i, 'NetworkZone')).map((i) => {
    const ip = texto(i, 'IPAddress');
    const mascara = texto(i, 'Netmask');
    const zona = texto(i, 'NetworkZone');
    return {
      nome: texto(i, 'Name'),
      zona,
      enderecos: ipParaNumero(ip) !== null ? [`${ip}/${mascara || '255.255.255.255'}`] : [],
      papel: (zonas.get(zona)?.tipo ?? zona).toUpperCase() === 'WAN' ? 'wan' : 'lan',
      linha: i.linha,
    };
  });

  // Hosts e grupos.
  const hosts = new Map();
  for (const h of todos('IPHost')) {
    const tipo = texto(h, 'HostType');
    let faixas = [];
    if (tipo === 'IP') faixas = [lerFaixa(texto(h, 'IPAddress'))];
    else if (tipo === 'Network') faixas = [lerFaixa(`${texto(h, 'IPAddress')} ${texto(h, 'Subnet')}`)];
    else if (tipo === 'IPRange') faixas = [lerFaixa(`${texto(h, 'StartIPAddress')}-${texto(h, 'EndIPAddress')}`)];
    else if (tipo === 'IPList') faixas = texto(h, 'ListOfIPAddresses').split(/[\s,]+/).map(lerFaixa);
    hosts.set(texto(h, 'Name'), faixas.filter(Boolean));
  }
  for (const it of interfaces) if (it.enderecos[0]) hosts.set(`#${it.nome}`, [lerFaixa(it.enderecos[0].split('/')[0])]);
  const gruposHost = new Map();
  for (const g of todos('IPHostGroup')) gruposHost.set(texto(g, 'Name'), itens(g, 'HostList'));
  function resolverRedes(nomes, visitados = new Set()) {
    if (ehQualquer(nomes)) return { faixas: [QUALQUER], incerto: false };
    const saida = { faixas: [], incerto: false };
    for (const n of nomes) {
      if (visitados.has(n)) continue;
      visitados.add(n);
      if (gruposHost.has(n)) {
        const r = resolverRedes(gruposHost.get(n), visitados);
        saida.faixas.push(...r.faixas);
        saida.incerto ||= r.incerto;
      } else if (hosts.has(n)) saida.faixas.push(...hosts.get(n));
      else {
        const f = lerFaixa(n);
        if (f) saida.faixas.push(f);
        else saida.incerto = true;
      }
    }
    return saida;
  }

  // Serviços.
  const servicos = new Map(Object.entries(SERVICOS_PADRAO).map(([k, v]) => [k, v.map(([protocolo, p]) => ({ protocolo, portas: protocolo === 'icmp' ? null : [{ de: p, ate: p }] }))]));
  for (const s of todos('Services').filter((n) => filho(n, 'Name') && filho(n, 'Type'))) {
    const lista = [];
    const tipo = texto(s, 'Type');
    for (const d of buscar(s, 'ServiceDetail')) {
      if (tipo === 'TCPorUDP') {
        const portas = lerPortas(texto(d, 'DestinationPort'));
        lista.push({ protocolo: texto(d, 'Protocol').toLowerCase() || 'tcp', portas });
      } else if (tipo === 'ICMP' || tipo === 'ICMPv6') lista.push({ protocolo: 'icmp', portas: null });
      else lista.push({ protocolo: texto(d, 'ProtocolName') || 'qualquer', portas: null });
    }
    servicos.set(texto(s, 'Name'), lista);
  }
  const gruposServico = new Map();
  for (const g of todos('ServiceGroup')) gruposServico.set(texto(g, 'Name'), itens(g, 'ServiceList'));
  function resolverServicos(nomes, visitados = new Set()) {
    if (ehQualquer(nomes)) return { lista: [{ protocolo: 'qualquer', portas: null }], incerto: false };
    const lista = [];
    let incerto = false;
    for (const n of nomes) {
      if (visitados.has(n)) continue;
      visitados.add(n);
      if (gruposServico.has(n)) {
        const r = resolverServicos(gruposServico.get(n), visitados);
        lista.push(...r.lista);
        incerto ||= r.incerto;
      } else if (servicos.has(n)) lista.push(...servicos.get(n));
      else incerto = true;
    }
    return { lista, incerto };
  }

  const zonaWan = (lista) => ehQualquer(lista) || lista.some((z) => (zonas.get(z)?.tipo ?? z).toUpperCase() === 'WAN');

  const regras = todos('FirewallRule').map((no, indice) => {
    const pol = filho(no, 'NetworkPolicy') ?? filho(no, 'UserPolicy') ?? no;
    const deUsuario = !!filho(no, 'UserPolicy');
    const zOrigem = itens(pol, 'SourceZones');
    const zDestino = itens(pol, 'DestinationZones');
    const nOrigem = itens(pol, 'SourceNetworks');
    const nDestino = itens(pol, 'DestinationNetworks');
    const sv = itens(pol, 'Services');
    const origem = resolverRedes(nOrigem);
    const destino = resolverRedes(nDestino);
    const serv = resolverServicos(sv);
    const extras = [];
    const agenda = texto(pol, 'Schedule');
    if (agenda && !/all the time/i.test(agenda)) extras.push(`agenda=${agenda}`);
    if (deUsuario) extras.push('usuarios');
    if (texto(no, 'IPFamily') === 'IPv6') extras.push('ipv6');
    if (origem.incerto || destino.incerto || serv.incerto) extras.push('ilegivel');
    const acao = texto(pol, 'Action') || 'Drop';
    const protecao = ['IntrusionPrevention', 'WebFilter', 'ApplicationControl'].some((k) => texto(pol, k) && texto(pol, k) !== 'None') || texto(pol, 'ScanVirus') === 'Enable';
    return {
      indice,
      linha: no.linha,
      id: texto(no, 'Name'),
      contexto: `${ehQualquer(zOrigem) ? 'Any' : zOrigem.join(',')} → ${ehQualquer(zDestino) ? 'Any' : zDestino.join(',')}`,
      descricao: texto(no, 'Description'),
      acao: /accept/i.test(acao) ? 'aceitar' : 'bloquear',
      ativa: texto(no, 'Status') !== 'Disable',
      log: texto(pol, 'LogTraffic') === 'Enable',
      origem: origem.faixas,
      origemNegada: false,
      destino: destino.faixas,
      destinoNegado: false,
      servicos: serv.lista,
      condicoes: extras.join(' '),
      daInternet: zonaWan(zOrigem),
      paraInternet: !ehQualquer(zDestino) && zonaWan(zDestino),
      zonasOrigem: zOrigem,
      zonasDestino: zDestino,
      protecao,
      ipv6: texto(no, 'IPFamily') === 'IPv6',
      textoEntrada: ehQualquer(zOrigem) ? tr('qualquer zona', 'any zone', 'cualquier zona') : zOrigem.join(', '),
      textoOrigem: ehQualquer(nOrigem) ? qualquer() : nOrigem.join(', '),
      textoDestino: ehQualquer(nDestino) ? qualquer() : nDestino.join(', '),
      textoServico: ehQualquer(sv) ? qualquer() : sv.join(', '),
    };
  });

  const nat = todos('NATRule').map((no) => {
    const destinoTraduzido = texto(no, 'TranslatedDestination');
    const sv = itens(no, 'OriginalServices');
    const serv = resolverServicos(sv);
    const alvo = resolverRedes(destinoTraduzido && destinoTraduzido !== 'Original' ? [destinoTraduzido] : []);
    const origem = itens(no, 'OriginalSourceNetworks');
    return {
      linha: no.linha,
      ativa: texto(no, 'Status') !== 'Disable',
      descricao: texto(no, 'Name'),
      protocolo: serv.lista[0]?.protocolo ?? 'tcp',
      servicos: serv.lista,
      portas: serv.lista.flatMap((s) => s.portas ?? []),
      destinoInterno: destinoTraduzido,
      alvoFaixa: destinoTraduzido && destinoTraduzido !== 'Original' ? alvo.faixas[0] ?? null : null,
      portaInterna: texto(no, 'TranslatedService'),
      origemRestrita: !ehQualquer(origem),
      daInternet: destinoTraduzido && destinoTraduzido !== 'Original' && !/MASQ/i.test(texto(no, 'TranslatedSource')),
    };
  });
  // Só redirecionamento de entrada conta.
  const natEntrada = nat.filter((n) => n.daInternet && n.alvoFaixa);

  const modelo = {
    fabricante: 'sophos',
    equipamento,
    linhas,
    fimDaLinha: mapaDeFins(doc),
    interfaces,
    pontosDeEntrada: [...zonas.keys()],
    regras,
    nat: natEntrada,
    bruto: { raiz, todos, zonas, admin, portaAdmin, portaPortal },
  };
  modelo.simular = (pacote) => simular(modelo, pacote);
  return modelo;
}

function zonaPorIp(modelo, ip) {
  for (const it of modelo.interfaces) {
    for (const e of it.enderecos) {
      const f = lerFaixa(e);
      if (f && faixaContem(f, ip)) return it.zona;
    }
  }
  return 'WAN';
}

export function portaDoAcesso(modelo, servico) {
  if (servico === 'HTTPS') return modelo.bruto.portaAdmin;
  if (servico === 'UserPortal') return modelo.bruto.portaPortal;
  return ACESSO_EQUIPAMENTO[servico]?.porta;
}

export function simular(modelo, pacote) {
  const passos = [];
  let incerto = false;
  let destinoIp = pacote.destino;
  let viaNat = false;
  if (pacote.destino === 'equipamento') {
    const n = modelo.nat.find((x) => x.ativa && casaServico(x.servicos, pacote));
    if (n) {
      passos.push(`${lin(n.linha)}: NAT ${n.descricao} ${tr('leva para', 'maps to', 'lleva a')} ${n.destinoInterno}`);
      destinoIp = n.alvoFaixa.de;
      viaNat = true;
    } else {
      const zona = modelo.bruto.zonas.get(pacote.entrada);
      for (const s of zona?.acesso ?? []) {
        const info = ACESSO_EQUIPAMENTO[s];
        if (!info) continue;
        const porta = portaDoAcesso(modelo, s);
        if (info.protocolo === pacote.protocolo && (info.protocolo === 'icmp' || porta === pacote.porta)) {
          passos.push(`${lin(zona.linhaAcesso)}: ${tr(`a zona ${zona.nome} tem acesso a`, `zone ${zona.nome} has access to`, `la zona ${zona.nome} tiene acceso a`)} ${tr(...info.nome)}`);
          return { decisao: 'passa', regra: { linha: zona.linhaAcesso, id: `acesso ${s}` }, padrao: false, incerto: false, passos, cadeia: 'local', servico: s };
        }
      }
      passos.push(tr(`a zona ${pacote.entrada} não tem acesso a esse serviço do equipamento`, `zone ${pacote.entrada} has no access to this device service`, `la zona ${pacote.entrada} no tiene acceso a este servicio del equipo`));
      return { decisao: 'bloqueia', regra: null, padrao: true, incerto: false, passos, cadeia: 'local' };
    }
  }
  const zonaDestino = zonaPorIp(modelo, destinoIp);
  for (const r of modelo.regras) {
    if (!r.ativa || r.ipv6) continue;
    if (!ehQualquer(r.zonasOrigem) && !r.zonasOrigem.includes(pacote.entrada)) continue;
    if (!ehQualquer(r.zonasDestino) && !r.zonasDestino.includes(zonaDestino)) continue;
    if (!casaFaixas(r.origem, pacote.origem)) continue;
    // Em regra de DNAT o destino pode ser o IP público ou o interno: não dá para saber só pelo arquivo.
    if (!viaNat && !casaFaixas(r.destino, destinoIp)) continue;
    if (viaNat && !r.destino.some((f) => f === QUALQUER)) incerto = true;
    if (!casaServico(r.servicos, pacote)) continue;
    if (r.condicoes.includes('usuarios')) {
      incerto = true;
      continue;
    }
    if (r.condicoes) incerto = true;
    passos.push(`${lin(r.linha)}: ${tr('regra', 'rule', 'regla')} "${r.id}" ${r.acao === 'aceitar' ? tr('aceita', 'accepts', 'acepta') : tr('bloqueia', 'drops', 'bloquea')}`);
    return { decisao: r.acao === 'aceitar' ? 'passa' : 'bloqueia', regra: r, padrao: false, incerto, passos, cadeia: 'encaminhado' };
  }
  passos.push(tr('nenhuma regra casou: o Sophos descarta por padrão', 'no rule matched: Sophos drops by default', 'ninguna regla coincidió: Sophos descarta por defecto'));
  return { decisao: 'bloqueia', regra: null, padrao: true, incerto, passos, cadeia: 'encaminhado' };
}
