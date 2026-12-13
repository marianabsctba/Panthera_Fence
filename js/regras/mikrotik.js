// Verificações do RouterOS (MikroTik).

import { achado, linhaDe } from '../achado.js';
import { IP_INTERNET, lerFaixa, faixaContem, ipParaNumero, ehPrivado } from '../rede.js';
import { comparar, dentro } from '../versao.js';
import { tr } from '../i18n.js';

// Serviços de gerência e o padrão de fábrica (ligado, a menos que o arquivo diga o contrário).
const SERVICOS = {
  telnet: { porta: 23, sev: 'critica', nome: 'Telnet', claro: true },
  ftp: { porta: 21, sev: 'critica', nome: 'FTP', claro: true },
  www: { porta: 80, sev: 'alta', nome: ['WebFig sem TLS', 'WebFig without TLS', 'WebFig sin TLS'], claro: true },
  ssh: { porta: 22, sev: 'alta', nome: 'SSH' },
  'www-ssl': { porta: 443, sev: 'alta', nome: ['WebFig com TLS', 'WebFig with TLS', 'WebFig con TLS'], desligadoPadrao: true },
  api: { porta: 8728, sev: 'alta', nome: 'API', claro: true },
  winbox: { porta: 8291, sev: 'critica', nome: 'Winbox' },
  'api-ssl': { porta: 8729, sev: 'alta', nome: ['API com TLS', 'API over TLS', 'API con TLS'] },
};
const nomeDe = (s) => (Array.isArray(s.nome) ? tr(...s.nome) : s.nome);

function bloqueioWan(b) {
  const lista = b.listaWan ?? 'WAN';
  const criar = b.listaWan ? '' : `/interface list add name=WAN\n/interface list member add list=WAN interface=${[...b.ondeWan][0]}\n`;
  return `${criar}/ip firewall filter
add chain=input action=accept connection-state=established,related,untracked comment="${tr('respostas de conexões do roteador', 'replies to router connections', 'respuestas de conexiones del router')}"
add chain=input action=drop connection-state=invalid
add chain=input action=accept protocol=icmp
add chain=input action=drop in-interface-list=${lista} comment="${tr('nada entra no roteador pela internet', 'nothing reaches the router from the internet', 'nada entra al router desde internet')}"
# ${tr('as regras acima precisam ficar no fim da cadeia input; mova com:', 'the rules above must be at the end of the input chain; move them with:', 'las reglas de arriba deben quedar al final de la cadena input; muévelas con:')}
# /ip firewall filter move [find comment="${tr('nada entra no roteador pela internet', 'nothing reaches the router from the internet', 'nada entra al router desde internet')}"] destination=999`;
}

// O pacote vindo da internet chega no próprio roteador?
function chegaNoRoteador(modelo, protocolo, porta) {
  for (const wan of modelo.bruto.ondeWan) {
    const r = modelo.simular({ origem: IP_INTERNET, destino: 'equipamento', protocolo, porta, entrada: wan });
    if (r.decisao === 'passa' && r.cadeia === 'input') return { ...r, wan };
  }
  return null;
}

function evidenciaExposicao(modelo, r, linhaExtra) {
  return [linhaExtra ? linhaDe(modelo, linhaExtra) : null, r.regra ? linhaDe(modelo, r.regra.linha) : null];
}

function textoPorque(r, base) {
  const como = r.regra
    ? tr(`A regra da linha ${r.regra.linha} aceita esse acesso.`, `The rule on line ${r.regra.linha} accepts this access.`, `La regla de la línea ${r.regra.linha} acepta este acceso.`)
    : tr('Nenhuma regra da cadeia input bloqueia, e o RouterOS aceita o que não for bloqueado.', 'No rule in the input chain blocks it, and RouterOS accepts whatever is not blocked.', 'Ninguna regla de la cadena input lo bloquea, y RouterOS acepta lo que no se bloquea.');
  const incerto = r.incerto ? tr(' Algumas condições dependem do estado do roteador em execução: confirme com um teste de fora.', ' Some conditions depend on the running state of the router: confirm with a test from outside.', ' Algunas condiciones dependen del estado del router en ejecución: confírmalo con una prueba desde afuera.') : '';
  return `${base} ${como}${incerto}`;
}

export function verificarMikrotik(modelo) {
  const b = modelo.bruto;
  const saida = [];
  const add = (a) => saida.push(achado(a));
  const WAN = b.listaWan ?? 'WAN';
  const LAN = b.listaLan ?? 'LAN';

  if (modelo.wanPresumida) {
    add({
      id: 'MT-WAN-PRESUMIDA', severidade: 'info',
      titulo: tr('Não encontrei qual interface é a internet', 'Could not find which interface is the internet', 'No encontré qué interfaz es internet'),
      porque: tr('O arquivo não tem lista WAN, cliente DHCP, PPPoE nem endereço público. Considerei ether1 como a saída para a internet, como no padrão de fábrica.', 'The file has no WAN list, DHCP client, PPPoE or public address. I treated ether1 as the internet uplink, as in the factory default.', 'El archivo no tiene lista WAN, cliente DHCP, PPPoE ni dirección pública. Tomé ether1 como la salida a internet, como en el valor de fábrica.'),
      correcao: `/interface list add name=WAN\n/interface list member add list=WAN interface=<${tr('interface da operadora', 'ISP interface', 'interfaz del proveedor')}>`,
    });
  }

  // Serviços de gerência.
  for (const [nome, s] of Object.entries(SERVICOS)) {
    const aj = b.ajuste('ip service', nome);
    const p = aj?.props ?? {};
    const desligado = p.disabled ? p.disabled === 'yes' : !!s.desligadoPadrao;
    if (desligado) continue;
    const porta = Number(p.port) || s.porta;
    const enderecos = (p.address ?? '').split(',').filter(Boolean).map(lerFaixa).filter(Boolean);
    const restrito = enderecos.length && !enderecos.some((f) => faixaContem(f, IP_INTERNET));
    const r = restrito ? null : chegaNoRoteador(modelo, 'tcp', porta);
    const n = nomeDe(s);
    if (r) {
      const extraWinbox = nome === 'winbox' ? tr(' e já teve falha que entregava as senhas sem login (CVE-2018-14847)', ' and once had a flaw that handed out passwords without login (CVE-2018-14847)', ' y ya tuvo una falla que entregaba las contraseñas sin login (CVE-2018-14847)') : '';
      const extraClaro = s.claro ? tr(', e a senha trafega sem cifra', ', and the password travels unencrypted', ', y la contraseña viaja sin cifrar') : '';
      add({
        id: `MT-SERVICO-EXPOSTO-${nome.toUpperCase()}`, severidade: s.sev,
        titulo: tr(`${n} do roteador aberto para a internet (porta ${porta})`, `Router ${n} open to the internet (port ${porta})`, `${n} del router abierto a internet (puerto ${porta})`),
        porque: textoPorque(r, tr(
          `Qualquer pessoa na internet consegue tentar entrar no ${n}, que é usado por robôs de força bruta o tempo todo${extraWinbox}${extraClaro}.`,
          `Anyone on the internet can try to log in to ${n}, which brute force bots hit all the time${extraWinbox}${extraClaro}.`,
          `Cualquiera en internet puede intentar entrar al ${n}, que los robots de fuerza bruta atacan todo el tiempo${extraWinbox}${extraClaro}.`)),
        evidencia: evidenciaExposicao(modelo, r, aj?.linha),
        correcao: `/ip service set ${nome} address=<${tr('rede de gerência, ex. 192.168.88.0/24', 'management network, e.g. 192.168.88.0/24', 'red de gestión, ej. 192.168.88.0/24')}>${s.claro ? `\n/ip service set ${nome} disabled=yes` : ''}\n${bloqueioWan(b)}`,
      });
    } else if (s.claro) {
      add({
        id: `MT-SERVICO-SEM-CIFRA-${nome.toUpperCase()}`, severidade: 'baixa',
        titulo: tr(`${n} ligado, com senha sem cifra`, `${n} enabled, with unencrypted password`, `${n} activo, con contraseña sin cifrar`),
        porque: tr(`Não está aberto para a internet, mas quem estiver na rede interna pode capturar a senha de quem usa o ${n}.`, `It is not open to the internet, but anyone on the internal network can capture the password of whoever uses ${n}.`, `No está abierto a internet, pero quien esté en la red interna puede capturar la contraseña de quien usa ${n}.`),
        evidencia: [aj ? linhaDe(modelo, aj.linha) : null],
        correcao: `/ip service set ${nome} disabled=yes`,
      });
    }
  }

  // Porta qualquer: o roteador tem bloqueio final na entrada?
  const qualquer = chegaNoRoteador(modelo, 'tcp', 51413);
  if (qualquer) {
    add({
      id: 'MT-ENTRADA-SEM-BLOQUEIO', severidade: 'critica',
      titulo: tr('O roteador aceita conexão da internet em qualquer porta', 'The router accepts connections from the internet on any port', 'El router acepta conexiones de internet en cualquier puerto'),
      porque: textoPorque(qualquer, tr('A cadeia input não termina com um bloqueio para o que vem da internet. Qualquer serviço que for ligado no futuro já nasce exposto.', 'The input chain does not end with a drop for internet traffic. Any service turned on in the future is exposed from day one.', 'La cadena input no termina con un bloqueo para lo que viene de internet. Cualquier servicio que se active en el futuro ya nace expuesto.')),
      evidencia: [qualquer.regra ? linhaDe(modelo, qualquer.regra.linha) : null],
      correcao: bloqueioWan(b),
    });
  }

  // Encaminhamento da internet para a rede interna.
  const lan = modelo.interfaces.find((i) => i.papel === 'lan' && i.enderecos.some((e) => ehPrivado(ipParaNumero(e.split('/')[0]) ?? 0)));
  if (lan) {
    const f = lerFaixa(lan.enderecos[0]);
    const alvo = f.de + Math.min(10, f.ate - f.de - 1);
    const wan = [...b.ondeWan][0];
    const r = modelo.simular({ origem: IP_INTERNET, destino: alvo, protocolo: 'tcp', porta: 445, entrada: wan });
    if (r.decisao === 'passa') {
      const pela = r.regra
        ? tr(`pela regra da linha ${r.regra.linha}`, `through the rule on line ${r.regra.linha}`, `por la regla de la línea ${r.regra.linha}`)
        : tr('porque nada o bloqueia', 'because nothing blocks it', 'porque nada lo bloquea');
      add({
        id: 'MT-ENCAMINHAMENTO-ABERTO', severidade: 'alta',
        titulo: tr('A cadeia forward deixa a internet abrir conexão com a rede interna', 'The forward chain lets the internet open connections to the internal network', 'La cadena forward deja que internet abra conexiones con la red interna'),
        porque: tr(
          `Um pacote novo vindo de ${wan} para ${lan.nome} passa ${pela}. Hoje o NAT esconde a rede, mas vizinhos da operadora, IPv6 e redirecionamentos mal feitos chegam direto nas máquinas.`,
          `A new packet from ${wan} to ${lan.nome} goes through ${pela}. NAT hides the network today, but ISP neighbors, IPv6 and sloppy port forwards reach the machines directly.`,
          `Un paquete nuevo de ${wan} hacia ${lan.nome} pasa ${pela}. Hoy el NAT esconde la red, pero vecinos del proveedor, IPv6 y redirecciones mal hechas llegan directo a las máquinas.`),
        evidencia: [r.regra ? linhaDe(modelo, r.regra.linha) : null],
        correcao: `/ip firewall filter
add chain=forward action=accept connection-state=established,related,untracked
add chain=forward action=drop connection-state=invalid
add chain=forward action=drop in-interface-list=${WAN} connection-nat-state=!dstnat comment="${tr('só entra da internet o que foi redirecionado', 'only port-forwarded traffic enters from the internet', 'de internet solo entra lo redirigido')}"`,
      });
    }
  }

  // DNS aberto.
  const dns = b.ajuste('ip dns');
  if (dns?.props['allow-remote-requests'] === 'yes') {
    const r = chegaNoRoteador(modelo, 'udp', 53);
    if (r) {
      add({
        id: 'MT-DNS-ABERTO', severidade: 'critica',
        titulo: tr('DNS do roteador responde para a internet inteira', 'Router DNS answers the whole internet', 'El DNS del router responde a todo internet'),
        porque: textoPorque(r, tr('Resolvedor DNS aberto é usado como canhão em ataques de negação de serviço por amplificação: o seu link vira arma contra terceiros e fica lento.', 'An open DNS resolver is used as a cannon in amplification denial of service attacks: your link becomes a weapon against others and gets slow.', 'Un resolvedor DNS abierto se usa como cañón en ataques de denegación de servicio por amplificación: tu enlace se vuelve arma contra terceros y se pone lento.')),
        evidencia: evidenciaExposicao(modelo, r, dns.linha),
        correcao: `/ip firewall filter add chain=input in-interface-list=${WAN} protocol=udp dst-port=53 action=drop comment="${tr('DNS só para a rede interna', 'DNS for the internal network only', 'DNS solo para la red interna')}"\n/ip firewall filter add chain=input in-interface-list=${WAN} protocol=tcp dst-port=53 action=drop\n# ${tr('ou, se ninguém usa o roteador como DNS:', 'or, if nobody uses the router as DNS:', 'o, si nadie usa el router como DNS:')} /ip dns set allow-remote-requests=no`,
      });
    }
  }

  // SNMP.
  const snmp = b.ajuste('snmp');
  if (snmp?.props.enabled === 'yes') {
    const com = b.secao('snmp community');
    const nomes = com.map((c) => c.props.name).filter(Boolean);
    const publica = !nomes.length || nomes.includes('public');
    const r = chegaNoRoteador(modelo, 'udp', 161);
    if (r) {
      add({
        id: 'MT-SNMP-EXPOSTO', severidade: 'alta',
        titulo: tr('SNMP aberto para a internet', 'SNMP open to the internet', 'SNMP abierto a internet'),
        porque: textoPorque(r, tr(
          `O SNMP entrega rotas, interfaces e nomes para quem souber a comunidade${publica ? ', e aqui ela continua "public"' : ''}.`,
          `SNMP hands out routes, interfaces and names to whoever knows the community${publica ? ', and here it is still "public"' : ''}.`,
          `El SNMP entrega rutas, interfaces y nombres a quien sepa la comunidad${publica ? ', y aquí sigue siendo "public"' : ''}.`)),
        evidencia: evidenciaExposicao(modelo, r, snmp.linha),
        correcao: `/snmp community set [find] addresses=<${tr('servidor de monitoramento', 'monitoring server', 'servidor de monitoreo')}>/32\n/ip firewall filter add chain=input in-interface-list=${WAN} protocol=udp dst-port=161 action=drop`,
      });
    } else if (publica) {
      add({
        id: 'MT-SNMP-PUBLIC', severidade: 'media',
        titulo: tr('SNMP com a comunidade padrão "public"', 'SNMP with the default "public" community', 'SNMP con la comunidad por defecto "public"'),
        porque: tr('Qualquer máquina da rede interna lê a configuração de rede do roteador.', 'Any machine on the internal network can read the router network configuration.', 'Cualquier máquina de la red interna lee la configuración de red del router.'),
        evidencia: [linhaDe(modelo, snmp.linha), com[0] ? linhaDe(modelo, com[0].linha) : null],
        correcao: `/snmp community set [find default=yes] name=<${tr('nome difícil', 'hard to guess name', 'nombre difícil')}> addresses=<${tr('servidor de monitoramento', 'monitoring server', 'servidor de monitoreo')}>/32\n# ${tr('melhor ainda: SNMPv3 com', 'even better: SNMPv3 with', 'mejor aún: SNMPv3 con')} authentication-protocol=SHA1 encryption-protocol=AES`,
      });
    }
  }

  // Proxy e SOCKS: abuso clássico de roteador MikroTik.
  for (const [secao, porta0, nome, id] of [['ip socks', 1080, 'SOCKS', 'MT-SOCKS'], ['ip proxy', 8080, tr('proxy web', 'web proxy', 'proxy web'), 'MT-PROXY']]) {
    const aj = b.ajuste(secao);
    if (aj?.props.enabled !== 'yes') continue;
    const porta = Number(aj.props.port) || porta0;
    const r = chegaNoRoteador(modelo, 'tcp', porta);
    add({
      id, severidade: r ? 'critica' : 'media',
      titulo: r
        ? tr(`${nome} do roteador aberto para a internet`, `Router ${nome} open to the internet`, `${nome} del router abierto a internet`)
        : tr(`${nome} ligado no roteador`, `${nome} enabled on the router`, `${nome} activo en el router`),
      porque: r
        ? textoPorque(r, tr(
          `Roteadores com ${nome} aberto viram ponte para criminosos esconderem a origem de ataques e fraudes, e o IP que aparece é o seu. Isso também é sinal clássico de roteador já invadido.`,
          `Routers with an open ${nome} become a bridge for criminals to hide the origin of attacks and fraud, and the IP that shows up is yours. It is also a classic sign of a router that was already compromised.`,
          `Los routers con ${nome} abierto se vuelven puente para que criminales oculten el origen de ataques y fraudes, y la IP que aparece es la tuya. También es una señal clásica de router ya invadido.`))
        : tr(
          `Ligar ${nome} no roteador é raro. Se ninguém ligou de propósito, trate como sinal de invasão: troque as senhas e atualize.`,
          `Turning on ${nome} on the router is rare. If nobody did it on purpose, treat it as a sign of compromise: change the passwords and update.`,
          `Activar ${nome} en el router es raro. Si nadie lo hizo a propósito, trátalo como señal de intrusión: cambia las contraseñas y actualiza.`),
      evidencia: [linhaDe(modelo, aj.linha), r?.regra ? linhaDe(modelo, r.regra.linha) : null],
      correcao: `/${secao} set enabled=no`,
    });
  }

  // Servidor de teste de banda.
  const bt = b.ajuste('tool bandwidth-server');
  if (bt?.props.enabled !== 'no') {
    const r = chegaNoRoteador(modelo, 'tcp', 2000);
    add({
      id: 'MT-TESTE-DE-BANDA', severidade: r ? 'media' : 'baixa',
      titulo: r
        ? tr('Servidor de teste de banda aberto para a internet', 'Bandwidth test server open to the internet', 'Servidor de prueba de ancho de banda abierto a internet')
        : tr('Servidor de teste de banda ligado', 'Bandwidth test server enabled', 'Servidor de prueba de ancho de banda activo'),
      porque: r
        ? tr('Pela internet, alguém pode usar o teste para encher o seu link ou tentar senhas na porta 2000.', 'From the internet, someone can use the test to flood your link or try passwords on port 2000.', 'Desde internet, alguien puede usar la prueba para llenar tu enlace o probar contraseñas en el puerto 2000.')
        : tr('Vem ligado de fábrica e quase nunca é usado.', 'It is on by default and almost never used.', 'Viene activo de fábrica y casi nunca se usa.'),
      evidencia: [bt ? linhaDe(modelo, bt.linha) : null],
      correcao: '/tool bandwidth-server set enabled=no',
    });
  }

  // UPnP.
  const upnp = b.ajuste('ip upnp');
  if (upnp?.props.enabled === 'yes') {
    add({
      id: 'MT-UPNP', severidade: 'media',
      titulo: tr('UPnP ligado', 'UPnP enabled', 'UPnP activo'),
      porque: tr('Com UPnP, qualquer programa da rede interna, inclusive um vírus, abre porta para a internet sem ninguém aprovar.', 'With UPnP, any program on the internal network, malware included, opens ports to the internet without anyone approving.', 'Con UPnP, cualquier programa de la red interna, incluso un virus, abre puertos a internet sin que nadie lo apruebe.'),
      evidencia: [linhaDe(modelo, upnp.linha)],
      correcao: '/ip upnp set enabled=no',
    });
  }

  // Acesso por MAC e descoberta de vizinhos.
  for (const [secao, id, nome] of [['tool mac-server', 'MT-MAC-TELNET', tr('Telnet por MAC', 'MAC Telnet', 'Telnet por MAC')], ['tool mac-server mac-winbox', 'MT-MAC-WINBOX', tr('Winbox por MAC', 'MAC Winbox', 'Winbox por MAC')]]) {
    const aj = b.ajuste(secao);
    const lista = aj?.props['allowed-interface-list'];
    if (aj?.props.disabled === 'yes' || (lista && lista !== 'all')) continue;
    add({
      id, severidade: 'media',
      titulo: tr(`${nome} liberado em todas as interfaces`, `${nome} allowed on every interface`, `${nome} permitido en todas las interfaces`),
      porque: tr(`Quem está no mesmo segmento da interface da operadora consegue abrir o ${nome} do roteador sem passar pelo firewall de IP.`, `Anyone on the same segment as the ISP interface can open the router ${nome} without going through the IP firewall.`, `Quien esté en el mismo segmento de la interfaz del proveedor puede abrir el ${nome} del router sin pasar por el firewall de IP.`),
      evidencia: [aj ? linhaDe(modelo, aj.linha) : null],
      correcao: `/${secao} set allowed-interface-list=${LAN}`,
    });
  }
  const viz = b.ajuste('ip neighbor discovery-settings');
  const listaViz = viz?.props['discover-interface-list'];
  if (!listaViz || listaViz === 'all') {
    add({
      id: 'MT-DESCOBERTA', severidade: 'baixa',
      titulo: tr('Roteador se anuncia em todas as interfaces', 'Router announces itself on every interface', 'El router se anuncia en todas las interfaces'),
      porque: tr('A descoberta de vizinhos conta modelo, versão e endereço do roteador para quem estiver do lado da operadora.', 'Neighbor discovery tells model, version and address of the router to whoever is on the ISP side.', 'El descubrimiento de vecinos cuenta modelo, versión y dirección del router a quien esté del lado del proveedor.'),
      evidencia: [viz ? linhaDe(modelo, viz.linha) : null],
      correcao: `/ip neighbor discovery-settings set discover-interface-list=${LAN}`,
    });
  }

  const romon = b.ajuste('tool romon');
  if (romon?.props.enabled === 'yes') {
    add({
      id: 'MT-ROMON', severidade: 'baixa',
      titulo: tr('RoMON ligado', 'RoMON enabled', 'RoMON activo'),
      porque: tr('O RoMON dá acesso de gerência por camada 2 entre roteadores, por fora do firewall de IP.', 'RoMON gives layer 2 management access between routers, outside the IP firewall.', 'RoMON da acceso de gestión por capa 2 entre routers, por fuera del firewall de IP.'),
      evidencia: [linhaDe(modelo, romon.linha)],
      correcao: '/tool romon set enabled=no',
    });
  }

  const ssh = b.ajuste('ip ssh');
  if (ssh?.props['strong-crypto'] !== 'yes') {
    add({
      id: 'MT-SSH-CRIPTO', severidade: 'baixa',
      titulo: tr('SSH aceita criptografia fraca', 'SSH accepts weak cryptography', 'SSH acepta criptografía débil'),
      porque: tr('Sem strong-crypto, o SSH ainda negocia algoritmos antigos (SHA-1, chaves curtas).', 'Without strong-crypto, SSH still negotiates old algorithms (SHA-1, short keys).', 'Sin strong-crypto, SSH todavía negocia algoritmos viejos (SHA-1, claves cortas).'),
      evidencia: [ssh ? linhaDe(modelo, ssh.linha) : null],
      correcao: '/ip ssh set strong-crypto=yes',
    });
  }

  // VPNs.
  const pptp = b.ajuste('interface pptp-server server');
  if (pptp?.props.enabled === 'yes') {
    add({
      id: 'MT-PPTP', severidade: 'alta',
      titulo: tr('Servidor PPTP ligado', 'PPTP server enabled', 'Servidor PPTP activo'),
      porque: tr('O PPTP usa MS-CHAPv2, quebrado há mais de dez anos: quem captura o login recupera a senha.', 'PPTP uses MS-CHAPv2, broken for over ten years: whoever captures the login recovers the password.', 'PPTP usa MS-CHAPv2, roto hace más de diez años: quien captura el login recupera la contraseña.'),
      evidencia: [linhaDe(modelo, pptp.linha)],
      correcao: `/interface pptp-server server set enabled=no\n# ${tr('migre para WireGuard:', 'move to WireGuard:', 'migra a WireGuard:')} /interface wireguard add name=wg-acesso listen-port=13231`,
    });
  }
  const l2tp = b.ajuste('interface l2tp-server server');
  if (l2tp?.props.enabled === 'yes' && !['yes', 'required'].includes(l2tp.props['use-ipsec'])) {
    add({
      id: 'MT-L2TP-SEM-IPSEC', severidade: 'media',
      titulo: tr('L2TP sem IPsec', 'L2TP without IPsec', 'L2TP sin IPsec'),
      porque: tr('L2TP sozinho não cifra nada: login e tráfego da VPN passam em claro.', 'L2TP alone encrypts nothing: VPN login and traffic go in the clear.', 'L2TP solo no cifra nada: el login y el tráfico de la VPN pasan en claro.'),
      evidencia: [linhaDe(modelo, l2tp.linha)],
      correcao: `/interface l2tp-server server set use-ipsec=required ipsec-secret=<${tr('segredo longo', 'long secret', 'secreto largo')}>`,
    });
  }
  const fracos = /(^|,)(des|3des|md5|null|modp768|modp1024)(,|$)/;
  for (const sec of ['ip ipsec proposal', 'ip ipsec profile']) {
    for (const c of b.secao(sec)) {
      const campos = ['enc-algorithms', 'auth-algorithms', 'pfs-group', 'enc-algorithm', 'hash-algorithm', 'dh-group'].filter((k) => fracos.test(c.props[k] ?? ''));
      if (!campos.length) continue;
      const lista = campos.map((k) => `${k}=${c.props[k]}`).join(', ');
      add({
        id: 'MT-IPSEC-FRACO', severidade: 'media',
        titulo: tr('IPsec com algoritmo fraco', 'IPsec with weak algorithm', 'IPsec con algoritmo débil'),
        porque: tr(
          `${lista}: DES, 3DES, MD5 e grupos DH de 768 e 1024 bits já não protegem contra quem grava o tráfego hoje para quebrar depois.`,
          `${lista}: DES, 3DES, MD5 and 768 or 1024 bit DH groups no longer protect against someone recording traffic today to break it later.`,
          `${lista}: DES, 3DES, MD5 y grupos DH de 768 y 1024 bits ya no protegen contra quien graba el tráfico hoy para romperlo después.`),
        evidencia: [linhaDe(modelo, c.linha)],
        correcao: `/${sec} set ${c.alvo || '[find default=yes]'} ${sec.endsWith('proposal') ? 'enc-algorithms=aes-256-gcm auth-algorithms=sha256 pfs-group=modp2048' : 'enc-algorithm=aes-256 hash-algorithm=sha256 dh-group=ecp256,modp2048'}`,
      });
    }
  }
  for (const c of b.secao('ip ipsec peer')) {
    if (c.props['exchange-mode'] === 'aggressive') {
      add({
        id: 'MT-IPSEC-AGRESSIVO', severidade: 'media',
        titulo: tr('IPsec em modo agressivo', 'IPsec in aggressive mode', 'IPsec en modo agresivo'),
        porque: tr('No modo agressivo, quem só escuta a negociação consegue tentar adivinhar a chave compartilhada fora da rede.', 'In aggressive mode, someone who just listens to the negotiation can try to guess the shared key offline.', 'En modo agresivo, quien solo escucha la negociación puede intentar adivinar la clave compartida fuera de línea.'),
        evidencia: [linhaDe(modelo, c.linha)],
        correcao: `/ip ipsec peer set [find name=${c.props.name ?? '<peer>'}] exchange-mode=ike2`,
      });
    }
  }

  // Wi-Fi (pacote wireless antigo e wifi novo).
  const wifiAberto = (linha, cmd) => add({
    id: 'MT-WIFI-ABERTO', severidade: 'alta',
    titulo: tr('Wi-Fi sem senha', 'Wi-Fi without password', 'Wi-Fi sin contraseña'),
    porque: tr('A rede sem fio aceita qualquer pessoa ao alcance do sinal, já dentro da rede interna.', 'The wireless network accepts anyone in range, straight into the internal network.', 'La red inalámbrica acepta a cualquiera al alcance de la señal, ya dentro de la red interna.'),
    evidencia: [linhaDe(modelo, linha)], correcao: cmd,
  });
  const wifiWpa1 = (linha, cmd) => add({
    id: 'MT-WIFI-WPA1', severidade: 'media',
    titulo: tr('Wi-Fi só com WPA', 'Wi-Fi with WPA only', 'Wi-Fi solo con WPA'),
    porque: tr('WPA (TKIP) tem falhas conhecidas; use WPA2 ou WPA3.', 'WPA (TKIP) has known flaws; use WPA2 or WPA3.', 'WPA (TKIP) tiene fallas conocidas; usa WPA2 o WPA3.'),
    evidencia: [linhaDe(modelo, linha)], correcao: cmd,
  });
  const senhaLonga = tr('senha longa', 'long password', 'contraseña larga');
  const perfis = new Map();
  for (const c of b.secao('interface wireless security-profiles')) {
    const nome = c.props.name ?? (/default/.test(c.alvo) ? 'default' : c.alvo);
    perfis.set(nome, { ...(perfis.get(nome) ?? {}), ...c.props, linha: c.linha });
  }
  for (const w of b.secao('interface wireless')) {
    if (w.props.disabled === 'yes') continue;
    const perfil = perfis.get(w.props['security-profile'] ?? 'default') ?? { mode: 'none' };
    const modo = perfil.mode ?? 'none';
    const tipos = perfil['authentication-types'] ?? '';
    if (modo === 'none') wifiAberto(w.linha, `/interface wireless security-profiles set [find default=yes] mode=dynamic-keys authentication-types=wpa2-psk wpa2-pre-shared-key=<${senhaLonga}>`);
    else if (/static-keys/.test(modo)) {
      add({ id: 'MT-WIFI-WEP', severidade: 'alta', titulo: tr('Wi-Fi com WEP', 'Wi-Fi with WEP', 'Wi-Fi con WEP'), porque: tr('WEP se quebra em minutos.', 'WEP breaks in minutes.', 'WEP se rompe en minutos.'), evidencia: [linhaDe(modelo, perfil.linha)], correcao: '/interface wireless security-profiles set [find] mode=dynamic-keys authentication-types=wpa2-psk' });
    } else if (/(^|,)wpa-psk/.test(tipos) && !/wpa2/.test(tipos)) wifiWpa1(perfil.linha, '/interface wireless security-profiles set [find] authentication-types=wpa2-psk');
  }
  for (const w of b.secao('interface wifi')) {
    if (w.props.disabled === 'yes') continue;
    const tipos = w.props['security.authentication-types'];
    if (!tipos && !w.props.security && !w.props.configuration) wifiAberto(w.linha, `/interface wifi set ${w.alvo || '[find]'} security.authentication-types=wpa2-psk,wpa3-psk security.passphrase=<${senhaLonga}>`);
    else if (tipos && /(^|,)wpa-psk/.test(tipos) && !/wpa2|wpa3/.test(tipos)) wifiWpa1(w.linha, `/interface wifi set ${w.alvo || '[find]'} security.authentication-types=wpa2-psk,wpa3-psk`);
  }

  // Versão com falha explorada.
  const v = modelo.equipamento.versao;
  if (v) {
    if (comparar(v, '6.40.8') < 0 || dentro(v, [['6.41', '6.42']])) {
      add({
        id: 'MT-CVE-2018-14847', severidade: 'critica',
        titulo: tr(`RouterOS ${v} com a falha do Winbox que entrega as senhas`, `RouterOS ${v} with the Winbox flaw that hands out passwords`, `RouterOS ${v} con la falla de Winbox que entrega las contraseñas`),
        porque: tr('A CVE-2018-14847 deixa ler o arquivo de usuários pelo Winbox sem login. Foi usada em massa para montar botnets com roteadores MikroTik.', 'CVE-2018-14847 lets anyone read the user file through Winbox without login. It was used at scale to build botnets out of MikroTik routers.', 'La CVE-2018-14847 permite leer el archivo de usuarios por Winbox sin login. Se usó en masa para armar botnets con routers MikroTik.'),
        referencias: ['CVE-2018-14847'],
        correcao: `/system package update check-for-updates\n/system package update install\n# ${tr('depois da atualização, troque todas as senhas: elas podem já ter vazado', 'after updating, change every password: they may have leaked already', 'después de actualizar, cambia todas las contraseñas: pueden haberse filtrado ya')}`,
      });
    }
    if (comparar(v, '7') < 0 && (comparar(v, '6.48.7') < 0 || dentro(v, [['6.49', '6.49.6']]))) {
      add({
        id: 'MT-CVE-2023-30799', severidade: 'alta',
        titulo: tr(`RouterOS ${v} com escalada de admin para super-admin`, `RouterOS ${v} with admin to super-admin escalation`, `RouterOS ${v} con escalada de admin a super-admin`),
        porque: tr('A CVE-2023-30799 transforma qualquer conta de administrador em controle total do sistema operacional do roteador.', 'CVE-2023-30799 turns any administrator account into full control of the router operating system.', 'La CVE-2023-30799 convierte cualquier cuenta de administrador en control total del sistema operativo del router.'),
        referencias: ['CVE-2023-30799'],
        correcao: `/system package update install\n# ${tr('vá para 6.49.7 ou mais nova, ou para o RouterOS 7', 'go to 6.49.7 or newer, or to RouterOS 7', 'pasa a 6.49.7 o más nueva, o a RouterOS 7')}`,
      });
    }
  }

  // Registro e hora.
  const remoto = b.adicionados('system logging action').some((a) => a.props.target === 'remote' && a.props.remote);
  if (!remoto) {
    add({
      id: 'MT-SEM-LOG-REMOTO', severidade: 'baixa',
      titulo: tr('Logs só ficam no roteador', 'Logs stay only on the router', 'Los logs solo quedan en el router'),
      porque: tr('Se o roteador for invadido ou reiniciado, o registro do que aconteceu some junto.', 'If the router is compromised or rebooted, the record of what happened goes with it.', 'Si el router es invadido o reiniciado, el registro de lo que pasó desaparece con él.'),
      correcao: `/system logging action add name=remoto target=remote remote=<${tr('IP do syslog', 'syslog IP', 'IP del syslog')}>\n/system logging add action=remoto topics=info,warning,error,critical,account,firewall`,
    });
  }
  const ntp = b.ajuste('system ntp client');
  if (ntp?.props.enabled !== 'yes' && !b.adicionados('system ntp client servers').length) {
    add({
      id: 'MT-SEM-NTP', severidade: 'baixa',
      titulo: tr('Relógio sem sincronização', 'Clock not synchronized', 'Reloj sin sincronización'),
      porque: tr('Sem hora certa, os logs não batem com os de outros equipamentos numa investigação.', 'Without the right time, logs do not line up with other devices during an investigation.', 'Sin la hora correcta, los logs no coinciden con los de otros equipos en una investigación.'),
      correcao: '/system ntp client set enabled=yes\n/system ntp client servers add address=pool.ntp.org',
    });
  }

  // Segredos no arquivo e usuários.
  const comSegredo = modelo.linhas.map((l, i) => ({ l, i })).filter(({ l }) => /(password|pre-shared-key|passphrase|secret|ipsec-secret)=/.test(l));
  if (comSegredo.length) {
    add({
      id: 'MT-SEGREDOS-NO-ARQUIVO', severidade: 'info',
      titulo: tr(`O arquivo tem ${comSegredo.length} senha(s) em texto`, `The file has ${comSegredo.length} plain text password(s)`, `El archivo tiene ${comSegredo.length} contraseña(s) en texto`),
      porque: tr('A exportação foi feita com show-sensitive. Aqui elas aparecem mascaradas, mas não mande esse arquivo para ninguém.', 'The export was made with show-sensitive. They are masked here, but do not send this file to anyone.', 'La exportación se hizo con show-sensitive. Aquí aparecen enmascaradas, pero no mandes este archivo a nadie.'),
      evidencia: comSegredo.slice(0, 3).map(({ i }) => linhaDe(modelo, i + 1)),
      correcao: `# ${tr('para compartilhar, exporte sem senhas:', 'to share, export without passwords:', 'para compartir, exporta sin contraseñas:')}\n/export file=config`,
    });
  }
  add({
    id: 'MT-USUARIOS', severidade: 'info',
    titulo: tr('Confira os usuários à parte', 'Check the users separately', 'Revisa los usuarios aparte'),
    porque: tr('O /export não traz usuários. Veja se o usuário admin de fábrica foi renomeado ou removido, se todos têm senha forte e se cada um está no grupo certo.', '/export does not include users. Check whether the factory admin user was renamed or removed, whether everyone has a strong password and whether each one is in the right group.', '/export no trae usuarios. Revisa si el usuario admin de fábrica fue renombrado o eliminado, si todos tienen contraseña fuerte y si cada uno está en el grupo correcto.'),
    correcao: `/user print detail\n/user add name=<${tr('seu-nome', 'your-name', 'tu-nombre')}> group=full password=<${senhaLonga}>\n/user disable admin`,
  });

  return saida;
}
