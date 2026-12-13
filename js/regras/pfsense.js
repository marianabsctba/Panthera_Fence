// Verificações do pfSense e do OPNsense.

import { achado, linhaDe } from '../achado.js';
import { IP_INTERNET } from '../rede.js';
import { filho, filhos, texto, existe, caminho, buscar } from '../xml.js';
import { tr } from '../i18n.js';

export function verificarPfsense(modelo) {
  const b = modelo.bruto;
  const opn = b.opn;
  const raiz = b.raiz;
  const sis = b.sistema;
  const nome = modelo.equipamento.fabricante;
  const saida = [];
  const add = (a) => saida.push(achado(a));
  const wans = modelo.interfaces.filter((i) => i.papel === 'wan');
  const chega = (protocolo, porta) => {
    for (const w of wans) {
      const r = modelo.simular({ origem: IP_INTERNET, destino: 'equipamento', protocolo, porta, entrada: w.nome });
      if (r.decisao === 'passa' && r.cadeia === 'local') return { ...r, wan: w };
    }
    return null;
  };
  const evRegra = (r) => (r?.regra?.linha ? linhaDe(modelo, r.regra.linha) : null);
  const telaAdmin = opn ? 'System > Settings > Administration' : 'System > Advanced > Admin Access';
  const apagueRegra = (w) => tr(`Firewall > Rules > ${w}: apague ou restrinja a origem da regra indicada.`, `Firewall > Rules > ${w}: delete the rule shown or restrict its source.`, `Firewall > Rules > ${w}: borra la regla indicada o restringe su origen.`);
  const useVpn = tr('Para administrar de fora, use a VPN (WireGuard ou OpenVPN) e entre pela LAN.', 'To manage from outside, use the VPN (WireGuard or OpenVPN) and come in through the LAN.', 'Para administrar desde afuera, usa la VPN (WireGuard u OpenVPN) y entra por la LAN.');
  const ligadoOpn = (no, campo) => texto(no, campo) === '1' || texto(no, campo) === 'enabled';

  // Administração web e SSH.
  const web = caminho(sis, 'webgui');
  const protocolo = texto(web, 'protocol') || 'https';
  const portaWeb = Number(texto(web, 'port')) || (protocolo === 'http' ? 80 : 443);
  const rWeb = chega('tcp', portaWeb);
  if (rWeb) {
    const claro = protocolo === 'http' ? tr(', e a senha trafega sem cifra', ', and the password travels unencrypted', ', y la contraseña viaja sin cifrar') : '';
    add({
      id: 'PF-GERENCIA-WAN-WEB', severidade: protocolo === 'http' ? 'critica' : 'alta',
      titulo: tr(`Tela de administração aberta na internet (${protocolo.toUpperCase()} ${portaWeb})`, `Administration page open to the internet (${protocolo.toUpperCase()} ${portaWeb})`, `Pantalla de administración abierta a internet (${protocolo.toUpperCase()} ${portaWeb})`),
      porque: tr(
        `A regra da linha ${rWeb.regra.linha} libera a porta da administração em ${rWeb.wan.descricao}. A tela de login do ${nome} vira alvo de força bruta e de qualquer falha nova${claro}.`,
        `The rule on line ${rWeb.regra.linha} opens the administration port on ${rWeb.wan.descricao}. The ${nome} login page becomes a target for brute force and for any new flaw${claro}.`,
        `La regla de la línea ${rWeb.regra.linha} abre el puerto de administración en ${rWeb.wan.descricao}. La pantalla de login de ${nome} se vuelve blanco de fuerza bruta y de cualquier falla nueva${claro}.`),
      evidencia: [evRegra(rWeb)],
      correcao: `${apagueRegra(rWeb.wan.descricao)}\n${useVpn}`,
    });
  }
  if (protocolo === 'http') {
    add({
      id: 'PF-WEBGUI-HTTP', severidade: 'media',
      titulo: tr('Administração web sem TLS', 'Web administration without TLS', 'Administración web sin TLS'),
      porque: tr('Quem escuta a rede interna pega a senha do administrador.', 'Anyone sniffing the internal network gets the administrator password.', 'Quien escucha la red interna obtiene la contraseña del administrador.'),
      evidencia: [linhaDe(modelo, web.linha)],
      correcao: `${telaAdmin}: Protocol = HTTPS`,
    });
  }
  const ssh = caminho(sis, 'ssh');
  const sshLigado = ssh && (opn ? ligadoOpn(ssh, 'enabled') : existe(ssh, 'enable'));
  if (sshLigado) {
    const portaSsh = Number(texto(ssh, 'port')) || 22;
    const r = chega('tcp', portaSsh);
    const soChave = opn ? !ligadoOpn(ssh, 'passwordauth') : ['enabled', 'both'].includes(texto(ssh, 'sshdkeyonly'));
    if (r) {
      add({
        id: 'PF-GERENCIA-WAN-SSH', severidade: soChave ? 'media' : 'alta',
        titulo: tr('SSH do firewall aberto na internet', 'Firewall SSH open to the internet', 'SSH del firewall abierto a internet'),
        porque: soChave
          ? tr(`A regra da linha ${r.regra.linha} libera a porta ${portaSsh} em ${r.wan.descricao}. Pelo menos só aceita chave.`, `The rule on line ${r.regra.linha} opens port ${portaSsh} on ${r.wan.descricao}. At least it only accepts keys.`, `La regla de la línea ${r.regra.linha} abre el puerto ${portaSsh} en ${r.wan.descricao}. Al menos solo acepta clave.`)
          : tr(`A regra da linha ${r.regra.linha} libera a porta ${portaSsh} em ${r.wan.descricao}, e o SSH aceita senha.`, `The rule on line ${r.regra.linha} opens port ${portaSsh} on ${r.wan.descricao}, and SSH accepts passwords.`, `La regla de la línea ${r.regra.linha} abre el puerto ${portaSsh} en ${r.wan.descricao}, y el SSH acepta contraseña.`),
        evidencia: [evRegra(r), linhaDe(modelo, ssh.linha)],
        correcao: apagueRegra(r.wan.descricao),
      });
    }
    if (!soChave) {
      add({
        id: 'PF-SSH-SENHA', severidade: 'baixa',
        titulo: tr('SSH aceita login por senha', 'SSH accepts password login', 'SSH acepta login con contraseña'),
        porque: tr('Chave é bem mais difícil de roubar ou adivinhar do que senha.', 'A key is much harder to steal or guess than a password.', 'Una clave es mucho más difícil de robar o adivinar que una contraseña.'),
        evidencia: [linhaDe(modelo, ssh.linha)],
        correcao: opn ? `${telaAdmin} > Secure Shell: ${tr('desmarque', 'uncheck', 'desmarca')} "Permit password login"` : `${telaAdmin} > Secure Shell: SSHd Key Only = Public Key Only`,
      });
    }
    if (opn && ligadoOpn(ssh, 'permitrootlogin')) {
      add({
        id: 'PF-SSH-ROOT', severidade: 'media',
        titulo: tr('SSH aceita login direto como root', 'SSH allows direct root login', 'SSH acepta login directo como root'),
        porque: tr('O root é o nome que todo robô tenta, e com ele não há como saber quem fez o quê.', 'root is the name every bot tries, and with it there is no way to know who did what.', 'root es el nombre que prueba todo robot, y con él no hay forma de saber quién hizo qué.'),
        evidencia: [linhaDe(modelo, ssh.linha)],
        correcao: `${telaAdmin} > Secure Shell: ${tr('desmarque', 'uncheck', 'desmarca')} "Permit root user login"`,
      });
    }
  }

  // Conta padrão.
  const padrao = opn ? 'root' : 'admin';
  const desativado = (u) => existe(u, 'disabled') && texto(u, 'disabled') !== '0';
  const admin = filhos(sis, 'user').find((u) => texto(u, 'name') === padrao && !desativado(u));
  if (admin) {
    add({
      id: 'PF-ADMIN-PADRAO', severidade: 'baixa',
      titulo: tr(`Conta "${padrao}" de fábrica ativa`, `Factory "${padrao}" account active`, `Cuenta "${padrao}" de fábrica activa`),
      porque: tr('É o primeiro nome que os robôs tentam. Crie contas nominais e use a padrão só em emergência.', 'It is the first name bots try. Create named accounts and keep the default one for emergencies only.', 'Es el primer nombre que prueban los robots. Crea cuentas nominales y usa la de fábrica solo en emergencias.'),
      evidencia: [linhaDe(modelo, admin.linha)],
      correcao: opn
        ? tr('System > Access > Users: crie seu usuário no grupo admins e use ele no dia a dia.', 'System > Access > Users: create your own user in the admins group and use it day to day.', 'System > Access > Users: crea tu usuario en el grupo admins y úsalo en el día a día.')
        : tr('System > User Manager: crie seu usuário no grupo admins, entre com ele e desative "admin".', 'System > User Manager: create your user in the admins group, log in with it and disable "admin".', 'System > User Manager: crea tu usuario en el grupo admins, entra con él y desactiva "admin".'),
    });
  }

  // Bogons e redes privadas na WAN.
  for (const w of wans) {
    if (w.bloqueiaBogons && w.bloqueiaPrivadas) continue;
    const falta = [
      !w.bloqueiaPrivadas && tr('redes privadas', 'private networks', 'redes privadas'),
      !w.bloqueiaBogons && 'bogons',
    ].filter(Boolean).join(tr(' e ', ' and ', ' y '));
    add({
      id: 'PF-WAN-BOGONS', severidade: 'baixa',
      titulo: tr(`${w.descricao} não bloqueia ${falta}`, `${w.descricao} does not block ${falta}`, `${w.descricao} no bloquea ${falta}`),
      porque: tr('Da internet não deveria chegar pacote com origem privada ou em faixa não alocada: isso é falsificação.', 'No packet from the internet should come from a private or unallocated range: that is spoofing.', 'De internet no debería llegar ningún paquete con origen privado o en rango no asignado: eso es falsificación.'),
      evidencia: [linhaDe(modelo, w.linha)],
      correcao: `Interfaces > ${w.descricao}: ${tr('marque', 'check', 'marca')} "Block private networks" ${tr('e', 'and', 'y')} "Block bogon networks".`,
    });
  }

  // DNS.
  const unbound = (opn && caminho(raiz, 'OPNsense', 'unboundplus', 'general')) || filho(raiz, 'unbound') || caminho(raiz, 'unboundplus', 'general');
  const unboundLigado = unbound && (opn ? ligadoOpn(unbound, 'enabled') || existe(unbound, 'enable') : existe(unbound, 'enable'));
  const dnsmasq = filho(raiz, 'dnsmasq');
  const soInternas = tr('só as internas', 'internal ones only', 'solo las internas');
  if (dnsmasq && (existe(dnsmasq, 'enable') && texto(dnsmasq, 'enable') !== '0')) {
    const r = chega('udp', 53);
    if (r) {
      add({
        id: 'PF-DNS-ABERTO', severidade: 'critica',
        titulo: tr('Encaminhador DNS responde para a internet', 'DNS forwarder answers the internet', 'El reenviador DNS responde a internet'),
        porque: tr(`A regra da linha ${r.regra.linha} libera a porta 53 na WAN e o encaminhador não tem lista de acesso: o seu link vira canhão de ataques de amplificação.`, `The rule on line ${r.regra.linha} opens port 53 on the WAN and the forwarder has no access list: your link becomes a cannon for amplification attacks.`, `La regla de la línea ${r.regra.linha} abre el puerto 53 en la WAN y el reenviador no tiene lista de acceso: tu enlace se vuelve cañón de ataques de amplificación.`),
        evidencia: [evRegra(r)],
        correcao: `${apagueRegra(r.wan.descricao)}\nServices > ${opn ? 'Dnsmasq DNS' : 'DNS Forwarder'}: Interfaces = ${soInternas}.`,
      });
    }
  } else if (unboundLigado) {
    const r = chega('udp', 53);
    if (r) {
      add({
        id: 'PF-DNS-EXPOSTO', severidade: 'media',
        titulo: tr('Resolvedor DNS alcançável da internet', 'DNS resolver reachable from the internet', 'Resolvedor DNS alcanzable desde internet'),
        porque: tr(`A regra da linha ${r.regra.linha} libera a porta 53 na WAN. O resolvedor recusa consultas de fora por padrão, mas não há motivo para expor o serviço.`, `The rule on line ${r.regra.linha} opens port 53 on the WAN. The resolver refuses outside queries by default, but there is no reason to expose the service.`, `La regla de la línea ${r.regra.linha} abre el puerto 53 en la WAN. El resolvedor rechaza consultas de afuera por defecto, pero no hay motivo para exponer el servicio.`),
        evidencia: [evRegra(r)],
        correcao: `${apagueRegra(r.wan.descricao)}\nServices > ${opn ? 'Unbound DNS > General' : 'DNS Resolver'}: Network Interfaces = ${soInternas}.`,
      });
    }
  }

  // SNMP.
  const snmp = (opn && caminho(raiz, 'OPNsense', 'netsnmp', 'general')) || filho(raiz, 'snmpd');
  const snmpLigado = snmp && (existe(snmp, 'enable') || ligadoOpn(snmp, 'enabled'));
  if (snmpLigado) {
    const com = texto(snmp, 'rocommunity') || texto(snmp, 'community');
    const r = chega('udp', 161);
    if (r || com === 'public') {
      add({
        id: r ? 'PF-SNMP-EXPOSTO' : 'PF-SNMP-PUBLIC', severidade: r ? 'alta' : 'media',
        titulo: r ? tr('SNMP aberto na internet', 'SNMP open to the internet', 'SNMP abierto a internet') : tr('SNMP com a comunidade "public"', 'SNMP with the "public" community', 'SNMP con la comunidad "public"'),
        porque: com === 'public'
          ? tr('O SNMP entrega rotas, interfaces e nomes, e a comunidade é a padrão.', 'SNMP hands out routes, interfaces and names, and the community is the default one.', 'El SNMP entrega rutas, interfaces y nombres, y la comunidad es la de fábrica.')
          : tr('O SNMP entrega rotas, interfaces e nomes.', 'SNMP hands out routes, interfaces and names.', 'El SNMP entrega rutas, interfaces y nombres.'),
        evidencia: [linhaDe(modelo, snmp.linha), evRegra(r)],
        correcao: tr('Services > SNMP: troque a comunidade, e em Bind Interfaces escolha só a LAN.', 'Services > SNMP: change the community, and under Bind Interfaces pick only the LAN.', 'Services > SNMP: cambia la comunidad, y en Bind Interfaces elige solo la LAN.'),
      });
    }
  }

  // IPsec.
  const ipsecTela = tr('VPN > IPsec: AES-GCM 256, SHA256 ou mais, grupo DH 14, 19 ou 20, IKEv2.', 'VPN > IPsec: AES-GCM 256, SHA256 or better, DH group 14, 19 or 20, IKEv2.', 'VPN > IPsec: AES-GCM 256, SHA256 o más, grupo DH 14, 19 o 20, IKEv2.');
  for (const f1 of filhos(filho(raiz, 'ipsec'), 'phase1')) {
    if (existe(f1, 'disabled')) continue;
    const nomeVpn = texto(f1, 'descr') || texto(f1, 'remote-gateway') || `ike ${texto(f1, 'ikeid')}`;
    const algs = buscar(f1, 'encryption-algorithm').map((n) => texto(n, 'name'));
    const hashes = buscar(f1, 'hash-algorithm').map((n) => texto(n));
    const grupos = buscar(f1, 'dhgroup').map((n) => texto(n));
    const fracos = [...algs.filter((a) => /^(des|3des|blowfish|cast128)$/.test(a)), ...hashes.filter((h) => /md5/.test(h)), ...grupos.filter((g) => ['1', '2', '5'].includes(g)).map((g) => `DH ${g}`)];
    if (fracos.length) {
      const lista = [...new Set(fracos)].join(', ');
      add({
        id: 'PF-IPSEC-FRACO', severidade: 'media',
        titulo: tr(`VPN ${nomeVpn} com algoritmo fraco`, `VPN ${nomeVpn} with weak algorithm`, `VPN ${nomeVpn} con algoritmo débil`),
        porque: tr(`${lista}: não protege contra quem grava o tráfego para quebrar depois.`, `${lista}: does not protect against someone recording traffic to break it later.`, `${lista}: no protege contra quien graba el tráfico para romperlo después.`),
        evidencia: [linhaDe(modelo, f1.linha)], correcao: ipsecTela,
      });
    }
    if (texto(f1, 'mode') === 'aggressive' && /pre_shared_key/.test(texto(f1, 'authentication_method'))) {
      add({
        id: 'PF-IPSEC-AGRESSIVO', severidade: 'media',
        titulo: tr(`VPN ${nomeVpn} em modo agressivo com chave compartilhada`, `VPN ${nomeVpn} in aggressive mode with pre-shared key`, `VPN ${nomeVpn} en modo agresivo con clave compartida`),
        porque: tr('Quem só escuta a negociação consegue testar senhas da chave fora da rede.', 'Someone who just listens to the negotiation can test key guesses offline.', 'Quien solo escucha la negociación puede probar claves fuera de línea.'),
        evidencia: [linhaDe(modelo, f1.linha)], correcao: ipsecTela,
      });
    }
  }
  for (const f2 of filhos(filho(raiz, 'ipsec'), 'phase2')) {
    const algs = buscar(f2, 'encryption-algorithm-option').map((n) => texto(n, 'name'));
    const hashes = filhos(f2, 'hash-algorithm-option').map((n) => texto(n));
    const fracos = [...new Set([...algs.filter((a) => /^(des|3des|blowfish|cast128)$/.test(a)), ...hashes.filter((h) => /md5/.test(h))])];
    const semPfs = texto(f2, 'pfsgroup') === '0';
    if (!fracos.length && !semPfs) continue;
    const partes = [
      fracos.length ? tr(`${fracos.join(', ')} na proposta`, `${fracos.join(', ')} in the proposal`, `${fracos.join(', ')} en la propuesta`) : '',
      semPfs ? tr('sem PFS, uma chave vazada abre todo o tráfego gravado', 'no PFS, one leaked key opens all recorded traffic', 'sin PFS, una clave filtrada abre todo el tráfico grabado') : '',
    ].filter(Boolean).join('; ');
    const nf2 = texto(f2, 'descr') || texto(f2, 'uniqid');
    add({
      id: 'PF-IPSEC-FASE2', severidade: 'media',
      titulo: tr(`Fase 2 da VPN ${nf2} fraca`, `Weak phase 2 on VPN ${nf2}`, `Fase 2 de la VPN ${nf2} débil`),
      porque: `${partes}.`,
      evidencia: [linhaDe(modelo, f2.linha)], correcao: ipsecTela,
    });
  }

  // OpenVPN.
  for (const s of filhos(filho(raiz, 'openvpn'), 'openvpn-server')) {
    if (existe(s, 'disable')) continue;
    const cifras = `${texto(s, 'crypto')},${texto(s, 'data_ciphers')},${texto(s, 'data_ciphers_fallback')}`;
    const fracos = [
      /BF-CBC|DES|RC2|CAST/i.test(cifras) && tr('cifra antiga (Blowfish, DES ou CAST)', 'old cipher (Blowfish, DES or CAST)', 'cifrado viejo (Blowfish, DES o CAST)'),
      /md5/i.test(texto(s, 'digest')) && 'MD5',
      !existe(s, 'tls') && tr('sem chave TLS de proteção do canal', 'no TLS key protecting the channel', 'sin clave TLS que proteja el canal'),
    ].filter(Boolean);
    if (!fracos.length) continue;
    const ns = texto(s, 'description') || texto(s, 'vpnid');
    add({
      id: 'PF-OPENVPN-FRACO', severidade: 'media',
      titulo: tr(`OpenVPN ${ns} com proteção fraca`, `OpenVPN ${ns} with weak protection`, `OpenVPN ${ns} con protección débil`),
      porque: `${fracos.join(', ')}.`,
      evidencia: [linhaDe(modelo, s.linha)],
      correcao: 'VPN > OpenVPN > Servers: Data Encryption Algorithms = AES-256-GCM, CHACHA20-POLY1305; Auth Digest = SHA256; TLS Key.',
    });
  }

  // Registro remoto.
  const remoto = opn
    ? buscar(caminho(raiz, 'OPNsense', 'Syslog'), 'destination').some((d) => texto(d, 'hostname')) || !!texto(filho(raiz, 'syslog'), 'remoteserver')
    : !!texto(filho(raiz, 'syslog'), 'remoteserver');
  if (!remoto) {
    add({
      id: 'PF-SEM-LOG-REMOTO', severidade: 'baixa',
      titulo: tr('Logs só ficam no firewall', 'Logs stay only on the firewall', 'Los logs solo quedan en el firewall'),
      porque: tr('Se o firewall for invadido ou reinstalado, o registro do que aconteceu some junto.', 'If the firewall is compromised or reinstalled, the record of what happened goes with it.', 'Si el firewall es invadido o reinstalado, el registro de lo que pasó desaparece con él.'),
      correcao: opn
        ? tr('System > Settings > Logging > Remote: adicione o seu syslog.', 'System > Settings > Logging > Remote: add your syslog.', 'System > Settings > Logging > Remote: agrega tu syslog.')
        : tr('Status > System Logs > Settings: Enable Remote Logging, com o IP do seu syslog.', 'Status > System Logs > Settings: Enable Remote Logging, with your syslog IP.', 'Status > System Logs > Settings: Enable Remote Logging, con la IP de tu syslog.'),
    });
  }
  return saida;
}
