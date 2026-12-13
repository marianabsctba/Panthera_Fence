// Verificações do FortiGate (FortiOS).

import { achado, linhaDe } from '../achado.js';
import { IP_INTERNET } from '../rede.js';
import { dentro } from '../versao.js';
import { portasDeGerencia, sslVpnLigada } from '../leitores/fortigate.js';
import { tr } from '../i18n.js';

// Títulos completos por serviço, para a concordância ficar certa em cada língua.
const GERENCIA = {
  telnet: {
    sev: 'critica',
    titulo: (i) => tr(`Telnet aberto na interface de internet ${i}`, `Telnet open on internet interface ${i}`, `Telnet abierto en la interfaz de internet ${i}`),
    porque: () => tr('senha e comandos trafegam sem cifra', 'password and commands travel unencrypted', 'contraseña y comandos viajan sin cifrar'),
  },
  http: {
    sev: 'critica',
    titulo: (i) => tr(`Administração web sem TLS aberta na interface de internet ${i}`, `Web administration without TLS open on internet interface ${i}`, `Administración web sin TLS abierta en la interfaz de internet ${i}`),
    porque: () => tr('a senha do administrador trafega sem cifra', 'the administrator password travels unencrypted', 'la contraseña del administrador viaja sin cifrar'),
  },
  https: {
    sev: 'alta',
    titulo: (i) => tr(`Administração web aberta na interface de internet ${i}`, `Web administration open on internet interface ${i}`, `Administración web abierta en la interfaz de internet ${i}`),
    porque: () => tr('a tela de login do FortiGate teve várias falhas de desvio de autenticação exploradas em massa (CVE-2022-40684, CVE-2024-55591)', 'the FortiGate login page had several authentication bypass flaws exploited at scale (CVE-2022-40684, CVE-2024-55591)', 'la pantalla de login de FortiGate tuvo varias fallas de evasión de autenticación explotadas en masa (CVE-2022-40684, CVE-2024-55591)'),
  },
  ssh: {
    sev: 'alta',
    titulo: (i) => tr(`SSH aberto na interface de internet ${i}`, `SSH open on internet interface ${i}`, `SSH abierto en la interfaz de internet ${i}`),
    porque: () => tr('robôs tentam senhas de administrador o tempo todo', 'bots try administrator passwords all the time', 'los robots prueban contraseñas de administrador todo el tiempo'),
  },
  snmp: {
    sev: 'alta',
    titulo: (i) => tr(`SNMP aberto na interface de internet ${i}`, `SNMP open on internet interface ${i}`, `SNMP abierto en la interfaz de internet ${i}`),
    porque: () => tr('quem souber a comunidade lê rotas, interfaces e nomes', 'whoever knows the community reads routes, interfaces and names', 'quien sepa la comunidad lee rutas, interfaces y nombres'),
  },
  fgfm: {
    sev: 'media',
    titulo: (i) => tr(`Gerência central (FGFM) aberta na interface de internet ${i}`, `Central management (FGFM) open on internet interface ${i}`, `Gestión central (FGFM) abierta en la interfaz de internet ${i}`),
    porque: () => tr('a porta 541 só precisa estar aberta se o equipamento é gerenciado por um FortiManager do lado de fora', 'port 541 only needs to be open if the device is managed by a FortiManager on the outside', 'el puerto 541 solo necesita estar abierto si el equipo lo gestiona un FortiManager desde afuera'),
  },
};

function bloco(caminho, edit, sets) {
  const dentroDoBloco = sets.map((s) => `${edit ? '        ' : '    '}${s}`).join('\n');
  return edit
    ? `config ${caminho}\n    edit "${edit}"\n${dentroDoBloco}\n    next\nend`
    : `config ${caminho}\n${dentroDoBloco}\nend`;
}

// Falhas exploradas em massa (lista curta; confira o boletim do fabricante).
const CVES_SSLVPN = [
  { id: 'CVE-2024-21762', faixas: [['6.0.0', '6.0.99'], ['6.2.0', '6.2.15'], ['6.4.0', '6.4.14'], ['7.0.0', '7.0.13'], ['7.2.0', '7.2.6'], ['7.4.0', '7.4.2']], texto: () => tr('execução de código sem login pela VPN SSL', 'unauthenticated code execution through the SSL VPN', 'ejecución de código sin login por la VPN SSL') },
  { id: 'CVE-2023-27997', faixas: [['6.0.0', '6.0.16'], ['6.2.0', '6.2.13'], ['6.4.0', '6.4.12'], ['7.0.0', '7.0.11'], ['7.2.0', '7.2.4']], texto: () => tr('estouro de memória na VPN SSL, sem login', 'heap overflow in the SSL VPN, without login', 'desbordamiento de memoria en la VPN SSL, sin login') },
  { id: 'CVE-2022-42475', faixas: [['6.0.0', '6.0.15'], ['6.2.0', '6.2.11'], ['6.4.0', '6.4.10'], ['7.0.0', '7.0.8'], ['7.2.0', '7.2.2']], texto: () => tr('execução de código sem login pela VPN SSL', 'unauthenticated code execution through the SSL VPN', 'ejecución de código sin login por la VPN SSL') },
];
const CVES_ADMIN = [
  { id: 'CVE-2024-55591', faixas: [['7.0.0', '7.0.16']], texto: () => tr('virar super administrador pela interface web sem senha', 'become super admin through the web interface without a password', 'volverse súper administrador por la interfaz web sin contraseña') },
  { id: 'CVE-2022-40684', faixas: [['7.0.0', '7.0.6'], ['7.2.0', '7.2.1']], texto: () => tr('desvio de autenticação na interface de administração', 'authentication bypass on the administration interface', 'evasión de autenticación en la interfaz de administración') },
];

export function verificarFortigate(modelo) {
  const b = modelo.bruto;
  const saida = [];
  const add = (a) => saida.push(achado(a));
  const um = b.um;
  const portas = portasDeGerencia(modelo);
  const g = b.global;
  const gs = g?.sets ?? {};
  const v = modelo.equipamento.versao;
  const atualize = `# ${tr('atualize o FortiOS para a versão corrigida mais nova do seu ramo', 'update FortiOS to the newest fixed release of your branch', 'actualiza FortiOS a la versión corregida más nueva de tu rama')}`;

  if (!b.ifacesWan.length) {
    add({
      id: 'FG-WAN-DESCONHECIDA', severidade: 'info',
      titulo: tr('Não encontrei a interface de internet', 'Could not find the internet interface', 'No encontré la interfaz de internet'),
      porque: tr('Nenhuma interface tem papel WAN, DHCP, PPPoE ou endereço público. As verificações de exposição ficaram sem base.', 'No interface has the WAN role, DHCP, PPPoE or a public address. The exposure checks had nothing to work with.', 'Ninguna interfaz tiene rol WAN, DHCP, PPPoE o dirección pública. Las verificaciones de exposición quedaron sin base.'),
      correcao: bloco('system interface', tr('<interface da operadora>', '<ISP interface>', '<interfaz del proveedor>'), ['set role wan']),
    });
  }

  // Gerência aberta na internet.
  let gerenciaExposta = false;
  for (const it of modelo.interfaces.filter((i) => i.papel === 'wan')) {
    for (const nome of it.acesso) {
      const info = GERENCIA[nome];
      if (!info) continue;
      const s = portas[nome];
      const r = modelo.simular({ origem: IP_INTERNET, destino: 'equipamento', protocolo: s.protocolo, porta: s.porta, entrada: it.nome });
      if (r.decisao !== 'passa') continue;
      gerenciaExposta ||= ['https', 'http', 'ssh', 'telnet'].includes(nome);
      const resto = it.acesso.filter((a) => !GERENCIA[a]);
      add({
        id: `FG-GERENCIA-WAN-${nome.toUpperCase()}`, severidade: info.sev,
        titulo: info.titulo(it.nome),
        porque: tr(
          `Qualquer pessoa na internet alcança esse serviço na porta ${s.porta}: ${info.porque()}. Administração deve ficar só na rede interna ou atrás de VPN.`,
          `Anyone on the internet reaches this service on port ${s.porta}: ${info.porque()}. Administration should stay on the internal network or behind a VPN.`,
          `Cualquiera en internet alcanza este servicio en el puerto ${s.porta}: ${info.porque()}. La administración debe quedar solo en la red interna o detrás de una VPN.`),
        evidencia: [linhaDe(modelo, it.linhaAcesso)],
        correcao: bloco('system interface', it.nome, [`set allowaccess ${resto.length ? resto.join(' ') : 'ping'}`]) + (nome === 'fgfm' ? '' : `\n# ${tr('se precisa mesmo administrar de fora, restrinja a origem:', 'if you really must manage from outside, restrict the source:', 'si de verdad necesitas administrar desde afuera, restringe el origen:')}\n` + bloco('system admin', tr('<administrador>', '<administrator>', '<administrador>'), [`set trusthost1 <${tr('IP da sua equipe', 'your team IP', 'IP de tu equipo')}> 255.255.255.255`])),
      });
    }
  }
  for (const it of modelo.interfaces.filter((i) => i.papel !== 'wan')) {
    for (const nome of ['http', 'telnet']) {
      if (!it.acesso.includes(nome)) continue;
      const rotulo = nome === 'http' ? 'HTTP' : 'Telnet';
      add({
        id: `FG-GERENCIA-SEM-CIFRA-${nome.toUpperCase()}`, severidade: 'baixa',
        titulo: tr(`${rotulo} de administração ligado em ${it.nome}`, `Administrative ${rotulo} enabled on ${it.nome}`, `${rotulo} de administración activo en ${it.nome}`),
        porque: tr('Dentro da rede, quem escuta o tráfego pega a senha do administrador.', 'Inside the network, whoever sniffs the traffic gets the administrator password.', 'Dentro de la red, quien escucha el tráfico obtiene la contraseña del administrador.'),
        evidencia: [linhaDe(modelo, it.linhaAcesso)],
        correcao: bloco('system interface', it.nome, [`set allowaccess ${it.acesso.filter((a) => a !== nome).join(' ') || 'ping'}`]),
      });
    }
  }

  // Administradores.
  const admins = b.edits('system admin');
  for (const a of admins) {
    const confiaveis = Object.entries(a.sets).filter(([k]) => /^trusthost\d+$/.test(k)).map(([, val]) => val.join(' '));
    const aberto = !confiaveis.length || confiaveis.some((x) => /^0\.0\.0\.0 0\.0\.0\.0$/.test(x));
    if (aberto) {
      const extra = gerenciaExposta ? tr(', inclusive da internet, onde a gerência está aberta', ', including from the internet, where management is open', ', incluso desde internet, donde la gestión está abierta') : '';
      add({
        id: 'FG-ADMIN-SEM-TRUSTHOST', severidade: gerenciaExposta ? 'alta' : 'media',
        titulo: tr(`Administrador "${a.nome}" pode entrar de qualquer endereço`, `Administrator "${a.nome}" can log in from any address`, `El administrador "${a.nome}" puede entrar desde cualquier dirección`),
        porque: tr(`Sem trusthost, o login de ${a.nome} vale de qualquer lugar${extra}.`, `Without trusthost, the ${a.nome} login works from anywhere${extra}.`, `Sin trusthost, el login de ${a.nome} vale desde cualquier lugar${extra}.`),
        evidencia: [linhaDe(modelo, a.linha)],
        correcao: bloco('system admin', a.nome, [`set trusthost1 <${tr('rede de gerência', 'management network', 'red de gestión')}> 255.255.255.0`]),
      });
    }
    if (!['fortitoken', 'email', 'sms', 'fortitoken-cloud'].includes(um(a.sets, 'two-factor')) && !a.sets['remote-auth']) {
      add({
        id: 'FG-ADMIN-SEM-2FA', severidade: 'media',
        titulo: tr(`Administrador "${a.nome}" sem segundo fator`, `Administrator "${a.nome}" without a second factor`, `Administrador "${a.nome}" sin segundo factor`),
        porque: tr('Senha de administrador vazada ou adivinhada basta para entrar.', 'A leaked or guessed administrator password is enough to get in.', 'Una contraseña de administrador filtrada o adivinada basta para entrar.'),
        evidencia: [linhaDe(modelo, a.linha)],
        correcao: bloco('system admin', a.nome, ['set two-factor fortitoken', `set fortitoken <${tr('número do token', 'token serial', 'número del token')}>`]),
      });
    }
  }
  const adminPadrao = admins.find((x) => x.nome === 'admin');
  if (adminPadrao) {
    add({
      id: 'FG-ADMIN-PADRAO', severidade: 'baixa',
      titulo: tr('Conta "admin" de fábrica continua existindo', 'Factory "admin" account still exists', 'La cuenta "admin" de fábrica sigue existiendo'),
      porque: tr('É o primeiro nome que qualquer robô tenta. Crie contas nominais e apague a padrão.', 'It is the first name every bot tries. Create named accounts and delete the default one.', 'Es el primer nombre que prueba cualquier robot. Crea cuentas nominales y borra la de fábrica.'),
      evidencia: [linhaDe(modelo, adminPadrao.linha)],
      correcao: `# ${tr('crie uma conta nominal com super_admin, entre com ela e então:', 'create a named super_admin account, log in with it and then:', 'crea una cuenta nominal con super_admin, entra con ella y luego:')}\nconfig system admin\n    delete "admin"\nend`,
    });
  }

  // Ajustes globais.
  const globalLinha = (k) => (g?.linhas[k] ? linhaDe(modelo, g.linhas[k]) : null);
  if (um(gs, 'strong-crypto') === 'disable') {
    add({
      id: 'FG-STRONG-CRYPTO', severidade: 'media',
      titulo: tr('Criptografia forte desligada', 'Strong crypto disabled', 'Criptografía fuerte desactivada'),
      porque: tr('Com strong-crypto desligado, a administração e as VPNs aceitam algoritmos fracos.', 'With strong-crypto off, administration and VPNs accept weak algorithms.', 'Con strong-crypto apagado, la administración y las VPN aceptan algoritmos débiles.'),
      evidencia: [globalLinha('strong-crypto')],
      correcao: bloco('system global', null, ['set strong-crypto enable']),
    });
  }
  if ((gs['admin-https-ssl-versions'] ?? []).some((x) => /tlsv1-[01]$/.test(x))) {
    add({
      id: 'FG-ADMIN-TLS-ANTIGO', severidade: 'media',
      titulo: tr('Administração web aceita TLS 1.0 ou 1.1', 'Web administration accepts TLS 1.0 or 1.1', 'La administración web acepta TLS 1.0 o 1.1'),
      porque: tr('Essas versões têm ataques conhecidos e já foram aposentadas.', 'These versions have known attacks and have been retired.', 'Esas versiones tienen ataques conocidos y ya se retiraron.'),
      evidencia: [globalLinha('admin-https-ssl-versions')],
      correcao: bloco('system global', null, ['set admin-https-ssl-versions tlsv1-2 tlsv1-3']),
    });
  }
  const tempo = Number(um(gs, 'admintimeout') ?? 5);
  if (tempo > 15) {
    add({
      id: 'FG-ADMIN-TIMEOUT', severidade: 'baixa',
      titulo: tr(`Sessão de administração fica aberta por ${tempo} minutos`, `Admin session stays open for ${tempo} minutes`, `La sesión de administración queda abierta ${tempo} minutos`),
      porque: tr('Tela de administração esquecida aberta é acesso para quem passar.', 'An admin screen left open is access for whoever walks by.', 'Una pantalla de administración olvidada abierta es acceso para quien pase.'),
      evidencia: [globalLinha('admintimeout')],
      correcao: bloco('system global', null, ['set admintimeout 10']),
    });
  }
  if (um(gs, 'admin-https-redirect') === 'disable' && modelo.interfaces.some((i) => i.acesso.includes('http'))) {
    add({
      id: 'FG-HTTPS-REDIRECT', severidade: 'baixa',
      titulo: tr('HTTP de administração não redireciona para HTTPS', 'Admin HTTP does not redirect to HTTPS', 'El HTTP de administración no redirige a HTTPS'),
      porque: tr('Quem digitar o endereço sem https entra numa tela sem cifra.', 'Whoever types the address without https lands on an unencrypted page.', 'Quien escriba la dirección sin https entra a una pantalla sin cifrar.'),
      evidencia: [globalLinha('admin-https-redirect')],
      correcao: bloco('system global', null, ['set admin-https-redirect enable']),
    });
  }
  const pol = b.config('system password-policy');
  if (!pol || um(pol.sets, 'status') !== 'enable') {
    add({
      id: 'FG-POLITICA-SENHA', severidade: 'baixa',
      titulo: tr('Sem política de senha para administradores', 'No password policy for administrators', 'Sin política de contraseñas para administradores'),
      porque: tr('Nada impede senha curta ou sem troca.', 'Nothing prevents short or never changed passwords.', 'Nada impide contraseñas cortas o que nunca cambian.'),
      evidencia: [pol ? linhaDe(modelo, pol.linha) : null],
      correcao: bloco('system password-policy', null, ['set status enable', 'set minimum-length 12', 'set min-upper-case-letter 1', 'set min-number 1', 'set expire-status enable']),
    });
  }

  // VPN SSL.
  const ssl = b.config('vpn ssl settings');
  if (sslVpnLigada(modelo)) {
    const ev = linhaDe(modelo, ssl.linha);
    let teveCve = false;
    if (v) {
      for (const c of CVES_SSLVPN) {
        if (!dentro(v, c.faixas)) continue;
        teveCve = true;
        add({
          id: `FG-${c.id}`, severidade: 'critica',
          titulo: tr(`FortiOS ${v} com VPN SSL ligada e vulnerável (${c.id})`, `FortiOS ${v} with SSL VPN enabled and vulnerable (${c.id})`, `FortiOS ${v} con VPN SSL activa y vulnerable (${c.id})`),
          porque: tr(`${c.id}: ${c.texto()}. Está no catálogo de falhas exploradas ativamente e foi usada por grupos de ransomware.`, `${c.id}: ${c.texto()}. It is in the catalog of actively exploited flaws and was used by ransomware groups.`, `${c.id}: ${c.texto()}. Está en el catálogo de fallas explotadas activamente y la usaron grupos de ransomware.`),
          referencias: [c.id], evidencia: [ev],
          correcao: `${atualize}\n# ${tr('enquanto não atualizar, desligue a VPN SSL:', 'until you update, turn off the SSL VPN:', 'mientras no actualices, apaga la VPN SSL:')}\n` + bloco('vpn ssl settings', null, ['set status disable']),
        });
      }
    }
    const minimo = um(ssl.sets, 'ssl-min-proto-ver');
    if (minimo && /tls1-[01]$/.test(minimo)) {
      add({
        id: 'FG-SSLVPN-TLS-ANTIGO', severidade: 'media',
        titulo: tr('VPN SSL aceita TLS 1.0 ou 1.1', 'SSL VPN accepts TLS 1.0 or 1.1', 'La VPN SSL acepta TLS 1.0 o 1.1'),
        porque: tr('Versões aposentadas, com ataques conhecidos.', 'Retired versions, with known attacks.', 'Versiones retiradas, con ataques conocidos.'),
        evidencia: [ssl.linhas['ssl-min-proto-ver'] ? linhaDe(modelo, ssl.linhas['ssl-min-proto-ver']) : ev],
        correcao: bloco('vpn ssl settings', null, ['set ssl-min-proto-ver tls1-2']),
      });
    }
    if (!teveCve) {
      add({
        id: 'FG-SSLVPN-LIGADA', severidade: 'media',
        titulo: tr('VPN SSL ligada', 'SSL VPN enabled', 'VPN SSL activa'),
        porque: tr('A VPN SSL do FortiGate foi a porta de entrada de várias invasões nos últimos anos, e o modo túnel saiu do FortiOS a partir da 7.6.3. Se ficar, mantenha o firmware sempre atualizado e use segundo fator.', 'The FortiGate SSL VPN was the way in for many breaches in recent years, and tunnel mode was removed from FortiOS starting with 7.6.3. If you keep it, keep the firmware always updated and use a second factor.', 'La VPN SSL de FortiGate fue la puerta de entrada de varias intrusiones en los últimos años, y el modo túnel salió de FortiOS a partir de la 7.6.3. Si la mantienes, deja el firmware siempre actualizado y usa segundo factor.'),
        evidencia: [ev],
        correcao: `# ${tr('planeje a troca para VPN IPsec (IKEv2) com segundo fator', 'plan the move to IPsec VPN (IKEv2) with a second factor', 'planifica el cambio a VPN IPsec (IKEv2) con segundo factor')}`,
      });
    }
    const usuarios = b.edits('user local').filter((u) => !u.sets['two-factor'] || um(u.sets, 'two-factor') === 'disable');
    if (usuarios.length) {
      add({
        id: 'FG-VPN-SEM-2FA', severidade: 'alta',
        titulo: tr(`${usuarios.length} usuário(s) de VPN sem segundo fator`, `${usuarios.length} VPN user(s) without a second factor`, `${usuarios.length} usuario(s) de VPN sin segundo factor`),
        porque: tr('Senha vazada em outro lugar vira acesso à rede interna pela VPN.', 'A password leaked somewhere else becomes access to the internal network through the VPN.', 'Una contraseña filtrada en otro lugar se vuelve acceso a la red interna por la VPN.'),
        evidencia: usuarios.slice(0, 3).map((u) => linhaDe(modelo, u.linha)),
        correcao: bloco('user local', usuarios[0].nome, ['set two-factor fortitoken', `set fortitoken <${tr('número do token', 'token serial', 'número del token')}>`]),
      });
    }
  }
  if (v) {
    for (const c of CVES_ADMIN) {
      if (!dentro(v, c.faixas)) continue;
      const extra = gerenciaExposta
        ? tr(' E a administração está aberta para a internet.', ' And administration is open to the internet.', ' Y la administración está abierta a internet.')
        : tr(' A administração não parece aberta para a internet, mas qualquer máquina interna invadida chega nela.', ' Administration does not seem open to the internet, but any compromised internal machine can reach it.', ' La administración no parece abierta a internet, pero cualquier máquina interna invadida llega a ella.');
      add({
        id: `FG-${c.id}`, severidade: gerenciaExposta ? 'critica' : 'alta',
        titulo: tr(`FortiOS ${v} vulnerável na administração (${c.id})`, `FortiOS ${v} vulnerable in administration (${c.id})`, `FortiOS ${v} vulnerable en la administración (${c.id})`),
        porque: `${c.id}: ${c.texto()}.${extra}`,
        referencias: [c.id], correcao: atualize,
      });
    }
  }

  // IPsec.
  for (const fase of b.edits('vpn ipsec phase1-interface').concat(b.edits('vpn ipsec phase1'))) {
    const s = fase.sets;
    const fracas = (s.proposal ?? []).filter((p) => /(^|-)(des|3des|md5)(-|$)/.test(p));
    const grupos = (s.dhgrp ?? []).filter((x) => ['1', '2', '5'].includes(x));
    if (fracas.length || grupos.length) {
      const lista = [...fracas, ...grupos.map((x) => `DH ${x}`)].join(', ');
      add({
        id: 'FG-IPSEC-FRACO', severidade: 'media',
        titulo: tr(`VPN ${fase.nome} com algoritmo fraco`, `VPN ${fase.nome} with weak algorithm`, `VPN ${fase.nome} con algoritmo débil`),
        porque: tr(`${lista}: DES, 3DES, MD5 e grupos DH 1, 2 e 5 já não protegem contra quem grava o tráfego para quebrar depois.`, `${lista}: DES, 3DES, MD5 and DH groups 1, 2 and 5 no longer protect against someone recording traffic to break it later.`, `${lista}: DES, 3DES, MD5 y grupos DH 1, 2 y 5 ya no protegen contra quien graba el tráfico para romperlo después.`),
        evidencia: [linhaDe(modelo, fase.linhas.proposal ?? fase.linha), fase.linhas.dhgrp ? linhaDe(modelo, fase.linhas.dhgrp) : null],
        correcao: bloco('vpn ipsec phase1-interface', fase.nome, ['set ike-version 2', 'set proposal aes256gcm-prfsha384 aes256-sha256', 'set dhgrp 20 19 14']),
      });
    }
    if (um(s, 'mode') === 'aggressive' && (um(s, 'authmethod') ?? 'psk') === 'psk') {
      add({
        id: 'FG-IPSEC-AGRESSIVO', severidade: 'media',
        titulo: tr(`VPN ${fase.nome} em modo agressivo com chave compartilhada`, `VPN ${fase.nome} in aggressive mode with pre-shared key`, `VPN ${fase.nome} en modo agresivo con clave compartida`),
        porque: tr('Quem só escuta a negociação consegue testar senhas da chave fora da rede.', 'Someone who just listens to the negotiation can test key guesses offline.', 'Quien solo escucha la negociación puede probar claves fuera de línea.'),
        evidencia: [linhaDe(modelo, fase.linhas.mode ?? fase.linha)],
        correcao: bloco('vpn ipsec phase1-interface', fase.nome, ['set ike-version 2', 'unset mode']),
      });
    }
  }
  for (const fase of b.edits('vpn ipsec phase2-interface')) {
    const fracas = (fase.sets.proposal ?? []).filter((p) => /(^|-)(des|3des|md5|null)(-|$)/.test(p));
    const semPfs = um(fase.sets, 'pfs') === 'disable';
    if (fracas.length || semPfs) {
      const partes = [
        fracas.length ? tr(`${fracas.join(', ')} na proposta`, `${fracas.join(', ')} in the proposal`, `${fracas.join(', ')} en la propuesta`) : '',
        semPfs ? tr('sem PFS (uma chave vazada abre todo o tráfego gravado)', 'no PFS (one leaked key opens all recorded traffic)', 'sin PFS (una clave filtrada abre todo el tráfico grabado)') : '',
      ].filter(Boolean).join('; ');
      add({
        id: 'FG-IPSEC-FASE2', severidade: 'media',
        titulo: tr(`Fase 2 da VPN ${fase.nome} fraca`, `Weak phase 2 on VPN ${fase.nome}`, `Fase 2 de la VPN ${fase.nome} débil`),
        porque: `${partes}.`,
        evidencia: [linhaDe(modelo, fase.linha)],
        correcao: bloco('vpn ipsec phase2-interface', fase.nome, ['set proposal aes256gcm aes256-sha256', 'set pfs enable', 'set dhgrp 20 19 14']),
      });
    }
  }

  // Políticas da internet para dentro sem inspeção.
  for (const r of modelo.regras) {
    if (!r.ativa || r.acao !== 'aceitar' || !r.daInternet || r.paraInternet || r.seguranca) continue;
    add({
      id: 'FG-POLITICA-SEM-INSPECAO', severidade: 'media',
      titulo: tr(`Política ${r.id} deixa a internet entrar sem inspeção`, `Policy ${r.id} lets the internet in without inspection`, `La política ${r.id} deja entrar a internet sin inspección`),
      porque: tr('Tráfego que chega da internet a um servidor interno deveria passar ao menos pelo IPS e pelo antivírus.', 'Traffic from the internet to an internal server should at least go through IPS and antivirus.', 'El tráfico que llega de internet a un servidor interno debería pasar al menos por el IPS y el antivirus.'),
      evidencia: [linhaDe(modelo, r.linha)],
      correcao: bloco('firewall policy', r.id, ['set utm-status enable', 'set ips-sensor "default"', 'set av-profile "default"', 'set ssl-ssh-profile "certificate-inspection"']),
    });
  }

  // SNMP.
  for (const c of b.edits('system snmp community')) {
    const nome = um(c.sets, 'name') ?? '';
    if (nome !== 'public' && nome !== 'private') continue;
    add({
      id: 'FG-SNMP-COMUNIDADE', severidade: 'media',
      titulo: tr(`Comunidade SNMP "${nome}"`, `SNMP community "${nome}"`, `Comunidad SNMP "${nome}"`),
      porque: tr('É a primeira que qualquer varredura tenta.', 'It is the first one every scanner tries.', 'Es la primera que prueba cualquier escaneo.'),
      evidencia: [linhaDe(modelo, c.linha)],
      correcao: bloco('system snmp community', c.nome, [`set name "<${tr('nome difícil', 'hard to guess name', 'nombre difícil')}>"`]) + `\n# ${tr('melhor ainda: SNMPv3 em config system snmp user', 'even better: SNMPv3 under config system snmp user', 'mejor aún: SNMPv3 en config system snmp user')}`,
    });
  }

  // Registro e hora.
  const ligado = (c) => c && um(c.sets, 'status') === 'enable';
  if (!ligado(b.config('log syslogd setting')) && !ligado(b.config('log fortianalyzer setting')) && !ligado(b.config('log fortiguard setting'))) {
    add({
      id: 'FG-SEM-LOG-REMOTO', severidade: 'baixa',
      titulo: tr('Logs só ficam no equipamento', 'Logs stay only on the device', 'Los logs solo quedan en el equipo'),
      porque: tr('Se o FortiGate for invadido ou reiniciado, o registro do que aconteceu some junto.', 'If the FortiGate is compromised or rebooted, the record of what happened goes with it.', 'Si el FortiGate es invadido o reiniciado, el registro de lo que pasó desaparece con él.'),
      correcao: bloco('log syslogd setting', null, ['set status enable', `set server "<${tr('IP do syslog', 'syslog IP', 'IP del syslog')}>"`, 'set mode reliable']),
    });
  }
  const ntp = b.config('system ntp');
  if (ntp && um(ntp.sets, 'ntpsync') === 'disable') {
    add({
      id: 'FG-SEM-NTP', severidade: 'baixa',
      titulo: tr('Relógio sem sincronização', 'Clock not synchronized', 'Reloj sin sincronización'),
      porque: tr('Sem hora certa, os logs não batem com os de outros equipamentos numa investigação.', 'Without the right time, logs do not line up with other devices during an investigation.', 'Sin la hora correcta, los logs no coinciden con los de otros equipos en una investigación.'),
      evidencia: [linhaDe(modelo, ntp.linha)],
      correcao: bloco('system ntp', null, ['set ntpsync enable']),
    });
  }

  return saida;
}
