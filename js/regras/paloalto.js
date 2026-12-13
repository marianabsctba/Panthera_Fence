// Verificações do Palo Alto (PAN-OS).

import { achado, linhaDe } from '../achado.js';
import { IP_INTERNET } from '../rede.js';
import { filho, filhos, texto, caminho } from '../xml.js';
import { dentro } from '../versao.js';
import { GERENCIA_PA } from '../leitores/paloalto.js';
import { tr } from '../i18n.js';

const SERVICOS = {
  telnet: { sev: 'critica', nome: 'Telnet', porque: () => tr('senha e comandos trafegam sem cifra', 'password and commands travel unencrypted', 'contraseña y comandos viajan sin cifrar') },
  http: { sev: 'critica', nome: 'HTTP', porque: () => tr('a senha do administrador trafega sem cifra, e a tela de login do PAN-OS já teve desvio de autenticação explorado em massa (CVE-2024-0012)', 'the administrator password travels unencrypted, and the PAN-OS login page already had an authentication bypass exploited at scale (CVE-2024-0012)', 'la contraseña del administrador viaja sin cifrar, y la pantalla de login de PAN-OS ya tuvo una evasión de autenticación explotada en masa (CVE-2024-0012)') },
  https: { sev: 'alta', nome: 'HTTPS', porque: () => tr('a tela de login do PAN-OS já teve desvio de autenticação explorado em massa (CVE-2024-0012, CVE-2024-9474)', 'the PAN-OS login page already had an authentication bypass exploited at scale (CVE-2024-0012, CVE-2024-9474)', 'la pantalla de login de PAN-OS ya tuvo una evasión de autenticación explotada en masa (CVE-2024-0012, CVE-2024-9474)') },
  ssh: { sev: 'alta', nome: 'SSH', porque: () => tr('robôs tentam senhas de administrador o tempo todo', 'bots try administrator passwords all the time', 'los robots prueban contraseñas de administrador todo el tiempo') },
  snmp: { sev: 'alta', nome: 'SNMP', porque: () => tr('quem souber a comunidade lê rotas, interfaces e nomes', 'whoever knows the community reads routes, interfaces and names', 'quien sepa la comunidad lee rutas, interfaces y nombres') },
  'userid-service': { sev: 'alta', nome: 'User-ID', porque: () => tr('o serviço de identificação de usuários não foi feito para ficar de frente para a internet', 'the user identification service was not made to face the internet', 'el servicio de identificación de usuarios no se hizo para quedar de cara a internet') },
};

const CVE_GP = { id: 'CVE-2024-3400', faixas: [['10.2.0', '10.2.9'], ['11.0.0', '11.0.4'], ['11.1.0', '11.1.2-h2']] };
const CVE_ADMIN = { id: 'CVE-2024-0012', faixas: [['10.2.0', '10.2.12-h1'], ['11.0.0', '11.0.6'], ['11.1.0', '11.1.5'], ['11.2.0', '11.2.4']] };

export function verificarPaloAlto(modelo) {
  const b = modelo.bruto;
  const saida = [];
  const add = (a) => saida.push(achado(a));
  const v = modelo.equipamento.versao;
  const sis = b.sistema;
  const ev = (no) => (no ? linhaDe(modelo, no.linha) : null);
  const commit = 'commit';
  const atualize = tr('Atualize o PAN-OS para a versão corrigida do seu ramo (veja o boletim do fabricante).', 'Update PAN-OS to the fixed release of your branch (see the vendor advisory).', 'Actualiza PAN-OS a la versión corregida de tu rama (mira el boletín del fabricante).');

  if (!b.zonasWan.size) {
    add({
      id: 'PA-WAN-DESCONHECIDA', severidade: 'info',
      titulo: tr('Não encontrei a zona de internet', 'Could not find the internet zone', 'No encontré la zona de internet'),
      porque: tr('Nenhuma zona tem nome de internet (untrust, outside) e nenhuma interface tem IP público ou DHCP. As verificações de exposição ficaram sem base.', 'No zone has an internet name (untrust, outside) and no interface has a public IP or DHCP. The exposure checks had nothing to work with.', 'Ninguna zona tiene nombre de internet (untrust, outside) y ninguna interfaz tiene IP pública o DHCP. Las verificaciones de exposición quedaron sin base.'),
    });
  }

  // Gerência aberta nas interfaces de internet.
  let gerenciaExposta = false;
  for (const zona of b.zonasWan) {
    for (const [s, info] of Object.entries(SERVICOS)) {
      const g = GERENCIA_PA[s];
      const r = modelo.simular({ origem: IP_INTERNET, destino: 'equipamento', protocolo: g.protocolo, porta: g.porta, entrada: zona });
      if (r.decisao !== 'passa' || r.servico !== s) continue;
      gerenciaExposta ||= s === 'https' || s === 'http';
      const it = r.interface;
      add({
        id: `PA-GERENCIA-WAN-${s.toUpperCase()}`, severidade: info.sev,
        titulo: tr(`${info.nome} de gerência aberto na interface ${it.nome} (zona ${zona})`, `Management ${info.nome} open on interface ${it.nome} (zone ${zona})`, `${info.nome} de gestión abierto en la interfaz ${it.nome} (zona ${zona})`),
        porque: tr(
          `O perfil "${r.regra.id}" liga ${info.nome} nessa interface sem lista de IPs permitidos: ${info.porque()}.`,
          `Profile "${r.regra.id}" enables ${info.nome} on this interface without a permitted IP list: ${info.porque()}.`,
          `El perfil "${r.regra.id}" activa ${info.nome} en esta interfaz sin lista de IP permitidas: ${info.porque()}.`),
        evidencia: [linhaDe(modelo, it.linhaPerfil), linhaDe(modelo, b.perfis.get(r.regra.id)?.linha)],
        correcao: `configure\nset network profiles interface-management-profile ${r.regra.id} ${s} no\n# ${tr('ou, se precisa mesmo:', 'or, if you really need it:', 'o, si de verdad lo necesitas:')}\nset network profiles interface-management-profile ${r.regra.id} permitted-ip <${tr('IP da equipe', 'team IP', 'IP del equipo')}>\n${commit}`,
      });
    }
  }

  // Porta de gerência (MGT).
  const servico = filho(sis, 'service');
  for (const [campo, nome, sev] of [['disable-telnet', 'Telnet', 'media'], ['disable-http', 'HTTP', 'media']]) {
    if (texto(servico, campo) !== 'no') continue;
    add({
      id: `PA-MGT-${nome.toUpperCase()}`, severidade: sev,
      titulo: tr(`${nome} ligado na porta de gerência`, `${nome} enabled on the management port`, `${nome} activo en el puerto de gestión`),
      porque: tr('Quem escuta a rede de gerência pega a senha do administrador.', 'Whoever sniffs the management network gets the administrator password.', 'Quien escucha la red de gestión obtiene la contraseña del administrador.'),
      evidencia: [ev(filho(servico, campo))],
      correcao: `configure\nset deviceconfig system service ${campo} yes\n${commit}`,
    });
  }
  const permitidos = filhos(filho(sis, 'permitted-ip'), 'entry');
  if (!permitidos.length) {
    add({
      id: 'PA-MGT-SEM-RESTRICAO', severidade: gerenciaExposta ? 'media' : 'baixa',
      titulo: tr('Porta de gerência aceita qualquer endereço', 'Management port accepts any address', 'El puerto de gestión acepta cualquier dirección'),
      porque: tr('Sem lista de IPs permitidos, qualquer máquina que alcance a rede de gerência chega na tela de login.', 'Without a permitted IP list, any machine that reaches the management network gets to the login page.', 'Sin lista de IP permitidas, cualquier máquina que alcance la red de gestión llega a la pantalla de login.'),
      evidencia: [ev(sis)],
      correcao: `configure\nset deviceconfig system permitted-ip <${tr('rede de gerência', 'management network', 'red de gestión')}>\n${commit}`,
    });
  }

  // Falhas exploradas.
  if (v) {
    const portal = filhos(caminho(b.gp, 'global-protect-portal'), 'entry')[0];
    const gw = filhos(caminho(b.gp, 'global-protect-gateway'), 'entry')[0];
    if ((portal || gw) && dentro(v, CVE_GP.faixas)) {
      add({
        id: `PA-${CVE_GP.id}`, severidade: 'critica',
        titulo: tr(`PAN-OS ${v} com GlobalProtect vulnerável (${CVE_GP.id})`, `PAN-OS ${v} with vulnerable GlobalProtect (${CVE_GP.id})`, `PAN-OS ${v} con GlobalProtect vulnerable (${CVE_GP.id})`),
        porque: tr(`${CVE_GP.id}: execução de comando como root sem login pelo GlobalProtect. Foi explorada em massa em 2024. Se o equipamento já tem o hotfix da sua versão, este alerta não vale.`, `${CVE_GP.id}: unauthenticated command execution as root through GlobalProtect. It was exploited at scale in 2024. If the device already has the hotfix for its version, this alert does not apply.`, `${CVE_GP.id}: ejecución de comandos como root sin login por GlobalProtect. Se explotó en masa en 2024. Si el equipo ya tiene el hotfix de su versión, esta alerta no vale.`),
        referencias: [CVE_GP.id], evidencia: [ev(portal ?? gw)], correcao: atualize,
      });
    }
    if (dentro(v, CVE_ADMIN.faixas)) {
      add({
        id: `PA-${CVE_ADMIN.id}`, severidade: gerenciaExposta ? 'critica' : 'alta',
        titulo: tr(`PAN-OS ${v} vulnerável na administração web (${CVE_ADMIN.id})`, `PAN-OS ${v} vulnerable in web administration (${CVE_ADMIN.id})`, `PAN-OS ${v} vulnerable en la administración web (${CVE_ADMIN.id})`),
        porque: tr(`${CVE_ADMIN.id}: desvio de autenticação na tela de administração, usado junto com a CVE-2024-9474 para tomar o firewall.${gerenciaExposta ? ' E a administração está aberta para a internet.' : ''}`, `${CVE_ADMIN.id}: authentication bypass on the admin page, chained with CVE-2024-9474 to take over the firewall.${gerenciaExposta ? ' And administration is open to the internet.' : ''}`, `${CVE_ADMIN.id}: evasión de autenticación en la pantalla de administración, usada junto con la CVE-2024-9474 para tomar el firewall.${gerenciaExposta ? ' Y la administración está abierta a internet.' : ''}`),
        referencias: [CVE_ADMIN.id, 'CVE-2024-9474'], correcao: atualize,
      });
    }
  }

  // Regras da internet para dentro sem perfil de segurança.
  for (const r of modelo.regras) {
    if (!r.ativa || r.acao !== 'aceitar' || !r.daInternet || r.paraInternet || r.perfil) continue;
    add({
      id: 'PA-REGRA-SEM-PERFIL', severidade: 'media',
      titulo: tr(`Regra "${r.id}" deixa a internet entrar sem perfil de segurança`, `Rule "${r.id}" lets the internet in without a security profile`, `La regla "${r.id}" deja entrar a internet sin perfil de seguridad`),
      porque: tr('Tráfego que chega da internet a um servidor interno deveria passar ao menos por antivírus e proteção contra vulnerabilidades.', 'Traffic from the internet to an internal server should at least go through antivirus and vulnerability protection.', 'El tráfico que llega de internet a un servidor interno debería pasar al menos por antivirus y protección contra vulnerabilidades.'),
      evidencia: [linhaDe(modelo, r.linha)],
      correcao: `configure\nset rulebase security rules "${r.id}" profile-setting group default\n${commit}`,
    });
  }

  // Administração.
  const complexo = caminho(b.raiz, 'mgt-config', 'password-complexity');
  if (texto(complexo, 'enabled') !== 'yes') {
    add({
      id: 'PA-SENHA-SIMPLES', severidade: 'baixa',
      titulo: tr('Sem regra de complexidade de senha', 'No password complexity rule', 'Sin regla de complejidad de contraseña'),
      porque: tr('Nada impede senha curta ou óbvia nas contas de administração.', 'Nothing prevents short or obvious passwords on admin accounts.', 'Nada impide contraseñas cortas u obvias en las cuentas de administración.'),
      evidencia: [ev(complexo)],
      correcao: `configure\nset mgt-config password-complexity enabled yes minimum-length 12\n${commit}`,
    });
  }
  const admin = filhos(caminho(b.raiz, 'mgt-config', 'users'), 'entry').find((e) => e.atributos.name === 'admin');
  if (admin) {
    add({
      id: 'PA-ADMIN-PADRAO', severidade: 'baixa',
      titulo: tr('Conta "admin" de fábrica continua existindo', 'Factory "admin" account still exists', 'La cuenta "admin" de fábrica sigue existiendo'),
      porque: tr('É o primeiro nome que qualquer robô tenta. Crie contas nominais e apague a padrão.', 'It is the first name every bot tries. Create named accounts and delete the default one.', 'Es el primer nombre que prueba cualquier robot. Crea cuentas nominales y borra la de fábrica.'),
      evidencia: [ev(admin)],
      correcao: `configure\nset mgt-config users <${tr('seu-nome', 'your-name', 'tu-nombre')}> permissions role-based superuser yes\n${commit}\n# ${tr('entre com a conta nova e então:', 'log in with the new account and then:', 'entra con la cuenta nueva y luego:')}\ndelete mgt-config users admin\n${commit}`,
    });
  }
  const gestao = caminho(b.disp, 'deviceconfig', 'setting', 'management');
  const ocioso = Number(texto(gestao, 'idle-timeout') || 60);
  if (ocioso > 15) {
    add({
      id: 'PA-ADMIN-TIMEOUT', severidade: 'baixa',
      titulo: tr(`Sessão de administração fica aberta por ${ocioso} minutos`, `Admin session stays open for ${ocioso} minutes`, `La sesión de administración queda abierta ${ocioso} minutos`),
      porque: tr('Tela de administração esquecida aberta é acesso para quem passar.', 'An admin screen left open is access for whoever walks by.', 'Una pantalla de administración olvidada abierta es acceso para quien pase.'),
      evidencia: [ev(filho(gestao, 'idle-timeout'))],
      correcao: `configure\nset deviceconfig setting management idle-timeout 10\n${commit}`,
    });
  }

  // SNMP.
  const comunidade = caminho(sis, 'snmp-setting', 'access-setting', 'version', 'v2c', 'snmp-community-string');
  if (comunidade && /^(public|private)$/i.test(comunidade.texto.trim())) {
    add({
      id: 'PA-SNMP-COMUNIDADE', severidade: 'media',
      titulo: tr(`Comunidade SNMP "${comunidade.texto.trim()}"`, `SNMP community "${comunidade.texto.trim()}"`, `Comunidad SNMP "${comunidade.texto.trim()}"`),
      porque: tr('É a primeira que qualquer varredura tenta.', 'It is the first one every scanner tries.', 'Es la primera que prueba cualquier escaneo.'),
      evidencia: [ev(comunidade)],
      correcao: `configure\nset deviceconfig system snmp-setting access-setting version v3\n${commit}`,
    });
  }

  // VPN: só os perfis usados por algum gateway ou túnel.
  const ike = caminho(b.rede, 'ike');
  const usadosIke = new Set(filhos(filho(ike, 'gateway'), 'entry').flatMap((g) => ['ikev1', 'ikev2'].map((p) => texto(caminho(g, 'protocol', p), 'ike-crypto-profile')).filter(Boolean)));
  const usadosEsp = new Set(filhos(caminho(b.rede, 'tunnel', 'ipsec'), 'entry').map((t) => texto(filho(t, 'auto-key'), 'ipsec-crypto-profile')).filter(Boolean));
  const fracosDe = (no, campos) => campos.flatMap((c) => filhos(caminho(no, ...c.split('/')), 'member').map((m) => m.texto.trim())).filter((x) => /^(des|3des|md5|null|group1|group2|group5|no-pfs)$/i.test(x));
  const perfisVpn = [
    ...filhos(caminho(ike, 'crypto-profiles', 'ike-crypto-profiles'), 'entry').filter((e) => usadosIke.has(e.atributos.name)).map((e) => [e, fracosDe(e, ['encryption', 'hash', 'dh-group'])]),
    ...filhos(caminho(ike, 'crypto-profiles', 'ipsec-crypto-profiles'), 'entry').filter((e) => usadosEsp.has(e.atributos.name)).map((e) => [e, [...fracosDe(e, ['esp/encryption', 'esp/authentication']), ...(/^(group1|group2|group5|no-pfs)$/.test(texto(e, 'dh-group')) ? [texto(e, 'dh-group')] : [])]]),
  ];
  for (const [e, fracos] of perfisVpn) {
    if (!fracos.length) continue;
    const lista = [...new Set(fracos)].join(', ');
    add({
      id: 'PA-VPN-FRACA', severidade: 'media',
      titulo: tr(`Perfil de VPN "${e.atributos.name}" com algoritmo fraco`, `VPN profile "${e.atributos.name}" with weak algorithm`, `Perfil de VPN "${e.atributos.name}" con algoritmo débil`),
      porque: tr(`${lista}: não protege contra quem grava o tráfego para quebrar depois.`, `${lista}: does not protect against someone recording traffic to break it later.`, `${lista}: no protege contra quien graba el tráfico para romperlo después.`),
      evidencia: [ev(e)],
      correcao: tr('Network > Network Profiles > IKE Crypto / IPSec Crypto: AES-256-GCM, SHA-256 ou mais, grupo DH 19, 20 ou 14.', 'Network > Network Profiles > IKE Crypto / IPSec Crypto: AES-256-GCM, SHA-256 or better, DH group 19, 20 or 14.', 'Network > Network Profiles > IKE Crypto / IPSec Crypto: AES-256-GCM, SHA-256 o más, grupo DH 19, 20 o 14.'),
    });
  }

  // Registro e hora.
  const syslog = filhos(caminho(b.raiz, 'shared', 'log-settings', 'syslog'), 'entry').length;
  const panorama = !!texto(sis, 'panorama-server') || !!caminho(sis, 'panorama');
  if (!syslog && !panorama) {
    add({
      id: 'PA-SEM-LOG-REMOTO', severidade: 'baixa',
      titulo: tr('Logs só ficam no firewall', 'Logs stay only on the firewall', 'Los logs solo quedan en el firewall'),
      porque: tr('Se o firewall for invadido ou reiniciado, o registro do que aconteceu fica só nele.', 'If the firewall is compromised or rebooted, the record of what happened stays only on it.', 'Si el firewall es invadido o reiniciado, el registro de lo que pasó queda solo en él.'),
      correcao: tr('Device > Server Profiles > Syslog: crie o perfil e use em Device > Log Settings e nos Log Forwarding das regras.', 'Device > Server Profiles > Syslog: create the profile and use it in Device > Log Settings and in the rules Log Forwarding.', 'Device > Server Profiles > Syslog: crea el perfil y úsalo en Device > Log Settings y en el Log Forwarding de las reglas.'),
    });
  }
  if (!filho(sis, 'ntp-servers')) {
    add({
      id: 'PA-SEM-NTP', severidade: 'baixa',
      titulo: tr('Relógio sem sincronização', 'Clock not synchronized', 'Reloj sin sincronización'),
      porque: tr('Sem hora certa, os logs não batem com os de outros equipamentos numa investigação.', 'Without the right time, logs do not line up with other devices during an investigation.', 'Sin la hora correcta, los logs no coinciden con los de otros equipos en una investigación.'),
      correcao: `configure\nset deviceconfig system ntp-servers primary-ntp-server ntp-server-address pool.ntp.org\n${commit}`,
    });
  }
  return saida;
}
