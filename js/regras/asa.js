// Verificações do Cisco ASA.

import { achado, linhaDe } from '../achado.js';
import { IP_INTERNET } from '../rede.js';
import { tr } from '../i18n.js';

export function verificarAsa(modelo) {
  const b = modelo.bruto;
  const saida = [];
  const add = (a) => saida.push(achado(a));
  const ev = (l) => (l ? linhaDe(modelo, l.linha) : null);
  const wans = modelo.interfaces.filter((i) => i.papel === 'wan');
  const salvar = 'write memory';

  if (!wans.length) {
    add({
      id: 'ASA-WAN-DESCONHECIDA', severidade: 'info',
      titulo: tr('Não encontrei a interface de internet', 'Could not find the internet interface', 'No encontré la interfaz de internet'),
      porque: tr('Nenhuma interface tem nível de segurança 0, nome outside, DHCP ou IP público. As verificações de exposição ficaram sem base.', 'No interface has security level 0, the name outside, DHCP or a public IP. The exposure checks had nothing to work with.', 'Ninguna interfaz tiene nivel de seguridad 0, nombre outside, DHCP o IP pública. Las verificaciones de exposición quedaron sin base.'),
    });
  }

  // Gerência aberta na internet.
  const GERENCIA = [
    { porta: () => Number(b.achar(/^http server enable/)?.p[3] ?? 443), servico: 'http', sev: 'alta', nome: 'ASDM', porque: () => tr('a tela do ASDM vira alvo de força bruta e de falhas como a CVE-2024-20353, usada na campanha ArcaneDoor', 'the ASDM page becomes a target for brute force and flaws like CVE-2024-20353, used in the ArcaneDoor campaign', 'la pantalla de ASDM se vuelve blanco de fuerza bruta y de fallas como la CVE-2024-20353, usada en la campaña ArcaneDoor') },
    { porta: () => 22, servico: 'ssh', sev: 'alta', nome: 'SSH', porque: () => tr('robôs tentam senhas de administrador o tempo todo', 'bots try administrator passwords all the time', 'los robots prueban contraseñas de administrador todo el tiempo') },
    { porta: () => 23, servico: 'telnet', sev: 'critica', nome: 'Telnet', porque: () => tr('senha e comandos trafegam sem cifra', 'password and commands travel unencrypted', 'contraseña y comandos viajan sin cifrar') },
  ];
  for (const w of wans) {
    for (const g of GERENCIA) {
      const r = modelo.simular({ origem: IP_INTERNET, destino: 'equipamento', protocolo: 'tcp', porta: g.porta(), entrada: w.nome });
      if (r.decisao !== 'passa' || r.servico !== g.servico) continue;
      const linha = r.regra.id;
      add({
        id: `ASA-GERENCIA-WAN-${g.servico.toUpperCase()}`, severidade: g.sev,
        titulo: tr(`${g.nome} aberto para a internet na interface ${w.nome}`, `${g.nome} open to the internet on interface ${w.nome}`, `${g.nome} abierto a internet en la interfaz ${w.nome}`),
        porque: tr(`A linha "${linha}" aceita qualquer endereço: ${g.porque()}.`, `The line "${linha}" accepts any address: ${g.porque()}.`, `La línea "${linha}" acepta cualquier dirección: ${g.porque()}.`),
        evidencia: [linhaDe(modelo, r.regra.linha), r.linhaServidor ? linhaDe(modelo, r.linhaServidor) : null],
        correcao: `configure terminal\nno ${linha}\n${g.servico} <${tr('IP da equipe', 'team IP', 'IP del equipo')}> 255.255.255.255 ${w.nome}\n${salvar}`,
      });
    }
  }

  // VPN de acesso remoto (WebVPN / AnyConnect) na internet.
  const webvpn = b.achar(/^webvpn$/);
  const naWan = webvpn?.filhos.find((f) => wans.some((w) => f.texto === `enable ${w.nome}`));
  if (naWan) {
    const tunel = b.todos(/^tunnel-group \S+ general-attributes/);
    const comMfa = tunel.some((t) => t.filhos.some((f) => /authentication-server-group .*(RADIUS|SAML|ISE|MFA|DUO)/i.test(f.texto) || /authentication saml/i.test(f.texto)));
    add({
      id: 'ASA-VPN-REMOTA', severidade: comMfa ? 'baixa' : 'media',
      titulo: tr('VPN de acesso remoto aberta na internet', 'Remote access VPN open to the internet', 'VPN de acceso remoto abierta a internet'),
      porque: comMfa
        ? tr('É o esperado para uma VPN, mas a tela de login do ASA é alvo constante. Mantenha o firmware em dia.', 'That is expected for a VPN, but the ASA login page is a constant target. Keep the firmware updated.', 'Es lo esperado para una VPN, pero la pantalla de login del ASA es blanco constante. Mantén el firmware al día.')
        : tr('Não encontrei segundo fator (RADIUS, SAML) nos grupos de túnel. Grupos de ransomware usaram força bruta nessa tela (CVE-2023-20269) para entrar em redes com ASA.', 'I found no second factor (RADIUS, SAML) in the tunnel groups. Ransomware groups used brute force on this page (CVE-2023-20269) to get into networks with ASA.', 'No encontré segundo factor (RADIUS, SAML) en los grupos de túnel. Grupos de ransomware usaron fuerza bruta en esta pantalla (CVE-2023-20269) para entrar en redes con ASA.'),
      referencias: comMfa ? [] : ['CVE-2023-20269'],
      evidencia: [ev(naWan)],
      correcao: `tunnel-group <${tr('grupo', 'group', 'grupo')}> general-attributes\n authentication-server-group <${tr('servidor RADIUS com segundo fator', 'RADIUS server with second factor', 'servidor RADIUS con segundo factor')}>\n${salvar}`,
    });
  }

  // SNMP.
  const comunidade = b.todos(/^snmp-server community /).find((l) => /^(public|private)$/i.test(l.p[2]));
  if (comunidade) {
    add({
      id: 'ASA-SNMP-COMUNIDADE', severidade: 'media',
      titulo: tr(`Comunidade SNMP "${comunidade.p[2]}"`, `SNMP community "${comunidade.p[2]}"`, `Comunidad SNMP "${comunidade.p[2]}"`),
      porque: tr('É a primeira que qualquer varredura tenta.', 'It is the first one every scanner tries.', 'Es la primera que prueba cualquier escaneo.'),
      evidencia: [ev(comunidade)],
      correcao: `no snmp-server community ${comunidade.p[2]}\nsnmp-server group <${tr('grupo', 'group', 'grupo')}> v3 priv\nsnmp-server user <${tr('usuário', 'user', 'usuario')}> <${tr('grupo', 'group', 'grupo')}> v3 auth sha256 <${tr('senha', 'password', 'contraseña')}> priv aes 256 <${tr('senha', 'password', 'contraseña')}>\n${salvar}`,
    });
  }

  // SSH e criptografia.
  const ssh1 = b.achar(/^ssh version 1/);
  if (ssh1) {
    add({
      id: 'ASA-SSH-V1', severidade: 'media',
      titulo: tr('SSH versão 1 ligado', 'SSH version 1 enabled', 'SSH versión 1 activo'),
      porque: tr('O SSH 1 tem falhas de projeto conhecidas e foi abandonado há décadas.', 'SSH 1 has known design flaws and was abandoned decades ago.', 'SSH 1 tiene fallas de diseño conocidas y se abandonó hace décadas.'),
      evidencia: [ev(ssh1)],
      correcao: `ssh version 2\n${salvar}`,
    });
  }
  const politicas = b.todos(/^crypto ikev1 policy /);
  for (const pol of politicas) {
    const fracos = pol.filhos.filter((f) => /^(encryption (des|3des)|hash md5|group (1|2|5))$/.test(f.texto)).map((f) => f.texto);
    if (!fracos.length) continue;
    add({
      id: 'ASA-IKE-FRACO', severidade: 'media',
      titulo: tr(`Política IKEv1 ${pol.p[3]} com algoritmo fraco`, `IKEv1 policy ${pol.p[3]} with weak algorithm`, `Política IKEv1 ${pol.p[3]} con algoritmo débil`),
      porque: tr(`${fracos.join(', ')}: não protege contra quem grava o tráfego para quebrar depois.`, `${fracos.join(', ')}: does not protect against someone recording traffic to break it later.`, `${fracos.join(', ')}: no protege contra quien graba el tráfico para romperlo después.`),
      evidencia: [ev(pol)],
      correcao: `crypto ikev2 policy 10\n encryption aes-gcm-256\n integrity null\n group 20 19\n prf sha384\ncrypto ikev2 enable ${wans[0]?.nome ?? 'outside'}\n${salvar}`,
    });
  }
  for (const ts of b.todos(/^crypto ipsec ikev1 transform-set /)) {
    if (!ts.p.slice(4).some((x) => /^esp-(des|3des|md5-hmac|null)$/.test(x))) continue;
    add({
      id: 'ASA-IPSEC-FRACO', severidade: 'media',
      titulo: tr(`Transform set ${ts.p[4]} com algoritmo fraco`, `Transform set ${ts.p[4]} with weak algorithm`, `Transform set ${ts.p[4]} con algoritmo débil`),
      porque: tr('DES, 3DES e MD5 já não protegem o tráfego da VPN.', 'DES, 3DES and MD5 no longer protect VPN traffic.', 'DES, 3DES y MD5 ya no protegen el tráfico de la VPN.'),
      evidencia: [ev(ts)],
      correcao: `crypto ipsec ikev2 ipsec-proposal ${tr('FORTE', 'STRONG', 'FUERTE')}\n protocol esp encryption aes-gcm-256\n protocol esp integrity null\n${salvar}`,
    });
  }
  const ikev1Ligado = b.achar(/^crypto ikev1 enable /);
  if (ikev1Ligado && !b.achar(/^crypto ikev1 am-disable/)) {
    add({
      id: 'ASA-IKE-AGRESSIVO', severidade: 'media',
      titulo: tr('IKEv1 aceita modo agressivo', 'IKEv1 accepts aggressive mode', 'IKEv1 acepta modo agresivo'),
      porque: tr('O ASA vem com modo agressivo ligado. Nele, quem só escuta a negociação consegue testar senhas da chave compartilhada fora da rede.', 'The ASA ships with aggressive mode on. In it, someone who just listens to the negotiation can test pre-shared key guesses offline.', 'El ASA viene con modo agresivo activo. En él, quien solo escucha la negociación puede probar claves compartidas fuera de línea.'),
      evidencia: [ev(ikev1Ligado)],
      correcao: `crypto ikev1 am-disable\n${salvar}`,
    });
  }

  // Senhas e contas.
  if (!b.achar(/^enable password /) && !b.achar(/^enable secret /)) {
    add({
      id: 'ASA-SEM-ENABLE', severidade: 'media',
      titulo: tr('Sem senha de enable', 'No enable password', 'Sin contraseña de enable'),
      porque: tr('Quem entra no console ou no SSH chega ao modo privilegiado sem segunda barreira.', 'Whoever gets into the console or SSH reaches privileged mode with no second barrier.', 'Quien entra a la consola o al SSH llega al modo privilegiado sin segunda barrera.'),
      correcao: `enable password <${tr('senha longa', 'long password', 'contraseña larga')}>\n${salvar}`,
    });
  }
  if (b.achar(/^username \S+ /) && !b.achar(/^aaa authentication (ssh|http) console /)) {
    add({
      id: 'ASA-SEM-AAA', severidade: 'baixa',
      titulo: tr('Administração sem autenticação por usuário', 'Administration without per-user authentication', 'Administración sin autenticación por usuario'),
      porque: tr('Sem "aaa authentication", fica difícil saber quem fez cada mudança.', 'Without "aaa authentication", it is hard to know who made each change.', 'Sin "aaa authentication", es difícil saber quién hizo cada cambio.'),
      correcao: `aaa authentication ssh console LOCAL\naaa authentication http console LOCAL\naaa authentication enable console LOCAL\n${salvar}`,
    });
  }

  // Listas de acesso que não estão aplicadas.
  const soltas = [...new Set(modelo.regras.filter((r) => !r.aplicada).map((r) => r.acl))];
  if (soltas.length) {
    add({
      id: 'ASA-ACL-SOLTA', severidade: 'info',
      titulo: tr(`${soltas.length} lista(s) de acesso sem uso em interface`, `${soltas.length} access list(s) not applied to any interface`, `${soltas.length} lista(s) de acceso sin uso en interfaz`),
      porque: tr(`${soltas.slice(0, 5).join(', ')}: podem ser usadas por VPN, NAT ou captura, mas, se não forem, só confundem quem lê a configuração.`, `${soltas.slice(0, 5).join(', ')}: they may be used by VPN, NAT or captures, but if not, they only confuse whoever reads the configuration.`, `${soltas.slice(0, 5).join(', ')}: pueden usarse en VPN, NAT o capturas, pero si no, solo confunden a quien lee la configuración.`),
      correcao: `clear configure access-list <${tr('nome', 'name', 'nombre')}>`,
    });
  }

  // Registro e hora.
  if (!b.achar(/^logging host /)) {
    add({
      id: 'ASA-SEM-LOG-REMOTO', severidade: 'baixa',
      titulo: tr('Logs só ficam no ASA', 'Logs stay only on the ASA', 'Los logs solo quedan en el ASA'),
      porque: tr('Se o ASA for invadido ou reiniciado, o registro do que aconteceu some junto.', 'If the ASA is compromised or rebooted, the record of what happened goes with it.', 'Si el ASA es invadido o reiniciado, el registro de lo que pasó desaparece con él.'),
      correcao: `logging enable\nlogging timestamp\nlogging trap informational\nlogging host <${tr('interface', 'interface', 'interfaz')}> <${tr('IP do syslog', 'syslog IP', 'IP del syslog')}>\n${salvar}`,
    });
  }
  if (!b.achar(/^ntp server /)) {
    add({
      id: 'ASA-SEM-NTP', severidade: 'baixa',
      titulo: tr('Relógio sem sincronização', 'Clock not synchronized', 'Reloj sin sincronización'),
      porque: tr('Sem hora certa, os logs não batem com os de outros equipamentos numa investigação.', 'Without the right time, logs do not line up with other devices during an investigation.', 'Sin la hora correcta, los logs no coinciden con los de otros equipos en una investigación.'),
      correcao: `ntp server <${tr('IP do servidor NTP', 'NTP server IP', 'IP del servidor NTP')}>\n${salvar}`,
    });
  }
  return saida;
}
