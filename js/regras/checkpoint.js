// Verificações do Check Point (Gaia e base de regras de acesso).

import { achado, linhaDe } from '../achado.js';
import { IP_INTERNET } from '../rede.js';
import { faixasEhQualquer, servicoEhQualquer } from '../simulador.js';
import { tr } from '../i18n.js';

// Destino com a preposição já contraída, para cada língua.
const GERENCIA = [
  { porta: 443, sev: 'alta', alvo: () => tr('no portal web do Gaia', 'the Gaia web portal', 'al portal web de Gaia'), id: 'HTTPS' },
  { porta: 22, sev: 'alta', alvo: () => tr('no SSH do Gaia', 'Gaia SSH', 'al SSH de Gaia'), id: 'SSH' },
  { porta: 23, sev: 'critica', alvo: () => tr('no Telnet do Gaia', 'Gaia Telnet', 'al Telnet de Gaia'), id: 'TELNET' },
];

export function verificarCheckpoint(modelo) {
  const { gaia, base } = modelo.bruto;
  const saida = [];
  const add = (a) => saida.push(achado(a));
  const publicar = tr('mgmt_cli publish e instale a política (install-policy).', 'mgmt_cli publish and install the policy (install-policy).', 'mgmt_cli publish e instala la política (install-policy).');

  if (!base) {
    add({
      id: 'CP-SEM-BASE-DE-REGRAS', severidade: 'info',
      titulo: tr('Só a configuração do Gaia foi enviada', 'Only the Gaia configuration was provided', 'Solo se envió la configuración de Gaia'),
      porque: tr('Sem a base de regras, não dá para saber o que a política deixa passar. Exporte também o JSON e mande os dois arquivos juntos.', 'Without the rulebase there is no way to know what the policy lets through. Also export the JSON and send both files together.', 'Sin la base de reglas no hay forma de saber qué deja pasar la política. Exporta también el JSON y manda los dos archivos juntos.'),
      correcao: 'mgmt_cli -r true show access-rulebase name "Network" details-level full use-object-dictionary true limit 500 --format json > regras.json',
    });
  }
  if (!gaia) {
    add({
      id: 'CP-SEM-GAIA', severidade: 'info',
      titulo: tr('Só a base de regras foi enviada', 'Only the rulebase was provided', 'Solo se envió la base de reglas'),
      porque: tr('Sem a configuração do Gaia, ficam de fora as verificações do sistema do gateway: acesso de administração, SNMP, senhas, registro e hora.', 'Without the Gaia configuration, the gateway system checks are left out: admin access, SNMP, passwords, logging and time.', 'Sin la configuración de Gaia, quedan fuera las verificaciones del sistema del gateway: acceso de administración, SNMP, contraseñas, registro y hora.'),
      correcao: 'clish -c "show configuration" > gaia.txt',
    });
  }

  if (base) {
    // Administração do gateway alcançável da internet pela política.
    for (const g of GERENCIA) {
      const r = modelo.simular({ origem: IP_INTERNET, destino: 'equipamento', protocolo: 'tcp', porta: g.porta, entrada: 'internet' });
      if (r.decisao !== 'passa' || !r.regra) continue;
      if (g.porta === 23 && !gaia?.achar(/^net-access telnet on/)) continue;
      add({
        id: `CP-GATEWAY-EXPOSTO-${g.id}`, severidade: g.sev,
        titulo: tr(`A política deixa a internet chegar ${g.alvo()} (porta ${g.porta})`, `The policy lets the internet reach ${g.alvo()} (port ${g.porta})`, `La política deja que internet llegue ${g.alvo()} (puerto ${g.porta})`),
        porque: tr(
          `A regra ${r.regra.id} (linha ${r.regra.linha}) aceita esse acesso ao gateway${r.regra.destinoQualquer ? ', porque o destino dela é Any' : ''}. Administração aberta para a internet vira alvo de força bruta e de qualquer falha nova.`,
          `Rule ${r.regra.id} (line ${r.regra.linha}) accepts this access to the gateway${r.regra.destinoQualquer ? ', because its destination is Any' : ''}. Administration open to the internet becomes a target for brute force and any new flaw.`,
          `La regla ${r.regra.id} (línea ${r.regra.linha}) acepta este acceso al gateway${r.regra.destinoQualquer ? ', porque su destino es Any' : ''}. La administración abierta a internet se vuelve blanco de fuerza bruta y de cualquier falla nueva.`),
        evidencia: [linhaDe(modelo, r.regra.linha)],
        correcao: tr(
          `Crie a regra furtiva (stealth) logo depois das regras de administração: origem Any, destino o objeto do gateway, serviço Any, ação Drop, com log.\nmgmt_cli add access-rule layer "${base.camada}" position 1 name "Furtiva" source "Any" destination "<gateway>" service "Any" action "Drop" track.type "Log"\n${publicar}`,
          `Create the stealth rule right after the admin rules: source Any, destination the gateway object, service Any, action Drop, with log.\nmgmt_cli add access-rule layer "${base.camada}" position 1 name "Stealth" source "Any" destination "<gateway>" service "Any" action "Drop" track.type "Log"\n${publicar}`,
          `Crea la regla furtiva (stealth) justo después de las reglas de administración: origen Any, destino el objeto del gateway, servicio Any, acción Drop, con log.\nmgmt_cli add access-rule layer "${base.camada}" position 1 name "Furtiva" source "Any" destination "<gateway>" service "Any" action "Drop" track.type "Log"\n${publicar}`),
      });
    }

    const ativas = modelo.regras.filter((r) => r.ativa);
    if (ativas.length && !ativas.some((r) => r.paraEquipamento && r.acao === 'bloquear' && !r.destinoNegado)) {
      add({
        id: 'CP-SEM-REGRA-FURTIVA', severidade: 'media',
        titulo: tr('Não há regra furtiva protegendo o gateway', 'There is no stealth rule protecting the gateway', 'No hay regla furtiva que proteja al gateway'),
        porque: tr('Nenhuma regra bloqueia o tráfego que tem o próprio gateway como destino. Qualquer regra com destino Any acaba liberando acesso a ele também.', 'No rule drops traffic aimed at the gateway itself. Any rule with destination Any ends up allowing access to it as well.', 'Ninguna regla bloquea el tráfico que tiene al propio gateway como destino. Cualquier regla con destino Any termina permitiendo el acceso a él también.'),
        correcao: tr(`Logo depois das regras de administração: origem Any, destino o gateway, serviço Any, Drop, com log.\n${publicar}`, `Right after the admin rules: source Any, destination the gateway, service Any, Drop, with log.\n${publicar}`, `Justo después de las reglas de administración: origen Any, destino el gateway, servicio Any, Drop, con log.\n${publicar}`),
      });
    }

    const ultima = ativas[ativas.length - 1];
    const ehLimpeza = (r) => r && r.acao === 'bloquear' && faixasEhQualquer(r.origem) && !r.origemNegada && r.destinoQualquer && servicoEhQualquer(r.servicos) && !r.condicoes;
    if (ativas.length && !ehLimpeza(ultima)) {
      add({
        id: 'CP-SEM-LIMPEZA', severidade: 'baixa',
        titulo: tr('A política não termina com uma regra de limpeza', 'The policy does not end with a cleanup rule', 'La política no termina con una regla de limpieza'),
        porque: tr('O Check Point descarta o resto sozinho, mas sem registrar. Uma regra final Any, Any, Any, Drop com log mostra o que está sendo barrado.', 'Check Point drops the rest on its own, but without logging. A final Any, Any, Any, Drop rule with log shows what is being blocked.', 'Check Point descarta el resto por su cuenta, pero sin registrar. Una regla final Any, Any, Any, Drop con log muestra lo que se está bloqueando.'),
        evidencia: [ultima ? linhaDe(modelo, ultima.linha) : null],
        correcao: `mgmt_cli add access-rule layer "${base.camada}" position bottom name "Cleanup" source "Any" destination "Any" service "Any" action "Drop" track.type "Log"\n${publicar}`,
      });
    } else if (ehLimpeza(ultima) && !ultima.log) {
      add({
        id: 'CP-LIMPEZA-SEM-LOG', severidade: 'baixa',
        titulo: tr('A regra de limpeza não registra', 'The cleanup rule does not log', 'La regla de limpieza no registra'),
        porque: tr('Sem log na última regra, tentativas de acesso bloqueadas passam despercebidas.', 'Without logging on the last rule, blocked access attempts go unnoticed.', 'Sin log en la última regla, los intentos de acceso bloqueados pasan desapercibidos.'),
        evidencia: [linhaDe(modelo, ultima.linha)],
        correcao: `mgmt_cli set access-rule layer "${base.camada}" rule-number ${ultima.id} track.type "Log"\n${publicar}`,
      });
    }

    const remoto = [...base.comunidades].some((c) => /remote-access|RemoteAccess/i.test(c));
    if (remoto) {
      add({
        id: 'CP-CVE-2024-24919', severidade: 'media',
        titulo: tr('VPN de acesso remoto em uso: confira o hotfix da CVE-2024-24919', 'Remote access VPN in use: check the CVE-2024-24919 hotfix', 'VPN de acceso remoto en uso: revisa el hotfix de la CVE-2024-24919'),
        porque: tr('Gateways com VPN de acesso remoto ou Mobile Access deixavam ler arquivos do sistema sem login, inclusive hashes de senha. A falha foi explorada em massa em 2024. O arquivo não diz se o hotfix está aplicado.', 'Gateways with remote access VPN or Mobile Access let anyone read system files without login, including password hashes. It was exploited at scale in 2024. The file does not tell whether the hotfix is installed.', 'Los gateways con VPN de acceso remoto o Mobile Access permitían leer archivos del sistema sin login, incluso hashes de contraseñas. La falla se explotó en masa en 2024. El archivo no dice si el hotfix está aplicado.'),
        referencias: ['CVE-2024-24919'],
        correcao: tr('No gateway: cpinfo -y all, e confira se o Jumbo Hotfix tem a correção. Troque as senhas das contas locais se o hotfix entrou depois de maio de 2024.', 'On the gateway: cpinfo -y all, and check that the Jumbo Hotfix includes the fix. Change local account passwords if the hotfix went in after May 2024.', 'En el gateway: cpinfo -y all, y revisa que el Jumbo Hotfix incluya la corrección. Cambia las contraseñas de las cuentas locales si el hotfix se instaló después de mayo de 2024.'),
      });
    }
  }

  if (gaia) {
    const ev = (c) => (c ? linhaDe(modelo, c.linha) : null);
    const clientes = gaia.todos(/^allowed-client /);
    const livre = gaia.achar(/^allowed-client host any-host/);
    if (livre || !clientes.length) {
      add({
        id: 'CP-GAIA-CLIENTES-LIVRES', severidade: 'media',
        titulo: tr('Gaia aceita administração de qualquer endereço', 'Gaia accepts administration from any address', 'Gaia acepta administración desde cualquier dirección'),
        porque: tr('A lista de clientes permitidos (allowed-client) está aberta: o portal web e o SSH do Gaia só dependem da política para não ficarem expostos.', 'The allowed-client list is open: the Gaia web portal and SSH depend only on the policy to stay unexposed.', 'La lista de clientes permitidos (allowed-client) está abierta: el portal web y el SSH de Gaia dependen solo de la política para no quedar expuestos.'),
        evidencia: [ev(livre)],
        correcao: `add allowed-client network ipv4-address <${tr('rede de gerência', 'management network', 'red de gestión')}> mask-length 24\ndelete allowed-client host any-host\nsave config`,
      });
    }
    const telnet = gaia.achar(/^net-access telnet on/);
    if (telnet) {
      add({
        id: 'CP-TELNET', severidade: 'alta',
        titulo: tr('Telnet ligado no Gaia', 'Telnet enabled on Gaia', 'Telnet activo en Gaia'),
        porque: tr('Senha e comandos de administração trafegam sem cifra.', 'Admin password and commands travel unencrypted.', 'La contraseña y los comandos de administración viajan sin cifrar.'),
        evidencia: [ev(telnet)],
        correcao: 'set net-access telnet off\nsave config',
      });
    }
    const agente = gaia.achar(/^snmp agent on/);
    if (agente) {
      const publica = gaia.achar(/^snmp community (public|private) /);
      const v1 = gaia.achar(/^snmp agent-version (any|v1-v2|v1)\b/) ?? (!gaia.achar(/^snmp agent-version v3-Only/i) ? agente : null);
      if (publica || v1) {
        add({
          id: 'CP-SNMP-FRACO', severidade: publica ? 'media' : 'baixa',
          titulo: publica ? tr(`SNMP com a comunidade "${publica.p[2]}"`, `SNMP with the "${publica.p[2]}" community`, `SNMP con la comunidad "${publica.p[2]}"`) : tr('SNMP aceita v1 e v2c', 'SNMP accepts v1 and v2c', 'SNMP acepta v1 y v2c'),
          porque: tr('Com SNMP v1 ou v2c, a comunidade trafega sem cifra e funciona como senha de leitura da configuração de rede.', 'With SNMP v1 or v2c, the community travels unencrypted and works as a read password for the network configuration.', 'Con SNMP v1 o v2c, la comunidad viaja sin cifrar y funciona como contraseña de lectura de la configuración de red.'),
          evidencia: [ev(publica), ev(v1 !== agente ? v1 : null)],
          correcao: `set snmp agent-version v3-Only\nadd snmp usm user <${tr('usuário', 'user', 'usuario')}> security-level authPriv auth-pass-type SHA256 privacy-pass-type AES256\nsave config`,
        });
      }
    }
    const bloqueio = gaia.achar(/^password-controls deny-on-fail enable on/);
    if (!bloqueio) {
      add({
        id: 'CP-SEM-BLOQUEIO-LOGIN', severidade: 'media',
        titulo: tr('Login sem bloqueio por tentativas', 'Login without lockout after failed attempts', 'Login sin bloqueo por intentos'),
        porque: tr('O Gaia vem de fábrica sem bloquear a conta depois de erros de senha: força bruta pode rodar sem limite.', 'Gaia ships without locking the account after wrong passwords: brute force can run without limit.', 'Gaia viene de fábrica sin bloquear la cuenta tras errores de contraseña: la fuerza bruta puede correr sin límite.'),
        evidencia: [ev(gaia.achar(/^password-controls deny-on-fail/))],
        correcao: 'set password-controls deny-on-fail enable on\nset password-controls deny-on-fail failures-allowed 5\nset password-controls deny-on-fail allow-before-unlock 1200\nsave config',
      });
    }
    const tamanho = gaia.achar(/^password-controls min-password-length /);
    const minimo = Number(tamanho?.p[2] ?? 6);
    if (minimo < 8) {
      add({
        id: 'CP-SENHA-CURTA', severidade: 'baixa',
        titulo: tr(`Senha mínima de ${minimo} caracteres`, `Minimum password length of ${minimo} characters`, `Contraseña mínima de ${minimo} caracteres`),
        porque: tr('Senhas curtas caem rápido em força bruta.', 'Short passwords fall quickly to brute force.', 'Las contraseñas cortas caen rápido por fuerza bruta.'),
        evidencia: [ev(tamanho)],
        correcao: 'set password-controls min-password-length 12\nset password-controls complexity 3\nsave config',
      });
    }
    for (const [re, id, rotulo] of [[/^web session-timeout (\d+)/, 'CP-TIMEOUT-WEB', 'web'], [/^inactivity-timeout (\d+)/, 'CP-TIMEOUT-CLI', 'CLI']]) {
      const c = gaia.achar(re);
      const min = Number(c?.resto.match(re)[1] ?? 0);
      if (min <= 15) continue;
      add({
        id, severidade: 'baixa',
        titulo: tr(`Sessão ${rotulo} fica aberta por ${min} minutos`, `${rotulo} session stays open for ${min} minutes`, `La sesión ${rotulo} queda abierta ${min} minutos`),
        porque: tr('Tela de administração esquecida aberta é acesso para quem passar.', 'An admin screen left open is access for whoever walks by.', 'Una pantalla de administración olvidada abierta es acceso para quien pase.'),
        evidencia: [ev(c)],
        correcao: `${id === 'CP-TIMEOUT-WEB' ? 'set web session-timeout 10' : 'set inactivity-timeout 10'}\nsave config`,
      });
    }
    const bash = gaia.achar(/^user \S+ shell \/bin\/bash/);
    if (bash) {
      add({
        id: 'CP-SHELL-BASH', severidade: 'baixa',
        titulo: tr(`Usuário "${bash.p[1]}" entra direto no shell expert`, `User "${bash.p[1]}" logs straight into the expert shell`, `El usuario "${bash.p[1]}" entra directo al shell expert`),
        porque: tr('Com /bin/bash, o login pula o clish e a senha de expert: quem pega essa senha tem o sistema inteiro.', 'With /bin/bash, the login skips clish and the expert password: whoever gets this password owns the whole system.', 'Con /bin/bash, el login se salta clish y la contraseña de expert: quien obtiene esa contraseña tiene el sistema entero.'),
        evidencia: [ev(bash)],
        correcao: `set user ${bash.p[1]} shell /etc/cli.sh\nsave config`,
      });
    }
    if (!gaia.achar(/^syslog log-remote-address /)) {
      add({
        id: 'CP-SEM-SYSLOG', severidade: 'baixa',
        titulo: tr('Logs do sistema Gaia só ficam no gateway', 'Gaia system logs stay only on the gateway', 'Los logs del sistema Gaia solo quedan en el gateway'),
        porque: tr('Os logs de tráfego vão para o servidor de gerência, mas os de login e de sistema do Gaia ficam só no equipamento.', 'Traffic logs go to the management server, but Gaia login and system logs stay only on the device.', 'Los logs de tráfico van al servidor de gestión, pero los de login y de sistema de Gaia quedan solo en el equipo.'),
        correcao: `add syslog log-remote-address <${tr('IP do syslog', 'syslog IP', 'IP del syslog')}> level info\nsave config`,
      });
    }
    if (!gaia.achar(/^ntp server /) || gaia.achar(/^ntp active off/)) {
      add({
        id: 'CP-SEM-NTP', severidade: 'baixa',
        titulo: tr('Relógio sem sincronização', 'Clock not synchronized', 'Reloj sin sincronización'),
        porque: tr('Sem hora certa, os logs não batem com os de outros equipamentos numa investigação.', 'Without the right time, logs do not line up with other devices during an investigation.', 'Sin la hora correcta, los logs no coinciden con los de otros equipos en una investigación.'),
        evidencia: [ev(gaia.achar(/^ntp active off/))],
        correcao: 'set ntp active on\nset ntp server primary pool.ntp.org version 4\nsave config',
      });
    }
  }
  return saida;
}
