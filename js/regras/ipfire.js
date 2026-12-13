// Verificações do IPFire 2.x.

import { achado, linhaDe } from '../achado.js';
import { IP_INTERNET } from '../rede.js';
import { tr } from '../i18n.js';

export function verificarIpfire(modelo) {
  const { remoto, fw, eth } = modelo.bruto;
  const saida = [];
  const add = (a) => saida.push(achado(a));
  const ev = (cfg, k) => (cfg.linhas[k] ? linhaDe(modelo, cfg.linhas[k]) : null);
  const daInternet = (protocolo, porta) => {
    const r = modelo.simular({ origem: IP_INTERNET, destino: 'equipamento', protocolo, porta, entrada: 'RED' });
    return r.decisao === 'passa' && r.cadeia === 'input' ? r : null;
  };
  const telaRegras = (r) => tr(`Firewall > Firewall Rules: desative ou restrinja a origem da regra ${r.chave} (${r.id}).`, `Firewall > Firewall Rules: turn off rule ${r.chave} (${r.id}) or restrict its source.`, `Firewall > Firewall Rules: desactiva la regla ${r.chave} (${r.id}) o restringe su origen.`);
  const useVpn = tr('Para administrar de fora, use a VPN (WireGuard, OpenVPN ou IPsec) e entre pela GREEN.', 'To manage from outside, use the VPN (WireGuard, OpenVPN or IPsec) and come in through GREEN.', 'Para administrar desde afuera, usa la VPN (WireGuard, OpenVPN o IPsec) y entra por GREEN.');

  if (!eth.RED_TYPE && !eth.RED_ADDRESS) {
    add({
      id: 'IF-SEM-ETHERNET', severidade: 'info',
      titulo: tr('O backup não trouxe a configuração das zonas', 'The backup did not include the zone configuration', 'El backup no trajo la configuración de las zonas'),
      porque: tr('Sem ethernet/settings, as redes GREEN, ORANGE e BLUE ficam sem endereço e algumas regras não dão para avaliar.', 'Without ethernet/settings, the GREEN, ORANGE and BLUE networks have no addresses and some rules cannot be evaluated.', 'Sin ethernet/settings, las redes GREEN, ORANGE y BLUE quedan sin dirección y algunas reglas no se pueden evaluar.'),
    });
  }

  // SSH.
  const sshLigado = remoto.ENABLE_SSH === 'on';
  const portaSsh = remoto.SSH_PORT === 'on' ? 22 : 222;
  const senhas = remoto.ENABLE_SSH_PASSWORDS !== 'off';
  if (sshLigado) {
    const r = daInternet('tcp', portaSsh);
    if (r) {
      add({
        id: 'IF-SSH-WAN', severidade: senhas ? 'alta' : 'media',
        titulo: tr(`SSH do IPFire aberto para a internet (porta ${portaSsh})`, `IPFire SSH open to the internet (port ${portaSsh})`, `SSH de IPFire abierto a internet (puerto ${portaSsh})`),
        porque: senhas
          ? tr(`A regra ${r.regra.id} deixa a RED chegar no SSH, e ele aceita senha: robôs tentam o tempo todo, inclusive na porta 222.`, `Rule ${r.regra.id} lets RED reach SSH, and it accepts passwords: bots try all the time, port 222 included.`, `La regla ${r.regra.id} deja que RED llegue al SSH, y acepta contraseña: los robots lo intentan todo el tiempo, incluso en el puerto 222.`)
          : tr(`A regra ${r.regra.id} deixa a RED chegar no SSH. Pelo menos só aceita chave.`, `Rule ${r.regra.id} lets RED reach SSH. At least it only accepts keys.`, `La regla ${r.regra.id} deja que RED llegue al SSH. Al menos solo acepta clave.`),
        evidencia: [linhaDe(modelo, r.regra.linha), ev(remoto, 'ENABLE_SSH')],
        correcao: `${telaRegras(r.regra)}\n${useVpn}`,
      });
    }
    if (senhas) {
      add({
        id: 'IF-SSH-SENHA', severidade: 'baixa',
        titulo: tr('SSH aceita login por senha', 'SSH accepts password login', 'SSH acepta login con contraseña'),
        porque: tr('Chave é bem mais difícil de roubar ou adivinhar do que senha.', 'A key is much harder to steal or guess than a password.', 'Una clave es mucho más difícil de robar o adivinar que una contraseña.'),
        evidencia: [ev(remoto, 'ENABLE_SSH_PASSWORDS'), ev(remoto, 'ENABLE_SSH')],
        correcao: tr('System > SSH Access: desligue a autenticação por senha (cadastre sua chave antes).', 'System > SSH Access: turn off password authentication (add your key first).', 'System > SSH Access: desactiva la autenticación por contraseña (registra tu clave antes).'),
      });
    }
    if (remoto.ENABLE_SSH_PORTFW === 'on') {
      add({
        id: 'IF-SSH-TUNEL', severidade: 'baixa',
        titulo: tr('SSH permite túnel (TCP forwarding)', 'SSH allows tunnels (TCP forwarding)', 'SSH permite túneles (TCP forwarding)'),
        porque: tr('Quem entra no SSH consegue abrir caminho para qualquer máquina interna, passando por fora das regras do firewall.', 'Whoever logs in to SSH can open a path to any internal machine, bypassing the firewall rules.', 'Quien entra al SSH puede abrir camino a cualquier máquina interna, por fuera de las reglas del firewall.'),
        evidencia: [ev(remoto, 'ENABLE_SSH_PORTFW')],
        correcao: tr('System > SSH Access: desligue o TCP forwarding.', 'System > SSH Access: turn off TCP forwarding.', 'System > SSH Access: desactiva el TCP forwarding.'),
      });
    }
  }

  // Interface web (444) e porta qualquer.
  const web = daInternet('tcp', 444);
  if (web) {
    add({
      id: 'IF-WEB-WAN', severidade: 'alta',
      titulo: tr('Tela de administração do IPFire aberta para a internet (porta 444)', 'IPFire administration page open to the internet (port 444)', 'Pantalla de administración de IPFire abierta a internet (puerto 444)'),
      porque: tr(`A regra ${web.regra.id} deixa a RED chegar na porta 444. A tela de login vira alvo de força bruta e de qualquer falha nova.`, `Rule ${web.regra.id} lets RED reach port 444. The login page becomes a target for brute force and any new flaw.`, `La regla ${web.regra.id} deja que RED llegue al puerto 444. La pantalla de login se vuelve blanco de fuerza bruta y de cualquier falla nueva.`),
      evidencia: [linhaDe(modelo, web.regra.linha)],
      correcao: `${telaRegras(web.regra)}\n${useVpn}`,
    });
  }
  const tudo = daInternet('tcp', 51413);
  if (tudo) {
    add({
      id: 'IF-ENTRADA-ABERTA', severidade: 'critica',
      titulo: tr('O IPFire aceita conexão da internet em qualquer porta', 'IPFire accepts connections from the internet on any port', 'IPFire acepta conexiones de internet en cualquier puerto'),
      porque: tr(`A regra ${tudo.regra.id} libera a RED para o próprio IPFire sem limitar o serviço. Tudo o que estiver ouvindo no firewall fica exposto.`, `Rule ${tudo.regra.id} opens IPFire itself to RED without limiting the service. Everything listening on the firewall is exposed.`, `La regla ${tudo.regra.id} abre IPFire a RED sin limitar el servicio. Todo lo que escuche en el firewall queda expuesto.`),
      evidencia: [linhaDe(modelo, tudo.regra.linha)],
      correcao: telaRegras(tudo.regra),
    });
  }

  // Política de encaminhamento.
  if (fw.POLICY === 'MODE2') {
    add({
      id: 'IF-ENCAMINHAMENTO-LIBERADO', severidade: 'baixa',
      titulo: tr('Política de encaminhamento liberada', 'Forward policy set to allowed', 'Política de reenvío permitida'),
      porque: tr('As redes internas saem para qualquer destino e porta sem regra. Liberar só o que a rede usa atrapalha vírus que tentam falar com o atacante.', 'Internal networks go out to any destination and port with no rule. Allowing only what the network uses gets in the way of malware calling home.', 'Las redes internas salen a cualquier destino y puerto sin regla. Permitir solo lo que la red usa estorba a los virus que intentan hablar con el atacante.'),
      evidencia: [ev(fw, 'POLICY')],
      correcao: tr('Firewall > Firewall Options > Policy: Forward = Blocked, e crie regras para o que a rede precisa (web, DNS, e-mail).', 'Firewall > Firewall Options > Policy: Forward = Blocked, and create rules for what the network needs (web, DNS, mail).', 'Firewall > Firewall Options > Policy: Forward = Blocked, y crea reglas para lo que la red necesita (web, DNS, correo).'),
    });
  }
  if (fw.POLICY1 === 'MODE2') {
    add({
      id: 'IF-SAIDA-LIBERADA', severidade: 'info',
      titulo: tr('O próprio IPFire sai para qualquer lugar', 'IPFire itself can reach anywhere', 'IPFire mismo sale a cualquier lugar'),
      porque: tr('A política de saída do firewall está liberada. É o padrão, mas restringir dificulta o uso do equipamento se ele for invadido.', 'The firewall outgoing policy is allowed. That is the default, but restricting it makes a compromised device harder to use.', 'La política de salida del firewall está permitida. Es el valor por defecto, pero restringirla dificulta el uso del equipo si es invadido.'),
      evidencia: [ev(fw, 'POLICY1')],
      correcao: 'Firewall > Firewall Options > Policy: Outgoing = Blocked',
    });
  }
  return saida;
}
