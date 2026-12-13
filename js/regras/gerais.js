// Verificações que olham só o modelo comum e valem para todos os fabricantes.

import { achado, linhaDe } from '../achado.js';
import { faixaCobre, portasCobrem, lerPortas } from '../rede.js';
import { PORTAS_PERIGOSAS, nomePorta, servicoEhQualquer, faixasEhQualquer, casaServico } from '../simulador.js';
import { numeroParaIp } from '../rede.js';
import { tr } from '../i18n.js';

const telaPf = (r) => tr(`Firewall > Rules > ${r.textoEntrada}: edite ou apague a regra "${r.descricao || r.id}".`, `Firewall > Rules > ${r.textoEntrada}: edit or delete rule "${r.descricao || r.id}".`, `Firewall > Rules > ${r.textoEntrada}: edita o borra la regla "${r.descricao || r.id}".`);
const ONDE_CORRIGIR = {
  mikrotik: (r) => `/ip firewall filter disable [find where comment="${r.descricao}"]\n# ${tr(`ou edite a regra da linha ${r.linha} no Winbox: IP > Firewall > Filter Rules`, `or edit the rule on line ${r.linha} in Winbox: IP > Firewall > Filter Rules`, `o edita la regla de la línea ${r.linha} en Winbox: IP > Firewall > Filter Rules`)}`,
  fortigate: (r) => `config firewall policy\n    edit ${r.id}\n        set status disable\n    next\nend`,
  pfsense: telaPf,
  opnsense: telaPf,
  sophos: (r) => tr(`Rules and policies > Firewall rules: edite ou desative a regra "${r.id}".`, `Rules and policies > Firewall rules: edit or turn off rule "${r.id}".`, `Rules and policies > Firewall rules: edita o desactiva la regla "${r.id}".`),
  checkpoint: (r) => `mgmt_cli set access-rule layer "${r.camada ?? 'Network'}" rule-number ${r.id} enabled false\nmgmt_cli publish\n# ${tr('ou no SmartConsole: Security Policies > Access Control, regra', 'or in SmartConsole: Security Policies > Access Control, rule', 'o en SmartConsole: Security Policies > Access Control, regla')} ${r.id}`,
  paloalto: (r) => `configure\nset rulebase security rules "${r.id}" disabled yes\ncommit`,
  ipfire: (r) => tr(`Firewall > Firewall Rules: edite ou desative a regra ${r.chave} (${r.id}).`, `Firewall > Firewall Rules: edit or turn off rule ${r.chave} (${r.id}).`, `Firewall > Firewall Rules: edita o desactiva la regla ${r.chave} (${r.id}).`),
  asa: (r) => `configure terminal\nno ${r.comando}\n# ${tr('ou troque any pelos endereços e portas que precisam passar', 'or replace any with the addresses and ports that need to pass', 'o cambia any por las direcciones y puertos que necesitan pasar')}`,
};

function cobreFaixas(maior, menor) {
  if (faixasEhQualquer(maior)) return true;
  if (faixasEhQualquer(menor)) return false;
  return menor.every((m) => maior.some((g) => faixaCobre(g, m)));
}

function cobreServicos(maior, menor) {
  if (servicoEhQualquer(maior)) return true;
  if (servicoEhQualquer(menor)) return false;
  return menor.every((m) => maior.some((g) => {
    const pg = String(g.protocolo).toLowerCase();
    const pm = String(m.protocolo).toLowerCase();
    const protoOk = pg === pm || (pg === 'tcp/udp' && (pm === 'tcp' || pm === 'udp'));
    if (!protoOk) return false;
    if (!g.portas) return true;
    if (!m.portas) return false;
    return portasCobrem(g.portas, m.portas);
  }));
}

function rebaixar(sev) {
  return { critica: 'alta', alta: 'media', media: 'baixa', baixa: 'baixa', info: 'info' }[sev];
}

const nomeRegra = (r) => (r.descricao ? `"${r.descricao}"` : tr(`da linha ${r.linha}`, `on line ${r.linha}`, `de la línea ${r.linha}`));

export function verificarGerais(modelo) {
  const saida = [];
  const add = (a) => saida.push(achado(a));
  const corrigir = ONDE_CORRIGIR[modelo.fabricante] ?? (() => '');
  const ativas = modelo.regras.filter((r) => r.ativa && !r.ipv6);

  // Regra que libera tudo.
  for (const r of ativas) {
    if (r.acao !== 'aceitar' || r.condicoes || r.origemNegada || r.destinoNegado) continue;
    if (!faixasEhQualquer(r.origem) || !faixasEhQualquer(r.destino) || !servicoEhQualquer(r.servicos)) continue;
    if (r.daInternet) {
      add({
        id: 'GE-REGRA-ABRE-TUDO', severidade: 'critica',
        titulo: tr(`Regra ${nomeRegra(r)} aceita qualquer coisa vinda de qualquer lugar`, `Rule ${nomeRegra(r)} accepts anything from anywhere`, `La regla ${nomeRegra(r)} acepta cualquier cosa desde cualquier lugar`),
        porque: tr(`Origem, destino e serviço estão livres em ${r.textoEntrada}. Na prática, essa regra desliga o firewall para tudo que chega por ali, inclusive da internet.`, `Source, destination and service are wide open on ${r.textoEntrada}. In practice, this rule turns the firewall off for everything coming in there, including from the internet.`, `Origen, destino y servicio están libres en ${r.textoEntrada}. En la práctica, esta regla apaga el firewall para todo lo que entra por ahí, incluso desde internet.`),
        evidencia: [linhaDe(modelo, r.linha)],
        correcao: corrigir(r),
      });
    } else if (r.daInternet === false) {
      add({
        id: 'GE-SAIDA-LIVRE', severidade: 'baixa',
        titulo: tr(`Regra ${nomeRegra(r)} deixa a rede interna sair por qualquer porta`, `Rule ${nomeRegra(r)} lets the internal network out on any port`, `La regla ${nomeRegra(r)} deja salir a la red interna por cualquier puerto`),
        porque: tr('Liberar só o que a rede usa (web, DNS, e-mail do servidor certo) atrapalha vírus que tentam falar com o atacante por portas incomuns ou mandar spam pela porta 25.', 'Allowing only what the network uses (web, DNS, mail from the right server) gets in the way of malware trying to call home on unusual ports or send spam on port 25.', 'Permitir solo lo que la red usa (web, DNS, correo del servidor correcto) estorba a los virus que intentan hablar con el atacante por puertos raros o mandar spam por el puerto 25.'),
        evidencia: [linhaDe(modelo, r.linha)],
        correcao: tr('Troque "qualquer serviço" pelos serviços que a rede usa, e deixe uma regra final que bloqueia e registra o resto.', 'Replace "any service" with the services the network uses, and keep a final rule that blocks and logs the rest.', 'Cambia "cualquier servicio" por los servicios que la red usa, y deja una regla final que bloquee y registre el resto.'),
      });
    }
  }

  // Regras que nunca são alcançadas.
  let sombreadas = 0;
  for (let j = 0; j < ativas.length; j++) {
    const tarde = ativas[j];
    if (tarde.acao === 'outra' || tarde.condicoes.includes('ilegivel')) continue;
    for (let i = 0; i < j; i++) {
      const cedo = ativas[i];
      if (cedo.contexto !== tarde.contexto || cedo.acao === 'outra') continue;
      if (cedo.condicoes.includes('ilegivel')) continue;
      if (cedo.condicoes && cedo.condicoes !== tarde.condicoes) continue;
      if (cedo.origemNegada || cedo.destinoNegado || tarde.origemNegada || tarde.destinoNegado) continue;
      if (cedo.paraEquipamento !== tarde.paraEquipamento) continue;
      if (!cobreFaixas(cedo.origem, tarde.origem) || !cobreFaixas(cedo.destino, tarde.destino) || !cobreServicos(cedo.servicos, tarde.servicos)) continue;
      sombreadas++;
      if (sombreadas > 20) break;
      const mesma = cedo.acao === tarde.acao;
      add({
        id: mesma ? 'GE-REGRA-REDUNDANTE' : 'GE-REGRA-NUNCA-VALE', severidade: mesma ? 'baixa' : 'media',
        titulo: mesma
          ? tr(`Regra da linha ${tarde.linha} é redundante`, `Rule on line ${tarde.linha} is redundant`, `La regla de la línea ${tarde.linha} es redundante`)
          : tr(`Regra da linha ${tarde.linha} nunca é aplicada`, `Rule on line ${tarde.linha} never applies`, `La regla de la línea ${tarde.linha} nunca se aplica`),
        porque: mesma
          ? tr(`A regra da linha ${cedo.linha}, acima dela, já cobre tudo o que ela cobre, com a mesma ação. Regra repetida confunde quem mantém o firewall.`, `The rule on line ${cedo.linha}, above it, already covers everything it covers, with the same action. Repeated rules confuse whoever maintains the firewall.`, `La regla de la línea ${cedo.linha}, arriba de ella, ya cubre todo lo que cubre, con la misma acción. Una regla repetida confunde a quien mantiene el firewall.`)
          : tr(
            `A regra da linha ${cedo.linha}, acima dela, já cobre tudo o que ela cobre e ${cedo.acao === 'aceitar' ? 'aceita' : 'bloqueia'} antes. Quem escreveu a da linha ${tarde.linha} queria ${tarde.acao === 'aceitar' ? 'aceitar' : 'bloquear'}, e isso não acontece.`,
            `The rule on line ${cedo.linha}, above it, already covers everything it covers and ${cedo.acao === 'aceitar' ? 'accepts' : 'blocks'} first. Whoever wrote the one on line ${tarde.linha} wanted to ${tarde.acao === 'aceitar' ? 'accept' : 'block'}, and that never happens.`,
            `La regla de la línea ${cedo.linha}, arriba de ella, ya cubre todo lo que cubre y ${cedo.acao === 'aceitar' ? 'acepta' : 'bloquea'} antes. Quien escribió la de la línea ${tarde.linha} quería ${tarde.acao === 'aceitar' ? 'aceptar' : 'bloquear'}, y eso no pasa.`),
        evidencia: [linhaDe(modelo, cedo.linha), linhaDe(modelo, tarde.linha)],
        correcao: mesma
          ? tr('Apague a regra de baixo.', 'Delete the lower rule.', 'Borra la regla de abajo.')
          : tr(`Suba a regra da linha ${tarde.linha} para antes da regra da linha ${cedo.linha}, ou apague a que não faz mais sentido.`, `Move the rule on line ${tarde.linha} above the rule on line ${cedo.linha}, or delete whichever no longer makes sense.`, `Sube la regla de la línea ${tarde.linha} antes de la regla de la línea ${cedo.linha}, o borra la que ya no tenga sentido.`),
      });
      break;
    }
  }

  // Redirecionamento de porta perigosa.
  for (const n of modelo.nat) {
    if (!n.ativa || !n.daInternet || n.liberado === false) continue;
    const todas = !n.portas || !n.portas.length;
    const perigosas = todas ? [] : Object.keys(PORTAS_PERIGOSAS).map(Number).filter((p) => n.portas.some((f) => p >= f.de && p <= f.ate));
    const internas = lerPortas(String(n.portaInterna).replace(':', '-')) ?? [];
    for (const p of Object.keys(PORTAS_PERIGOSAS).map(Number)) if (internas.some((f) => p >= f.de && p <= f.ate) && !perigosas.includes(p)) perigosas.push(p);
    if (!todas && !perigosas.length) continue;
    let sev = todas ? 'critica' : perigosas.map((p) => PORTAS_PERIGOSAS[p]).sort((a, b) => ['critica', 'alta', 'media'].indexOf(a) - ['critica', 'alta', 'media'].indexOf(b))[0];
    if (n.origemRestrita) sev = rebaixar(sev);
    add({
      id: todas ? 'GE-NAT-TODAS-AS-PORTAS' : 'GE-NAT-PORTA-PERIGOSA', severidade: sev,
      titulo: todas
        ? tr(`Todas as portas de ${n.destinoInterno} estão publicadas na internet`, `Every port of ${n.destinoInterno} is published to the internet`, `Todos los puertos de ${n.destinoInterno} están publicados en internet`)
        : tr(`${perigosas.map(nomePorta).join(', ')} de ${n.destinoInterno} publicado na internet`, `${perigosas.map(nomePorta).join(', ')} of ${n.destinoInterno} published to the internet`, `${perigosas.map(nomePorta).join(', ')} de ${n.destinoInterno} publicado en internet`),
      porque: (todas
        ? tr('O redirecionamento leva qualquer porta para a máquina interna, como se ela estivesse direto na internet.', 'The forward sends any port to the internal machine, as if it were sitting directly on the internet.', 'La redirección lleva cualquier puerto a la máquina interna, como si estuviera directo en internet.')
        : tr('Esse serviço é dos mais atacados: força bruta de senha e falhas conhecidas são a entrada mais comum de ransomware em empresas.', 'This service is among the most attacked: password brute force and known flaws are the most common way ransomware gets into companies.', 'Este servicio es de los más atacados: la fuerza bruta de contraseñas y las fallas conocidas son la entrada más común del ransomware en empresas.'))
        + (n.origemRestrita
          ? tr(' Pelo menos a origem está restrita.', ' At least the source is restricted.', ' Al menos el origen está restringido.')
          : tr(' E qualquer endereço da internet pode tentar.', ' And any address on the internet can try.', ' Y cualquier dirección de internet puede intentarlo.')),
      evidencia: [linhaDe(modelo, n.linha)],
      correcao: tr('Tire o redirecionamento e publique o acesso por VPN com segundo fator.\nSe não der agora, restrinja a origem ao IP de quem precisa e ligue o IPS nessa regra.', 'Remove the forward and publish access through a VPN with a second factor.\nIf that is not possible now, restrict the source to the IP of whoever needs it and turn IPS on for this rule.', 'Quita la redirección y publica el acceso por VPN con segundo factor.\nSi no se puede ahora, restringe el origen a la IP de quien lo necesita y activa el IPS en esa regla.'),
    });
  }

  // Serviço perigoso liberado da internet direto na regra (quem publica pela regra, não por NAT).
  if (modelo.publicaPorRegra) {
    const ordem = ['critica', 'alta', 'media'];
    const cobertoPorNat = (r) => modelo.nat.some((n) => n.daInternet && [n.destinoInterno, n.destinoPublico].filter(Boolean).some((ip) => r.destino.length === 1 && numeroParaIp(r.destino[0].de) === ip && r.destino[0].de === r.destino[0].ate));
    for (const r of ativas) {
      if (r.acao !== 'aceitar' || r.daInternet !== true || r.paraInternet || r.paraEquipamento || faixasEhQualquer(r.destino) || r.destinoNegado) continue;
      if (/ilegivel|app=|vpn=/.test(r.condicoes) || cobertoPorNat(r)) continue;
      const todas = servicoEhQualquer(r.servicos);
      const perigosas = todas ? [] : Object.keys(PORTAS_PERIGOSAS).map(Number).filter((porta) => casaServico(r.servicos, { protocolo: porta === 161 ? 'udp' : 'tcp', porta }));
      if (!todas && !perigosas.length) continue;
      let sev = todas ? 'critica' : perigosas.map((x) => PORTAS_PERIGOSAS[x]).sort((a, b) => ordem.indexOf(a) - ordem.indexOf(b))[0];
      const restrita = !faixasEhQualquer(r.origem) || r.origemNegada;
      if (restrita) sev = rebaixar(sev);
      const alvo = r.textoDestino;
      add({
        id: todas ? 'GE-REGRA-TODAS-AS-PORTAS' : 'GE-REGRA-PORTA-PERIGOSA', severidade: sev,
        titulo: todas
          ? tr(`Regra ${nomeRegra(r)} abre todas as portas de ${alvo} para a internet`, `Rule ${nomeRegra(r)} opens every port of ${alvo} to the internet`, `La regla ${nomeRegra(r)} abre todos los puertos de ${alvo} a internet`)
          : tr(`Regra ${nomeRegra(r)} libera ${perigosas.map(nomePorta).join(', ')} de ${alvo} para a internet`, `Rule ${nomeRegra(r)} allows ${perigosas.map(nomePorta).join(', ')} of ${alvo} from the internet`, `La regla ${nomeRegra(r)} permite ${perigosas.map(nomePorta).join(', ')} de ${alvo} desde internet`),
        porque: (todas
          ? tr('Qualquer serviço da máquina fica acessível, como se ela estivesse direto na internet.', 'Every service on the machine becomes reachable, as if it were sitting directly on the internet.', 'Cualquier servicio de la máquina queda accesible, como si estuviera directo en internet.')
          : tr('Esse serviço é dos mais atacados: força bruta de senha e falhas conhecidas são a entrada mais comum de ransomware em empresas.', 'This service is among the most attacked: password brute force and known flaws are the most common way ransomware gets into companies.', 'Este servicio es de los más atacados: la fuerza bruta de contraseñas y las fallas conocidas son la entrada más común del ransomware en empresas.'))
          + (restrita
            ? tr(' Pelo menos a origem está restrita.', ' At least the source is restricted.', ' Al menos el origen está restringido.')
            : tr(' E qualquer endereço da internet pode tentar.', ' And any address on the internet can try.', ' Y cualquier dirección de internet puede intentarlo.')),
        evidencia: [linhaDe(modelo, r.linha)],
        correcao: `${corrigir(r)}
${tr('Publique o acesso por VPN com segundo fator, ou restrinja a origem a quem precisa.', 'Publish access through a VPN with a second factor, or restrict the source to whoever needs it.', 'Publica el acceso por VPN con segundo factor, o restringe el origen a quien lo necesita.')}`,
      });
    }
  }

  // Desativadas, sem log, sem descrição.
  const desativadas = modelo.regras.filter((r) => !r.ativa);
  if (desativadas.length) {
    add({
      id: 'GE-REGRAS-DESATIVADAS', severidade: 'info',
      titulo: tr(`${desativadas.length} regra(s) desativada(s)`, `${desativadas.length} disabled rule(s)`, `${desativadas.length} regla(s) desactivada(s)`),
      porque: tr('Regra desativada esquecida volta a valer com um clique errado. Se não serve mais, apague.', 'A forgotten disabled rule comes back with one wrong click. If it is no longer needed, delete it.', 'Una regla desactivada olvidada vuelve a valer con un clic equivocado. Si ya no sirve, bórrala.'),
      evidencia: desativadas.slice(0, 3).map((r) => linhaDe(modelo, r.linha)),
      correcao: tr('Revise e apague as que não são mais usadas.', 'Review them and delete the ones no longer used.', 'Revísalas y borra las que ya no se usan.'),
    });
  }
  const semLog = ativas.filter((r) => r.acao === 'aceitar' && r.daInternet && !r.paraInternet && !r.log);
  if (semLog.length && modelo.fabricante !== 'mikrotik') {
    add({
      id: 'GE-SEM-LOG', severidade: 'baixa',
      titulo: tr(`${semLog.length} regra(s) que aceitam da internet sem registrar`, `${semLog.length} rule(s) accepting from the internet without logging`, `${semLog.length} regla(s) que aceptan desde internet sin registrar`),
      porque: tr('Numa investigação, é o registro dessas regras que mostra quem entrou e quando.', 'During an investigation, the log of these rules is what shows who came in and when.', 'En una investigación, el registro de estas reglas es lo que muestra quién entró y cuándo.'),
      evidencia: semLog.slice(0, 3).map((r) => linhaDe(modelo, r.linha)),
      correcao: tr('Ligue o registro (log) nessas regras.', 'Turn logging on for these rules.', 'Activa el registro (log) en esas reglas.'),
    });
  }
  const semDescricao = ativas.filter((r) => !r.descricao);
  if (ativas.length >= 4 && semDescricao.length / ativas.length > 0.5) {
    add({
      id: 'GE-SEM-DESCRICAO', severidade: 'info',
      titulo: tr(`${semDescricao.length} de ${ativas.length} regras sem descrição`, `${semDescricao.length} of ${ativas.length} rules without a description`, `${semDescricao.length} de ${ativas.length} reglas sin descripción`),
      porque: tr('Regra sem comentário vira regra que ninguém tem coragem de apagar.', 'A rule without a comment becomes a rule nobody dares to delete.', 'Una regla sin comentario se vuelve una regla que nadie se atreve a borrar.'),
      evidencia: semDescricao.slice(0, 3).map((r) => linhaDe(modelo, r.linha)),
      correcao: tr('Escreva em cada regra para que ela serve e quem pediu.', 'Write on each rule what it is for and who asked for it.', 'Escribe en cada regla para qué sirve y quién la pidió.'),
    });
  }
  return saida;
}

