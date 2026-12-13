// Verificações que olham só o modelo comum e valem para todos os fabricantes.

import { achado, linhaDe } from '../achado.js';
import { faixaCobre, portasCobrem, lerPortas } from '../rede.js';
import { PORTAS_PERIGOSAS, nomePorta, servicoEhQualquer, faixasEhQualquer } from '../simulador.js';

const ONDE_CORRIGIR = {
  mikrotik: (r) => `/ip firewall filter disable [find where comment="${r.descricao}"]\n# ou edite a regra da linha ${r.linha} no Winbox: IP > Firewall > Filter Rules`,
  fortigate: (r) => `config firewall policy\n    edit ${r.id}\n        set status disable\n    next\nend`,
  pfsense: (r) => `Firewall > Rules > ${r.textoEntrada}: edite ou apague a regra "${r.descricao || r.id}".`,
  sophos: (r) => `Rules and policies > Firewall rules: edite ou desative a regra "${r.id}".`,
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
        titulo: `Regra ${r.descricao ? `"${r.descricao}"` : `da linha ${r.linha}`} aceita qualquer coisa vinda de qualquer lugar`,
        porque: `Origem, destino e serviço estão livres em ${r.textoEntrada}. Na prática, essa regra desliga o firewall para tudo que chega por ali, inclusive da internet.`,
        evidencia: [linhaDe(modelo, r.linha)],
        correcao: corrigir(r),
      });
    } else if (r.daInternet === false) {
      add({
        id: 'GE-SAIDA-LIVRE', severidade: 'baixa',
        titulo: `Regra ${r.descricao ? `"${r.descricao}"` : `da linha ${r.linha}`} deixa a rede interna sair por qualquer porta`,
        porque: 'Liberar só o que a rede usa (web, DNS, e-mail do servidor certo) atrapalha vírus que tentam falar com o atacante por portas incomuns ou mandar spam pela porta 25.',
        evidencia: [linhaDe(modelo, r.linha)],
        correcao: 'Troque "qualquer serviço" pelos serviços que a rede usa, e deixe uma regra final que bloqueia e registra o resto.',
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
          ? `Regra da linha ${tarde.linha} é redundante`
          : `Regra da linha ${tarde.linha} nunca é aplicada`,
        porque: mesma
          ? `A regra da linha ${cedo.linha}, acima dela, já cobre tudo o que ela cobre, com a mesma ação. Regra repetida confunde quem mantém o firewall.`
          : `A regra da linha ${cedo.linha}, acima dela, já cobre tudo o que ela cobre e ${cedo.acao === 'aceitar' ? 'aceita' : 'bloqueia'} antes. Quem escreveu a da linha ${tarde.linha} queria ${tarde.acao === 'aceitar' ? 'aceitar' : 'bloquear'}, e isso não acontece.`,
        evidencia: [linhaDe(modelo, cedo.linha), linhaDe(modelo, tarde.linha)],
        correcao: mesma ? 'Apague a regra de baixo.' : `Suba a regra da linha ${tarde.linha} para antes da regra da linha ${cedo.linha}, ou apague a que não faz mais sentido.`,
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
        ? `Todas as portas de ${n.destinoInterno} estão publicadas na internet`
        : `${perigosas.map(nomePorta).join(', ')} de ${n.destinoInterno} publicado na internet`,
      porque: `${todas ? 'O redirecionamento leva qualquer porta para a máquina interna, como se ela estivesse direto na internet.' : 'Esse serviço é dos mais atacados: força bruta de senha e falhas conhecidas são a entrada mais comum de ransomware em empresas.'}${n.origemRestrita ? ' Pelo menos a origem está restrita.' : ' E qualquer endereço da internet pode tentar.'}`,
      evidencia: [linhaDe(modelo, n.linha)],
      correcao: 'Tire o redirecionamento e publique o acesso por VPN com segundo fator.\nSe não der agora, restrinja a origem ao IP de quem precisa e ligue o IPS nessa regra.',
    });
  }

  // Desativadas, sem log, sem descrição.
  const desativadas = modelo.regras.filter((r) => !r.ativa);
  if (desativadas.length) {
    add({ id: 'GE-REGRAS-DESATIVADAS', severidade: 'info', titulo: `${desativadas.length} regra(s) desativada(s)`, porque: 'Regra desativada esquecida volta a valer com um clique errado. Se não serve mais, apague.', evidencia: desativadas.slice(0, 3).map((r) => linhaDe(modelo, r.linha)), correcao: 'Revise e apague as que não são mais usadas.' });
  }
  const semLog = ativas.filter((r) => r.acao === 'aceitar' && r.daInternet && !r.paraInternet && !r.log);
  if (semLog.length && modelo.fabricante !== 'mikrotik') {
    add({ id: 'GE-SEM-LOG', severidade: 'baixa', titulo: `${semLog.length} regra(s) que aceitam da internet sem registrar`, porque: 'Numa investigação, é o registro dessas regras que mostra quem entrou e quando.', evidencia: semLog.slice(0, 3).map((r) => linhaDe(modelo, r.linha)), correcao: 'Ligue o registro (log) nessas regras.' });
  }
  const semDescricao = ativas.filter((r) => !r.descricao);
  if (ativas.length >= 4 && semDescricao.length / ativas.length > 0.5) {
    add({ id: 'GE-SEM-DESCRICAO', severidade: 'info', titulo: `${semDescricao.length} de ${ativas.length} regras sem descrição`, porque: 'Regra sem comentário vira regra que ninguém tem coragem de apagar.', evidencia: semDescricao.slice(0, 3).map((r) => linhaDe(modelo, r.linha)), correcao: 'Escreva em cada regra para que ela serve e quem pediu.' });
  }
  return saida;
}

