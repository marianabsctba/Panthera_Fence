// Relatório em Markdown, com segredos mascarados (a evidência já vem mascarada).

import { SEVERIDADES } from './achado.js';
import { lingua, LOCALE } from './i18n.js';
import { t } from './textos.js';

export function contagem(achados) {
  const c = Object.fromEntries(SEVERIDADES.map((s) => [s, 0]));
  for (const a of achados) c[a.severidade]++;
  return c;
}

export function relatorioMarkdown(resultado, nomeArquivo = '') {
  const { modelo, achados, nota } = resultado;
  const e = modelo.equipamento;
  const c = contagem(achados);
  const data = new Date().toLocaleString(LOCALE[lingua()]);
  const resumo = SEVERIDADES.filter((s) => c[s]).map((s) => `${c[s]} ${t(`sev_${s}`).toLowerCase()}`).join(', ') || t('relNenhum');
  const linhas = [
    `# ${t('relTitulo', { n: e.nome || e.fabricante })}`,
    '',
    `- ${t('relEquip')}: ${e.fabricante}${e.modelo ? ` ${e.modelo}` : ''}${e.versao ? `, ${t('versao', { v: e.versao })}` : ''}`,
    nomeArquivo ? `- ${t('relArquivo')}: ${nomeArquivo}` : null,
    `- ${t('relGerado')}: ${data}`,
    `- ${t('relNota')}: **${t('relNotaValor', { n: nota })}**`,
    `- ${t('relAchados')}: ${resumo}`,
    '',
  ].filter((l) => l !== null);
  for (const a of achados) {
    linhas.push(`## [${t(`sev_${a.severidade}`)}] ${a.titulo}`, '', a.porque, '');
    if (a.evidencia.length) {
      linhas.push(`${t('relEvidencia')}:`, '');
      for (const ev of a.evidencia) linhas.push(`- ${t('linha', { n: ev.linha })}: \`${ev.texto.replace(/`/g, "'")}\``);
      linhas.push('');
    }
    if (a.correcao) linhas.push(`${t('relCorrigir')}:`, '', '```', a.correcao, '```', '');
    if (a.referencias.length) linhas.push(t('referencias', { r: a.referencias.join(', ') }), '');
    linhas.push(`<sub>${a.id}</sub>`, '');
  }
  linhas.push('---', t('relRodape'), '');
  return linhas.join('\n');
}
