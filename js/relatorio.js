// Relatório em Markdown, com segredos mascarados (a evidência já vem mascarada).

import { NOME_SEVERIDADE, SEVERIDADES } from './achado.js';

export function contagem(achados) {
  const c = Object.fromEntries(SEVERIDADES.map((s) => [s, 0]));
  for (const a of achados) c[a.severidade]++;
  return c;
}

export function relatorioMarkdown(resultado, nomeArquivo = '') {
  const { modelo, achados, nota } = resultado;
  const e = modelo.equipamento;
  const c = contagem(achados);
  const data = new Date().toLocaleString('pt-BR');
  const linhas = [
    `# Panthera Fence: relatório de ${e.nome || e.fabricante}`,
    '',
    `- Equipamento: ${e.fabricante}${e.modelo ? ` ${e.modelo}` : ''}${e.versao ? `, versão ${e.versao}` : ''}`,
    nomeArquivo ? `- Arquivo: ${nomeArquivo}` : null,
    `- Gerado em: ${data}`,
    `- Nota: **${nota} de 100**`,
    `- Achados: ${SEVERIDADES.filter((s) => c[s]).map((s) => `${c[s]} ${NOME_SEVERIDADE[s].toLowerCase()}`).join(', ') || 'nenhum'}`,
    '',
  ].filter((l) => l !== null);
  for (const a of achados) {
    linhas.push(`## [${NOME_SEVERIDADE[a.severidade]}] ${a.titulo}`, '', a.porque, '');
    if (a.evidencia.length) {
      linhas.push('Evidência:', '');
      for (const ev of a.evidencia) linhas.push(`- linha ${ev.linha}: \`${ev.texto.replace(/`/g, "'")}\``);
      linhas.push('');
    }
    if (a.correcao) linhas.push('Como corrigir:', '', '```', a.correcao, '```', '');
    if (a.referencias.length) linhas.push(`Referências: ${a.referencias.join(', ')}`, '');
    linhas.push(`<sub>${a.id}</sub>`, '');
  }
  linhas.push('---', 'Gerado pelo Panthera Fence. O arquivo de configuração foi lido no navegador e não saiu do computador.', '');
  return linhas.join('\n');
}
