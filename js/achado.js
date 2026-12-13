// Achado: o que o auditor encontrou, com gravidade, evidência e correção.

export const SEVERIDADES = ['critica', 'alta', 'media', 'baixa', 'info'];
export const PESO = { critica: 25, alta: 10, media: 4, baixa: 1, info: 0 };

export function achado({ id, severidade, titulo, porque, evidencia = [], correcao = '', referencias = [] }) {
  if (!SEVERIDADES.includes(severidade)) throw new Error(`gravidade desconhecida: ${severidade}`);
  return { id, severidade, titulo, porque, evidencia: evidencia.filter(Boolean), correcao, referencias };
}

// Evidência a partir do número da linha (começa em 1).
// Em XML, a evidência junta o elemento inteiro numa linha só.
export function linhaDe(modelo, linha) {
  if (!linha || !modelo.linhas[linha - 1]) return null;
  // Quando a linha sozinha não diz nada (JSON), o leitor deixa um resumo da regra.
  const resumo = modelo.resumos?.get(linha);
  if (resumo) return { linha, texto: mascarar(resumo) };
  const fim = modelo.fimDaLinha?.get(linha) ?? linha;
  let texto = modelo.linhas.slice(linha - 1, Math.min(fim, linha + 15)).map((l) => l.trim()).join(' ');
  texto = texto.replace(/<!\[CDATA\[(.*?)\]\]>/g, '$1').replace(/>\s+</g, '><');
  if (texto.length > 320) texto = `${texto.slice(0, 317)}...`;
  return { linha, texto: mascarar(texto) };
}

const SEGREDO = /((?:password-hash|phash|password|passwd|psksecret|pre-shared-key|preshared-key|wpa-pre-shared-key|wpa2-pre-shared-key|passphrase|secret|community|auth-password|authentication-password|encryption-password|private-key|key|psk|bcrypt-hash|sha512-hash|md5-hash|rocommunity|rwcommunity|Password|PreSharedKey|SharedSecret)\s*(?:=|\s|>)\s*)(ENC\s+)?("[^"]*"|'[^']*'|[^\s<"']+)/g;

// Esconde segredos, deixando o começo para a pessoa reconhecer.
export function mascarar(texto) {
  return String(texto).replace(SEGREDO, (tudo, chave, enc = '', valor) => {
    const limpo = valor.replace(/^["']|["']$/g, '');
    if (!limpo || /^(yes|no|enable|disable|none|set|add|edit|\[)$/i.test(limpo)) return tudo;
    const visivel = limpo.length > 8 ? limpo.slice(0, 2) : '';
    return `${chave}${enc}${visivel}••••••`;
  });
}

export function nota(achados) {
  const total = achados.reduce((s, a) => s + PESO[a.severidade], 0);
  return Math.max(0, 100 - total);
}

export function ordenar(achados) {
  return [...achados].sort((a, b) => SEVERIDADES.indexOf(a.severidade) - SEVERIDADES.indexOf(b.severidade));
}
