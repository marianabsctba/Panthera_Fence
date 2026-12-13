// Língua atual. Os achados são escritos com tr(pt, en, es) no momento da análise.

export const LINGUAS = ['pt', 'en', 'es'];
export const LOCALE = { pt: 'pt-BR', en: 'en', es: 'es' };

let atual = 'pt';

export function lingua() {
  return atual;
}

export function definirLingua(l) {
  if (LINGUAS.includes(l)) atual = l;
  return atual;
}

export function tr(pt, en, es) {
  if (atual === 'en') return en ?? pt;
  if (atual === 'es') return es ?? en ?? pt;
  return pt;
}

// "linha 12" na língua atual, usado nos passos da simulação.
export function lin(n) {
  return tr(`linha ${n}`, `line ${n}`, `línea ${n}`);
}

// "qualquer" para mostrar nas tabelas de regras.
export function qualquer() {
  return tr('qualquer', 'any', 'cualquiera');
}
