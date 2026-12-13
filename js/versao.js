// Comparação de versões no formato "7.2.5", "6.48.6", "19.5.3".

export function partes(v) {
  return String(v).match(/\d+/g)?.map(Number) ?? [];
}

export function comparar(a, b) {
  const x = partes(a);
  const y = partes(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = (x[i] ?? 0) - (y[i] ?? 0);
    if (d) return d < 0 ? -1 : 1;
  }
  return 0;
}

// faixas: [[de, ate]] inclusivas. A versão está em alguma delas?
export function dentro(v, faixas) {
  return faixas.some(([de, ate]) => comparar(v, de) >= 0 && comparar(v, ate) <= 0);
}
