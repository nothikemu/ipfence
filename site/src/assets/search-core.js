// Searching the manual. Runs in the browser and in the tests; talks to nothing.

const terms = (query) => query.toLowerCase().split(/\s+/).filter(Boolean);

const count = (haystack, needle, limit) => {
  let found = 0;
  for (let at = haystack.indexOf(needle); at >= 0 && found < limit; at = haystack.indexOf(needle, at + needle.length)) {
    found++;
  }
  return found;
};

/** Sections containing every word of the query, best first. */
export function search(index, query, limit = 40) {
  const words = terms(query);
  if (!words.length) return [];
  const results = [];
  index.forEach((entry, order) => {
    const heading = entry.heading.toLowerCase();
    const page = entry.page.toLowerCase();
    const body = entry.text.toLowerCase();
    let score = 0;
    for (const word of words) {
      if (!heading.includes(word) && !page.includes(word) && !body.includes(word)) return;
      if (heading === word) score += 30;
      if (heading.includes(word)) score += 20;
      if (page.includes(word)) score += 8;
      score += count(body, word, 5);
    }
    results.push({ ...entry, score, order });
  });
  results.sort((a, b) => b.score - a.score || a.order - b.order);
  return results.slice(0, limit);
}

/** A short extract around the first match, split into plain and marked parts. */
export function snippet(text, words, width = 180) {
  const lower = text.toLowerCase();
  const wanted = words.map((w) => w.toLowerCase()).filter(Boolean);
  const hits = wanted.map((w) => lower.indexOf(w)).filter((i) => i >= 0);
  const first = hits.length ? Math.min(...hits) : 0;
  const start = Math.max(0, Math.min(first - Math.floor(width / 3), text.length - width));
  const cut = text.slice(start, start + width);
  const lowerCut = cut.toLowerCase();

  const parts = [];
  if (start > 0) parts.push({ text: "…", mark: false });
  let at = 0;
  while (at < cut.length) {
    let next = -1;
    let length = 0;
    for (const word of wanted) {
      const i = lowerCut.indexOf(word, at);
      if (i >= 0 && (next < 0 || i < next || (i === next && word.length > length))) {
        next = i;
        length = word.length;
      }
    }
    if (next < 0) break;
    if (next > at) parts.push({ text: cut.slice(at, next), mark: false });
    parts.push({ text: cut.slice(next, next + length), mark: true });
    at = next + length;
  }
  if (at < cut.length) parts.push({ text: cut.slice(at), mark: false });
  if (start + width < text.length) parts.push({ text: "…", mark: false });
  return parts;
}
