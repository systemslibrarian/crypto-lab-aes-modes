import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { READING_LIST, withReading } from './reading';

const html = readFileSync(resolve('index.html'), 'utf8');
const expectedDois = [
  '10.6028/nist.fips.197-upd1',
  '10.6028/nist.sp.800-38a',
  '10.1007/s00145-008-9026-x',
  '10.1007/978-3-540-30556-9_27',
  '10.6028/nist.sp.800-38d',
  '10.1016/j.ipl.2010.04.011',
  '10.6028/nist.sp.800-38c',
  '10.1145/3133956.3134027',
  '10.1007/3-540-46035-7_35',
  '10.1109/sp.2013.42',
  '10.1109/SFCS.1997.646128',
];
/** The panel each exhibit name in a label or note stands for. */
const EXHIBIT_IDS: Readonly<Record<string, string>> = {
  ECB: 'panel-ecb', CBC: 'panel-cbc', CTR: 'panel-ctr', OFB: 'panel-ofb', CFB: 'panel-cfb',
  GCM: 'panel-gcm', 'GCM forbidden attack': 'forbidden-panel', 'GF(2^128)': 'panel-gf128', CCM: 'panel-ccm',
  'Padding oracle': 'panel-oracle', Challenge: 'challenge',
};
const SECONDARY = 'Secondary explanation';

/** The generated Further reading block of a file, between its two markers. */
function generatedBlock(file: string): string {
  const text = readFileSync(resolve(file), 'utf8');
  const start = text.indexOf('<!-- BEGIN GENERATED FURTHER READING -->');
  const end = text.indexOf('<!-- END GENERATED FURTHER READING -->');
  expect(start, file).toBeGreaterThan(-1);
  expect(end, file).toBeGreaterThan(start);
  return text.slice(start, end);
}

describe('Further reading data', () => {
  it('pins the reviewed DOI set and renders it in data order', () => {
    expect(READING_LIST.flatMap((entry) => entry.doi ? [entry.doi] : [])).toEqual(expectedDois);
    for (const file of ['index.html', 'README.md']) {
      const markup = generatedBlock(file);
      let previous = -1;
      for (const doi of expectedDois) {
        const at = markup.indexOf(`doi:${doi}`);
        expect(at, `${file}: ${doi}`).toBeGreaterThan(previous);
        previous = at;
      }
    }
  });

  it('names only real exhibit ids and keeps challenge card notes free of decimal fractions', () => {
    const named = new Set<string>();
    for (const entry of READING_LIST) {
      if (entry.label === SECONDARY) continue;
      const exhibits = entry.label.split(', ');
      // The note explains each exhibit its label names, in the same order.
      let previous = -1;
      for (const exhibit of exhibits) {
        named.add(exhibit);
        const at = entry.note.indexOf(`${exhibit}: `);
        expect(at, `${entry.label}: ${exhibit}`).toBeGreaterThan(previous);
        previous = at;
      }
    }
    expect([...named].sort()).toEqual(Object.keys(EXHIBIT_IDS).sort());
    for (const id of Object.values(EXHIBIT_IDS)) {
      expect(html).toContain(`id="${id}"`);
    }
    const card = withReading('challenge', { construction: 'c', game: 'g', budget: 'b', predict: 'p' });
    expect(card.notes).toEqual([
      'Read: M. J. Dworkin, “Recommendation for Block Cipher Modes of Operation: Methods and Techniques,” NIST Special Publication 800-38A, 2001. The ECB definition supplies the deterministic repeated-block event used by the distinguisher.',
      'Read: M. Bellare, A. Desai, E. Jokipii and P. Rogaway, “A Concrete Security Treatment of Symmetric Encryption,” Proceedings 38th Annual Symposium on Foundations of Computer Science, 1997, pp. 394–403. The paper’s real-or-random definition provides a framework to compare with this lab’s separately defined uniform-ciphertext world.',
    ]);
    expect(card.links).toEqual([
      { href: 'https://doi.org/10.6028/nist.sp.800-38a', label: 'NIST SP 800-38A, via its DOI' },
      { href: 'https://doi.org/10.1109/SFCS.1997.646128', label: 'Bellare, Desai, Jokipii and Rogaway (FOCS 1997), via its DOI' },
    ]);
    for (const entry of READING_LIST.filter(({ label }) => label.split(', ').includes('Challenge'))) {
      expect(entry.note.slice(entry.note.lastIndexOf('Challenge: '))).not.toMatch(/\b\d+\.\d+\b/);
    }
  });
});
