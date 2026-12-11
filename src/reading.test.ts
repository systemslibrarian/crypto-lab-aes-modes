import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { readingEntries, renderReadingSection } from 'crypto-lab-hidden-bit/experiments';
import { READING_DATA } from './reading';

const html = readFileSync(resolve('index.html'), 'utf8');
const expectedDois = [
  '10.6028/nist.fips.197-upd1',
  '10.6028/nist.sp.800-38a',
  '10.1007/s00145-008-9026-x',
  '10.6028/nist.sp.800-38d',
  '10.6028/nist.sp.800-38c',
  '10.1109/SFCS.1997.646128',
];

describe('Further reading data', () => {
  it('pins the reviewed DOI set and renders it in data order', () => {
    const papers = readingEntries(READING_DATA).map((entry) => entry.paper);
    expect(papers.flatMap((paper) => paper.doi ? [paper.doi] : [])).toEqual(expectedDois);
    const markup = renderReadingSection(READING_DATA);
    let previous = -1;
    for (const doi of expectedDois) {
      const at = markup.indexOf(`doi:${doi}`);
      expect(at).toBeGreaterThan(previous);
      previous = at;
    }
  });

  it('names only real exhibit ids and keeps challenge card notes free of decimal fractions', () => {
    for (const id of Object.keys(READING_DATA.exhibits)) {
      expect(html).toContain(`id="${id}"`);
    }
    for (const entry of READING_DATA.exhibits.challenge) {
      expect(entry.why).not.toMatch(/\b\d+\.\d+\b/);
    }
  });
});
