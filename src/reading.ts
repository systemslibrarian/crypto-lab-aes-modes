import {
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. Selected
 * sections of these sources were read for the exhibits named in the label. DOI
 * metadata was checked against Crossref on 10 December 2026; official-source
 * entries have no verified DOI for the cited version. The list is written into
 * index.html and README.md by scripts/reading-sync.mjs (npm run reading:write). */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly catalogId: string | null;
  readonly checkedUtc: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

const CHALLENGE_PART = 'Challenge: ';

/** The entry the Challenge card cites, with the short name its link shows. The
 * card's sentence is the "Challenge:" part that ends the entry's note. */
function challengeEntry(doi: string, short: string): { paper: ReadingPaper; why: string } {
  const record = READING_LIST.find((entry) => entry.doi === doi);
  const at = record?.note.lastIndexOf(CHALLENGE_PART) ?? -1;
  if (!record || at < 0) throw new Error(`The Challenge cites ${doi}; src/reading.json must list it with a "Challenge:" note.`);
  return {
    paper: {
      doi,
      cite: record.citation.replace(/\.$/, ''),
      short,
      library: record.catalogId ?? doi,
      checkedUtc: record.checkedUtc,
    },
    why: record.note.slice(at + CHALLENGE_PART.length),
  };
}

const modes = challengeEntry('10.6028/nist.sp.800-38a', 'NIST SP 800-38A');
const concreteSecurity = challengeEntry('10.1109/SFCS.1997.646128', 'Bellare, Desai, Jokipii and Rogaway (FOCS 1997)');
const CHALLENGE_READING: ReadingData = {
  papers: { modes: modes.paper, concreteSecurity: concreteSecurity.paper },
  exhibits: {
    challenge: [
      { paper: 'modes', why: modes.why },
      { paper: 'concreteSecurity', why: concreteSecurity.why },
    ],
  },
  labels: {},
};

export function withReading(id: 'challenge', card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(CHALLENGE_READING, id, card);
}
