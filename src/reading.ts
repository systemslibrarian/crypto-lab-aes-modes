import {
  renderReadingSection,
  withReadingNotes,
  type ReadingData,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';

/** Selected sections of these sources were read for the named exhibits. DOI
 * metadata was checked against Crossref on 10 December 2026; official-source
 * entries have no verified DOI for the cited version. */
export const READING_DATA = {
  papers: {
    aes: {
      doi: '10.6028/nist.fips.197-upd1',
      cite: 'National Institute of Standards and Technology (US), “Advanced Encryption Standard (AES),” FIPS 197, updated 2023',
      short: 'NIST FIPS 197 (2023 update)',
      library: 'CL11485', checkedUtc: '2026-12-10T00:00:00Z',
    },
    modes: {
      doi: '10.6028/nist.sp.800-38a',
      cite: 'M. J. Dworkin, “Recommendation for Block Cipher Modes of Operation: Methods and Techniques,” NIST Special Publication 800-38A, 2001',
      short: 'NIST SP 800-38A',
      library: 'CL11473', checkedUtc: '2026-12-10T00:00:00Z',
    },
    composition: {
      doi: '10.1007/s00145-008-9026-x',
      cite: 'Mihir Bellare and Chanathip Namprempre, “Authenticated Encryption: Relations among Notions and Analysis of the Generic Composition Paradigm,” Journal of Cryptology 21(4), 2008, pp. 469–491',
      short: 'Bellare and Namprempre (Journal of Cryptology 2008)',
      library: 'CL615', checkedUtc: '2026-12-10T00:00:00Z',
    },
    gcm: {
      doi: '10.6028/nist.sp.800-38d',
      cite: 'M. J. Dworkin, “Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC,” NIST Special Publication 800-38D, 2007',
      short: 'NIST SP 800-38D',
      library: 'CL11469', checkedUtc: '2026-12-10T00:00:00Z',
    },
    nonceDisrespect: {
      url: 'https://www.usenix.org/conference/woot16/workshop-program/presentation/bock',
      cite: 'Hanno Böck, Aaron Zauner, Sean Devlin, Juraj Somorovsky and Philipp Jovanovic, “Nonce-Disrespecting Adversaries: Practical Forgery Attacks on GCM in TLS,” 10th USENIX Workshop on Offensive Technologies (WOOT 16), 2016',
      short: 'Böck et al. (WOOT 2016)',
      library: 'CL230', checkedUtc: '2026-12-10T00:00:00Z',
    },
    ccm: {
      doi: '10.6028/nist.sp.800-38c',
      cite: 'M. J. Dworkin, “Recommendation for Block Cipher Modes of Operation: The CCM Mode for Authentication and Confidentiality,” NIST Special Publication 800-38C, 2004, errata update 2007',
      short: 'NIST SP 800-38C',
      library: 'CL18894', checkedUtc: '2026-12-10T00:00:00Z',
    },
    paddingOracle: {
      url: 'https://www.usenix.org/conference/11th-usenix-security-symposium/side-channel-attacks-symmetric-encryption-schemes-case',
      cite: 'John Black and Hector Urtubia, “Side-Channel Attacks on Symmetric Encryption Schemes: The Case for Authenticated Encryption,” 11th USENIX Security Symposium, 2002, pp. 327–338',
      short: 'Black and Urtubia (USENIX Security 2002)',
      library: 'CL1531', checkedUtc: '2026-12-10T00:00:00Z',
    },
    concreteSecurity: {
      doi: '10.1109/SFCS.1997.646128',
      cite: 'M. Bellare, A. Desai, E. Jokipii and P. Rogaway, “A Concrete Security Treatment of Symmetric Encryption,” Proceedings 38th Annual Symposium on Foundations of Computer Science, 1997, pp. 394–403',
      short: 'Bellare, Desai, Jokipii and Rogaway (FOCS 1997)',
      library: 'CL18215', checkedUtc: '2026-12-10T00:00:00Z',
    },
  },
  exhibits: {
    'panel-ecb': [
      { paper: 'aes', why: 'The AES standard defines the fixed 128-bit block transformation used here.' },
      { paper: 'modes', why: 'Section 6.1 defines ECB and the equal-plaintext-block relation the exhibit reveals.' },
    ],
    'panel-cbc': [
      { paper: 'modes', why: 'Section 6.2 and Appendices C–D specify CBC’s unpredictable-IV condition and error propagation.' },
      { paper: 'composition', why: 'Section 4.3 states the assumptions behind independent-key Encrypt-then-MAC over the complete encryption output.' },
      { paper: 'concreteSecurity', why: 'Section 4.3 shows why a predictable next CBC IV enables chosen-plaintext compensation.' },
    ],
    'panel-ctr': [{ paper: 'modes', why: 'Appendix B explains why complete counter blocks must be unique and how reuse repeats keystream.' }],
    'panel-ofb': [{ paper: 'modes', why: 'Section 6.4 traces the feedback chain and requires a unique IV for each execution under a key.' }],
    'panel-cfb': [{ paper: 'modes', why: 'Section 6.3 and Appendix D connect the feedback segment size with error propagation.' }],
    'panel-gcm': [{ paper: 'gcm', why: 'Sections 7–8 and Appendices A–B define the full GHASH input, nonce requirements and finite authentication assurance.' }],
    'forbidden-panel': [
      { paper: 'nonceDisrespect', why: 'Section 3 derives the repeated-mask polynomial and explains why general captures may leave several candidates for H.' },
      { paper: 'gcm', why: 'Appendix A explains that repeating an IV under one key will likely reveal the hash subkey H, after which an adversary can compute a valid tag for any substitute ciphertext and so control the decrypted plaintext.' },
    ],
    'panel-ccm': [{ paper: 'ccm', why: 'Appendix A ties nonce length to the payload limit and defines the associated-data length encodings.' }],
    'panel-oracle': [
      { paper: 'paddingOracle', why: 'Section 3 gives the CBC padding-validity attack and its query-cost improvement.' },
      { paper: 'composition', why: 'The Encrypt-then-MAC result explains why verification must precede decryption and padding handling.' },
    ],
    challenge: [
      { paper: 'modes', why: 'The ECB definition supplies the deterministic repeated-block event used by the distinguisher.' },
      { paper: 'concreteSecurity', why: 'The paper’s real-or-random definition provides a framework to compare with this lab’s separately defined uniform-ciphertext world.' },
    ],
  },
  labels: {
    'panel-ecb': 'ECB', 'panel-cbc': 'CBC', 'panel-ctr': 'CTR', 'panel-ofb': 'OFB',
    'panel-cfb': 'CFB', 'panel-gcm': 'GCM', 'forbidden-panel': 'GCM forbidden attack',
    'panel-ccm': 'CCM', 'panel-oracle': 'Padding oracle', challenge: 'Challenge',
  },
} as const satisfies ReadingData;

export function withReading(id: string, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(READING_DATA, id, card);
}

export function readingSectionMarkup(): string {
  return renderReadingSection(READING_DATA);
}
