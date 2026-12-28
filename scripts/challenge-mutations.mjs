/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/which-attack-lands.ts';
export const testFile = 'src/challenge';

const frame = 'src/challenge/scenario-game.ts';
const byHand = "reproduces every attack that was worked out by hand, with the real exchange";

export const mutations = [
  // The win and lose check.
  { name: 'a game with a wrong prediction is won', owner: 'is won only when every prediction is right', file: frame,
    before: 'won: right === cases.length',
    after: 'won: right >= cases.length - 1' },
  { name: 'a wrong prediction counts as right', owner: "is won in fresh games by the checks of P, and never by a rule that reads keys from names",
    before: "prediction===answer,",
    after: "prediction!==answer," },
  // The lab's own outcome.
  { name: "the replay goes to the old session", owner: byHand,
    before: "const start=does('replay')?first(ctx.p):recorded;",
    after: "const start=recorded;" },
  { name: "the comparison of the keys is turned round", owner: byHand,
    before: "equal(p.key,q.key)?'same key'",
    after: "!equal(p.key,q.key)?'same key'" },
  { name: "R signs the old nonce", owner: byHand,
    before: "signatureInput(def,start,reply.cipher,'P')",
    after: "signatureInput(def,recorded,reply.cipher,'P')" },
];
