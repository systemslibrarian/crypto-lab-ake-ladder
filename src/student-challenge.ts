import starter from '../python/starters/which_attack_lands.py?raw';
import solution from '../python/solutions/which_attack_lands.py?raw';
import { mountScenarioPanel } from './challenge/panel';
import { createWhichAttackLandsGame } from './challenge/which-attack-lands';

export function mountAkeLadderChallenge(panel: HTMLElement): void {
  mountScenarioPanel(panel, {
    lab: 'ake-ladder',
    level: 'Advanced',
    goal: 'Predict how an attack on a weakened key exchange ends: does P stop it, and if not, do P and Q still have the same key?',
    intro:
      'In exhibit 2 you removed one protection, and the matching attack worked every time. In this game the protocols lack one to three protections, and the attack does not always use the hole. You write the checks of P as a program. Then the lab runs every exchange with real keys and signatures and compares the two session keys.',
    rules:
      'Every game has 8 new cases. Each of the three endings appears at least twice. There are 2,940 possible lists of answers and all are equally likely, so guessing wins about 1 game in 2,940. You win a game when all 8 predictions are right. An exception, a wrong return type or a timeout stops the run as an error, and an error is never counted as a win.',
    exercise: {
      id: 'which-attack-lands',
      label: 'Judge eight attacks',
      description:
        'Each case is a version of AKE1 with some protections missing, and an attacker who does one or more things to the messages. P goes through its checks and then rejects or accepts the reply. Your program must say how each case ends, and whether P and Q then have the same session key.',
      inputHint:
        'Return a list of 8 texts, in the order of "cases": "rejected", "same key" or "different keys".',
      apiHint:
        'def predict(scenario) -> list[str]. Call scenario.info() with nothing between the parentheses. It returns a dictionary with "cases", a list of 8 dictionaries. "signed" is the list of the fields under the signature, some of "r", "c" and "idP". "encrypted" is what c holds: ["k", "idQ"], ["k"] or ["k", "r"]. "cipher" is "AES-GCM" or "AES-CTR". "attack" is the list of the attacker’s steps. "show_R_to_Q": Q gets P’s r and P’s encryption key, but with a certificate in the name of R. "replay": P has started a new session with a new r and gets the reply of the earlier session. "new_c": the attacker encrypts a key of its own for P and writes next to it what P expects, the name Q or P’s r. "flip_idQ": the encrypted name inside c is changed from Q to R. "sign_as_R": Q’s certificate and signature are replaced by those of R, and R signs the values that P will check.',
      explanation:
        'The success rate is the percentage of fresh games for which all your predictions were right. The result is about these five tricks and these checks. It does not prove that the full protocol is secure. A proof must cover every attacker, not only the tricks of a list.',
      card: {
        construction:
          'P sends r. Q makes a key k and answers with c, with a signature on some fields, and with its certificate. P checks the signature with the key on the certificate, using its own r, the c that arrived and its own name P. Then it checks the tag of c, if there is one. Then it compares idQ with the name on the certificate, or the r inside c with its own r.',
        game: 'R is a registered user with a genuine certificate, but it works for the attacker. P accepts every genuine certificate and believes the name on it. The attacker controls the network, but it has no secret key of P or Q. "same key" means that P’s key is the one that Q made for this reply, also when the reply is an old one.',
        budget: 'Reading the scenario is free, and you may do it up to 8 times. You get one list of answers per game.',
        predict:
          'Suppose that c holds only k, without a name, and that the signature covers everything. The attacker replaces Q’s signature with one by R. Before you run anything, decide what P does, whom P then believes to be its partner, and whether P and Q have the same key.',
        notes: [
          '"same key" does not mean "safe". P and Q can have the same key and be wrong about the names, or the key can be an old one.',
          'A protocol with all protections rejects every attack in this game.',
          'In every game, each of the three endings appears at least twice.',
        ],
        links: [
          { href: 'https://crypto.stanford.edu/~dabo/cryptobook/BonehShoup_0_6.pdf', label: 'Boneh and Shoup, chapter 21: AKE1 and its insecure variations' },
          { href: 'https://doi.org/10.1145/501978.501981', label: 'Kaliski 2001, a key exchange where the names go wrong' },
        ],
      },
      starter,
      solution,
      solutionTitle: 'Three checks, then one question about the key',
      prediction: 'Every fresh game is won: 100% success.',
      solutionExplanation:
        'The program does what P does. First the signature: Q signed the old values, so every signed field that the attacker changed stops the attack. R can sign the new values, so against R the signature helps nothing. Then the tag: AES-GCM notices a changed name, AES-CTR does not. Then the inside of c: the name must be the one on the certificate, and an r must be the current one. This is the check that stops R, because R can sign the c of Q but can change the name inside it only under AES-CTR. If everything passes, only a new c brings another key. In all other cases P and Q have the same key, and still something is wrong: P may believe that the key belongs to R, or it may use an old key again. A program that says "wrong name, so wrong key" loses every game here.',
      createGame: () => createWhichAttackLandsGame(),
    },
    returnShape:
      'In this lab, <code>predict(scenario)</code> returns a list of 8 texts, for example <code>return ["rejected", "same key", "rejected", "different keys", "same key", "rejected", "different keys", "same key"]</code>.',
    classroom: {
      steps: [
        'Run the starter without changing it. Take one game and write down for each case which signed fields the attacker changed.',
        'Write down your eight answers before you change the program.',
        'Finish the program, predict its success rate and then measure it.',
        'Find a case in which P accepts with the same key but believes in the wrong partner. Say what could go wrong when P then sends a message such as "pay the sender".',
        'For each of the three signed fields and for idQ inside c, name one step of the attacker that only this protection stops.',
      ],
      handIn: 'Hand in your program, the exported results and your answers to the last two steps.',
    },
  });
}
