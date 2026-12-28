/**
 * Challenge game: say which attack on a weakened AKE1 lands, and whose session keys differ.
 *
 * Every game has eight protocols that lack one, two or three of the protections V1 to V6, and one
 * attack on each. The student predicts how each attack ends. Then the lab runs every exchange with
 * its own P, Q and certificate authority, changes the messages in the network, and lets P check.
 */
import type {StudentGame} from 'crypto-lab-hidden-bit/experiments';

import {finish,first,respond,responderView,setup,signatureInput,wire,type Context} from '../ake/ake1';
import type {Definition} from '../ake/variants';
import {replaceCertificate} from '../attack/v3';
import type {Reply} from '../attack/wire';
import {randomBytes} from '../crypto';
import {bytes,concat,equal} from '../encode';
import {encrypt} from '../pke/eeg';
import {encryptCtr} from '../pke/eeg-ctr';
import {sign} from '../sig/ed25519';
import {createScenarioGame,pick,randomBelow,type Outcome,type ScenarioRules} from './scenario-game';

export const CASES=8;
/** Every ending appears at least this often in a game. */
export const LEAST=2;
export const ENDINGS=['rejected','same key','different keys'] as const;
export type Ending=(typeof ENDINGS)[number];

const SIGNED=['r','c','idP'] as const;
const STEPS=['show_R_to_Q','replay','new_c','flip_idQ','sign_as_R'] as const;
type Step=(typeof STEPS)[number];

export interface Case {
 /** The fields under Q's signature. */
 readonly signed:readonly (typeof SIGNED)[number][];
 /** What c holds. */
 readonly encrypted:readonly ('k'|'idQ'|'r')[];
 readonly cipher:'AES-GCM'|'AES-CTR';
 readonly attack:readonly Step[];
}

const SAY:Record<Ending,string>={
 rejected:'that P rejects the reply',
 'same key':'that P accepts it with the same key as Q',
 'different keys':'that P accepts it with a different key than Q',
};

const SHAPE='"rejected", "same key" or "different keys".';

export const rules:ScenarioRules<Ending>={
 exercise:'which-attack-lands',
 noun:'attack',
 shape:SHAPE,
 read(item,place){
  const ending=ENDINGS.find(one=>one===item);
  if(!ending)throw new Error(`Item ${place} of your list is not one of the three texts. ${SHAPE}`);
  return ending;
 },
 agrees:(prediction,answer)=>prediction===answer,
 say:prediction=>SAY[prediction],
 toWire:value=>value,
};

export interface Reading {
 readonly right:Ending;
 readonly careless:{
  readonly signatureIsEnough:Ending;
  readonly onlyQCanSign:Ending;
  readonly wrongNameMeansWrongKey:Ending;
  readonly ctrProtectsTheName:Ending;
 };
}

/** Think a case through on paper: the right answer, and four careless ones. */
export function readCase({signed,encrypted,cipher,attack}:Case):Reading{
 const does=(step:Step)=>attack.includes(step);
 const changed={r:does('replay'),c:does('new_c')||does('flip_idQ'),idP:does('show_R_to_Q')};
 const fits=signed.every(field=>!changed[field]); // what Q signed is what P has now
 const signature=does('sign_as_R')||fits;
 const tag=!does('flip_idQ')||cipher==='AES-CTR';
 const inside=does('new_c')
  ||(encrypted.includes('idQ')?does('flip_idQ')===does('sign_as_R'):!encrypted.includes('r')||!does('replay'));
 const landed:Ending=does('new_c')?'different keys':'same key';
 const ending=(accepted:boolean,key:Ending=landed):Ending=>accepted?key:'rejected';
 return {
  right:ending(signature&&tag&&inside),
  careless:{
   signatureIsEnough:ending(signature),
   onlyQCanSign:ending(fits&&tag&&inside),
   wrongNameMeansWrongKey:ending(signature&&tag&&inside,does('sign_as_R')||changed.idP?'different keys':landed),
   ctrProtectsTheName:ending(signature&&!does('flip_idQ')&&inside),
  },
 };
}

function randomCase():Case{
 for(;;){
  const signed=SIGNED.filter(()=>randomBelow(8)>2);
  const encrypted=pick([['k','idQ'],['k','idQ'],['k'],['k','r']] as const);
  const cipher=randomBelow(5)<2?'AES-CTR':'AES-GCM';
  const missing=3-signed.length+Number(!encrypted.some(one=>one==='idQ'))+Number(cipher==='AES-CTR');
  if(missing<1||missing>3)continue;
  const kind=randomBelow(7);
  const steps=new Set<Step>();
  if(kind<5){
   steps.add(kind<2?'new_c':'sign_as_R');
   if(kind<2?randomBelow(3)===0:randomBelow(2)===1)steps.add('replay');
   if(randomBelow(kind<2?3:4)===0)steps.add('show_R_to_Q');
   if(kind>=2&&encrypted.some(one=>one==='idQ')&&randomBelow(3)>0)steps.add('flip_idQ');
  }else for(const step of pick([['replay'],['show_R_to_Q'],['replay','show_R_to_Q']] as const))steps.add(step);
  return {signed,encrypted:[...encrypted],cipher,attack:STEPS.filter(step=>steps.has(step))};
 }
}

/** Draw the answers first, then attacks that have them and in which every careless rule is wrong. */
export function drawCases():Case[]{
 let answers:Ending[];
 do answers=Array.from({length:CASES},()=>pick(ENDINGS));
 while(ENDINGS.some(ending=>answers.filter(one=>one===ending).length<LEAST));
 const caseWith=(answer:Ending):Case=>{
  for(;;){const one=randomCase();if(readCase(one).right===answer)return one}
 };
 const cases=answers.map(caseWith);
 for(;;){
  const reading=cases.map(readCase);
  const careless=Object.keys(reading[0]!.careless) as (keyof Reading['careless'])[];
  if(careless.every(rule=>reading.some(one=>one.careless[rule]!==one.right)))return cases;
  const place=randomBelow(CASES); // replace one attack and look again
  cases[place]=caseWith(answers[place]!);
 }
}

/* ---------- Running it ---------- */

/** The protocol of this case, in the lab's own form. The attacks V1 to V6 of the page use the same fields. */
export function definitionOf({signed,encrypted,cipher}:Case):Definition{
 return {
  id:0,name:'a weakened AKE1',class:'honest',
  omitR:!signed.includes('r'),omitC:!signed.includes('c'),omitIdP:!signed.includes('idP'),
  payload:encrypted.includes('idQ')?'key-id':encrypted.includes('r')?'key-r':'key',
  ctr:cipher==='AES-CTR',
 };
}

/** The errors with which P ends an exchange, and what they mean here. Any other error is a fault of the page. */
function reasonFor(error:unknown,{signed,attack}:Case):string{
 const message=error instanceof Error?error.message:'';
 if(message==='signature verification failed'){
  const changed={r:attack.includes('replay'),c:attack.includes('new_c')||attack.includes('flip_idQ'),idP:attack.includes('show_R_to_Q')};
  return `Q had signed another ${signed.filter(field=>changed[field]).join(' and another ')}, so the signature did not fit.`;
 }
 if(message.startsWith('decryption failed'))return 'The tag of AES-GCM showed that c had been changed.';
 if(message.startsWith('decrypted identity'))return 'The name inside c was Q, but the certificate said R.';
 if(message.startsWith('decrypted nonce'))return 'The r inside c was the r of the earlier session.';
 throw error;
}

export async function runCase(one:Case,ctx:Context=setup()):Promise<Outcome<Ending>>{
 const def=definitionOf(one),does=(step:Step)=>one.attack.includes(step);
 // P starts, and Q answers once. R has registered the encryption key of P under its own name.
 const recorded=first(ctx.p);
 const sent=does('show_R_to_Q')?replaceCertificate(recorded,ctx.ca.register('R',ctx.p.cert.enc,ctx.r.cert.sig)):recorded;
 const response=await respond(def,sent,ctx.q,ctx.ca);
 const q=await responderView(sent,response,ctx.q);
 // The attacker sees and changes only what is on the wire.
 let reply:Reply=wire(response);
 const start=does('replay')?first(ctx.p):recorded;
 if(does('new_c')){
  const own=randomBytes(32);
  const plain=def.payload==='key-id'?concat(own,bytes('Q')):def.payload==='key-r'?concat(own,start.r):own;
  reply={...reply,cipher:await (def.ctr?encryptCtr:encrypt)(ctx.p.cert.enc,plain)};
 }
 if(does('flip_idQ'))reply.cipher.box.data[32]!^=bytes('Q')[0]!^bytes('R')[0]!;
 if(does('sign_as_R'))reply={...reply,cert:ctx.r.cert,signature:sign(ctx.r.signSecret,signatureInput(def,start,reply.cipher,'P'))};
 try{
  const p=await finish(def,start,{...reply,key:new Uint8Array(),peer:''},ctx.p,ctx.ca);
  const answer:Ending=equal(p.key,q.key)?'same key':'different keys';
  const old=does('replay')?' It is the key of the earlier session.':'';
  return {
   answer,
   why:answer==='same key'
    ?`P accepted, and P and Q have the same key.${old} P thinks that it talks to ${p.partner}, and Q thinks that it talks to ${q.partner}.`
    :'P accepted the key that the attacker had put into c. Q has another key.',
   evidence:{p:{partner:p.partner,key_fingerprint:p.fingerprint},q:{partner:q.partner,key_fingerprint:q.fingerprint}},
  };
 }catch(error){
  return {answer:'rejected',why:`P rejected the reply. ${reasonFor(error,one)}`,evidence:{q:{partner:q.partner,key_fingerprint:q.fingerprint}}};
 }
}

/** One fresh game for the browser Challenge. */
export function createWhichAttackLandsGame(cases:readonly Case[]=drawCases()):StudentGame<Ending[]>{
 return createScenarioGame(rules,{
  info:{cases:cases.map(one=>({signed:[...one.signed],encrypted:[...one.encrypted],cipher:one.cipher,attack:[...one.attack]}))},
  names:cases.map((_,place)=>`attack ${place+1}`),
  run:async()=>{
   const ctx=setup();
   const outcomes:Outcome<Ending>[]=[];
   for(const one of cases)outcomes.push(await runCase(one,ctx));
   return outcomes;
  },
 });
}
