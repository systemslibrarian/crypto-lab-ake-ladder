import {describe,expect,it} from 'vitest';

import fixture from '../../python/fixtures/attacks.json';
import {runVariation} from '../ake/experiment';
import {createWhichAttackLandsGame,drawCases,ENDINGS,readCase,runCase,type Case,type Ending} from './which-attack-lands';

/** Attacks with endings worked out by hand. The Python kit reproduces the same file. */
const byHand=fixture.cases.map(one=>({why:one.why,case:one.case as Case,answer:one.answer as Ending}));

/** A student's program, written again here from the rules of the game. */
const judge=({signed,encrypted,cipher,attack}:Case,namesDecideKeys=false):Ending=>{
 const has=(step:Case['attack'][number])=>attack.includes(step);
 const holds=(field:'k'|'idQ'|'r')=>encrypted.includes(field);
 if(!has('sign_as_R')){
  if(signed.includes('r')&&has('replay'))return 'rejected';
  if(signed.includes('c')&&(has('new_c')||has('flip_idQ')))return 'rejected';
  if(signed.includes('idP')&&has('show_R_to_Q'))return 'rejected';
 }
 if(has('new_c'))return 'different keys';
 if(has('flip_idQ')&&cipher==='AES-GCM')return 'rejected';
 if(holds('idQ')&&has('flip_idQ')!==has('sign_as_R'))return 'rejected';
 if(holds('r')&&has('replay'))return 'rejected';
 return namesDecideKeys&&(has('sign_as_R')||has('show_R_to_Q'))?'different keys':'same key';
};

describe('Which attack lands Challenge',()=>{
 it('reproduces every attack that was worked out by hand, with the real exchange',async()=>{
  expect(byHand).toHaveLength(10);
  for(const {why,case:one,answer} of byHand){
   expect((await runCase(one)).answer,why).toBe(answer);
   expect(readCase(one).right,why).toBe(answer);
   expect(judge(one),why).toBe(answer);
  }
 });

 it('ends the six attacks of the page as the page does',async()=>{
  for(const id of [1,2,3,4,5,6] as const){
   const page=await runVariation(id),here=await runCase(byHand[id-1]!.case);
   expect(here.answer,`V${id}`).toBe(page.p.fingerprint===page.q.fingerprint?'same key':'different keys');
   expect(here.evidence,`V${id}`).toMatchObject({p:{partner:page.p.partner},q:{partner:page.q.partner}});
  }
 });

 it('gives the program the protocols and the attacks, and nothing about the endings',async()=>{
  const cases=byHand.slice(0,8).map(one=>one.case);
  expect(await createWhichAttackLandsGame(cases).oracles.info!(null)).toEqual({cases});
 });

 it('is won in fresh games by the checks of P, and never by a rule that reads keys from names',async()=>{
  for(let trial=0;trial<5;trial+=1){
   const cases=drawCases(),game=createWhichAttackLandsGame(cases);
   expect(await game.finish(game.parseResult(cases.map(one=>judge(one))))).toMatchObject({won:true,title:'All 8 predictions are right'});
   const careless=createWhichAttackLandsGame(cases);
   const lost=await careless.finish(careless.parseResult(cases.map(one=>judge(one,true))));
   expect(lost.won).toBe(false);
   expect(lost.detail).toMatch(/^Your program predicted that P accepts it with a different key than Q\. P accepted, and P and Q have the same key\./);
  }
 },30_000);

 it('draws every ending at least twice, and all four careless rules fail every time',()=>{
  const lists=new Set<string>();
  for(let draw=0;draw<4000;draw+=1){
   const cases=drawCases(),readings=cases.map(readCase),right=readings.map(one=>one.right);
   expect(cases.map(one=>judge(one))).toEqual(right);
   for(const ending of ENDINGS)expect(right.filter(one=>one===ending).length).toBeGreaterThanOrEqual(2);
   const careless=Object.keys(readings[0]!.careless) as (keyof (typeof readings)[0]['careless'])[];
   expect(careless).toHaveLength(4);
   for(const rule of careless)expect(readings.map(one=>one.careless[rule]),rule).not.toEqual(right);
   lists.add(right.join());
  }
  // 4,000 fair draws from 2,940 lists show about 2,190 different ones.
  expect(lists.size).toBeGreaterThan(2050);
 },30_000);
});
