const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const source=fs.readFileSync('native/sbwebserver/web/js/app.js','utf8');
new vm.Script(source);
let saved,method;
const ctx={URL,URLSearchParams,crypto:require('node:crypto').webcrypto,url:{stations:'/api/radio/stations'},
 radioHeaders:()=>({}),write:async(path,opts)=>{
 if(!opts)return {stations:saved?[saved]:[],revision:4};
 method=opts.method;saved={...JSON.parse(opts.body),id:'the-slot'};
 }};
vm.runInNewContext(source.slice(source.indexOf('function podcastLink('),source.indexOf('function shareEpisodePage(')),ctx);
const e={trackId:123,trackName:'A test episode',episodeFileExtension:'mp3',episodeUrl:'https://example.org/e.mp3'};
const apple='https://podcasts.apple.com/us/podcast/show/id65?i=123&uo=4';
const spotify='https://open.spotify.com/episode/6GoDTKlx9cZcjea7JPZoL6?si=abc';
(async()=>{
 assert.throws(()=>ctx.podcastLink('https://open.spotify.com.evil.test/episode/fake'));
 assert.throws(()=>ctx.podcastLink('https://open.spotify.com/track/6GoDTKlx9cZcjea7JPZoL6'));
 assert.equal(ctx.playableEpisode({...e,episodeUrl:'file:///bad.mp3'}),false);
 ctx.catalog=async(path,p)=>{
 if(path.includes('spotify')) {assert(!p.url.includes('?'));return {title:e.trackName}}
 if(path.includes('lookup'))assert.equal(p.id,'65');
 return {results:[{...e,trackId:99,trackName:'Other show'},e]};
 };
 assert.equal((await ctx.resolveEpisode(apple))[0],e);
 await assert.rejects(ctx.resolveEpisode(apple.replace('123','999')));
 assert.equal((await ctx.resolveEpisode('Listen '+spotify))[0],e);
 await ctx.sendEpisode(e);
 assert.equal(method,'POST');assert.equal(saved.streamUrl,e.episodeUrl);
 assert.match(saved.description,/^\[Cast:\d+:[a-f0-9]{12}\]$/);
 const before=saved.description;
 await ctx.sendEpisode(e);
 assert.equal(method,'PUT');assert.notEqual(before,saved.description);
 if(process.argv[2]){
 const fixture=name=>JSON.parse(fs.readFileSync(process.argv[2]+'/'+name+'.json','utf8'));
 const lookup=fixture('lookup'),info=fixture('spotify');
 ctx.catalog=async path=>path.includes('lookup')?lookup:path.includes('spotify')?info:fixture('live');
 const real=await ctx.resolveEpisode(lookup.results[1].trackViewUrl);
 assert.equal(real[0].trackId,lookup.results[1].trackId);
 console.log('Live Apple ID verified. Spotify title:',info.title);
 assert.equal((await ctx.resolveEpisode(spotify)).length,0);
 if(fs.existsSync(process.argv[2]+'/live2.json')){
    ctx.catalog=async path=>path.includes('spotify')?fixture('spotify2'):fixture('live2');
    const verified=await ctx.resolveEpisode('https://open.spotify.com/episode/4hAvDARYgmok7fAIW9kctO');
    assert(verified.some(e=>e.trackName===fixture('spotify2').title));
    console.log('Matched Spotify title:',verified[0].trackName);
 }
 }
 console.log('Episode sharing passed');
})().catch(e=>{console.error(e);process.exitCode=1});
