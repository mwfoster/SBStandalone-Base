const fs=require('node:fs'), vm=require('node:vm'), assert=require('node:assert/strict')
const src=fs.readFileSync('native/sbwebserver/web/js/app.js','utf8')
new vm.Script(src)
const form={elements:{type:{}},description:{value:'',closest:()=>({})},
streamUrl:{value:'https://example.org/demo',focus(){}},name:{value:'Show'},logo:{files:[]},
logoUrl:{},logoFile:{},codec:{value:'auto'},enabled:{checked:true},order:{value:1}}
let body
const ctx={document:{querySelector:q=>q==='#station-form'?form:{}},app:{},stationForm:()=>'',stations(){},
radioConfig:{revision:2},radioHeaders:()=>({}),url:{stations:'/stations'},uploadStationLogo:async()=>null,
write:async(_,opts)=>{body=JSON.parse(opts.body)}}
vm.runInNewContext(src.slice(src.indexOf('function editStation('),src.indexOf('async function reorderStation(')),ctx)
;(async()=>{
ctx.editStation(null,true)
await form.onsubmit({preventDefault(){}})
assert.equal(body.type,'opml')
form.elements.type.value='episode'
form.elements.type.onchange()
await form.onsubmit({preventDefault(){}})
assert.equal(body.type,'station')
assert.equal(body.description,'[Podcast MP3]')
assert.equal(body.codec,'mp3')
console.log('Podcast form passed')
})().catch(e=>{console.error(e);process.exitCode=1})
