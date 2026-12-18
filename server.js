const express=require('express'),http=require('http'),path=require('path'),crypto=require('crypto'),fs=require('fs');
const {WebSocketServer}=require('ws'),{createClient}=require('@libsql/client');
const E=process.env,DATA=E.DATA_DIR||path.join(__dirname,'data');
let url=E.TURSO_URL;
if(!url){fs.mkdirSync(DATA,{recursive:true});url='file:'+path.join(DATA,'chat.db')}
const dbc=createClient({url,authToken:E.TURSO_TOKEN});
const all=async(sql,args=[])=>(await dbc.execute({sql,args})).rows.map(r=>({...r}));
const one=async(sql,args=[])=>(await all(sql,args))[0];
const run=async(sql,args=[])=>dbc.execute({sql,args});
const UNAME=/^[a-z][a-z0-9_]{2,19}$/;
const cleanUn=s=>String(s||'').trim().replace(/^@/,'').toLowerCase();

function norm(s){
  s=String(s||'').trim().toLowerCase();
  if(s.includes('@'))return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s)?s:null;
  let d=s.replace(/\D/g,'');
  if(d.length===11&&d[0]==='8')d='7'+d.slice(1);
  return /^\d{10,15}$/.test(d)?'+'+d:null;
}
async function sendCode(login,code){
  if(login.includes('@')){
    if(!E.SMTP_HOST){console.log(`[ТЕСТ] код для ${login}: ${code}`);return}
    const t=require('nodemailer').createTransport({host:E.SMTP_HOST,port:+(E.SMTP_PORT||587),secure:+(E.SMTP_PORT)===465,auth:{user:E.SMTP_USER,pass:E.SMTP_PASS}});
    await t.sendMail({from:E.MAIL_FROM||E.SMTP_USER,to:login,subject:'Код входа в мессенджер',text:`Ваш код: ${code}\nОн действует 10 минут.`});
  }else{
    if(!E.TWILIO_SID){
      if(E.SMTP_HOST)throw Object.assign(new Error('Вход по телефону пока не настроен. Войдите по почте.'),{public:true});
      console.log(`[ТЕСТ] код для ${login}: ${code}`);return;
    }
    const r=await fetch(`https://api.twilio.com/2010-04-01/Accounts/${E.TWILIO_SID}/Messages.json`,{method:'POST',
      headers:{Authorization:'Basic '+Buffer.from(E.TWILIO_SID+':'+E.TWILIO_TOKEN).toString('base64'),'Content-Type':'application/x-www-form-urlencoded'},
      body:new URLSearchParams({To:login,From:E.TWILIO_FROM,Body:`Код входа: ${code}`})});
    if(!r.ok)throw new Error('sms '+r.status);
  }
}
const app=express();app.use(express.json({limit:'20kb'}));
['index.html','manifest.json','sw.js','icon-192.png','icon-512.png'].forEach(f=>app.get('/'+f,(q,r)=>r.sendFile(path.join(__dirname,f))));
app.get('/',(q,r)=>r.sendFile(path.join(__dirname,'index.html')));
const ah=fn=>(req,res)=>fn(req,res).catch(e=>{console.error(e);res.status(500).json({error:'Ошибка сервера, попробуйте ещё раз'})});
const bearer=req=>(req.headers.authorization||'').slice(7);
async function auth(token){const s=await one('select uid from sessions where token=?',[token||'']);return s?s.uid:null}
async function needAuth(req,res){const uid=await auth(bearer(req));if(!uid)res.status(401).json({error:'auth'});return uid}
const BADUN='Юзернейм: 3–20 символов, латиница, цифры и _, начинается с буквы';

app.post('/api/request-code',ah(async(req,res)=>{
  const login=norm(req.body.login);
  if(!login)return res.status(400).json({error:'Введите корректную почту или номер телефона'});
  const row=await one('select sent from codes where login=?',[login]);
  if(row&&Date.now()-row.sent<30000)return res.status(429).json({error:'Подождите 30 секунд перед повторной отправкой'});
  const code=String(crypto.randomInt(100000,1000000));
  try{await sendCode(login,code)}catch(e){
    console.error(e);return res.status(e.public?400:500).json({error:e.public?e.message:'Не удалось отправить код. Проверьте настройки почты/SMS.'})}
  await run('insert or replace into codes(login,code,exp,tries,sent) values(?,?,?,0,?)',[login,code,Date.now()+600000,Date.now()]);
  res.json({ok:true,isNew:!(await one('select 1 x from users where login=?',[login]))});
}));
app.post('/api/verify',ah(async(req,res)=>{
  const login=norm(req.body.login),code=String(req.body.code||'').trim();
  const row=login&&await one('select * from codes where login=?',[login]);
  if(!row||row.exp<Date.now())return res.status(400).json({error:'Код устарел, запросите новый'});
  if(row.tries>=5)return res.status(429).json({error:'Слишком много попыток, запросите новый код'});
  if(row.code!==code){await run('update codes set tries=tries+1 where login=?',[login]);return res.status(400).json({error:'Неверный код'})}
  let u=await one('select * from users where login=?',[login]);
  if(!u){
    const name=String(req.body.name||'').trim().slice(0,24),un=cleanUn(req.body.username);
    if(!name)return res.status(400).json({error:'Введите ваше имя'});
    if(!UNAME.test(un))return res.status(400).json({error:BADUN});
    if(await one('select 1 x from users where username=?',[un]))return res.status(400).json({error:'Этот юзернейм занят'});
    try{const r=await run('insert into users(login,name,username,created) values(?,?,?,?)',[login,name,un,Date.now()]);u={id:Number(r.lastInsertRowid)}}
    catch(e){return res.status(400).json({error:'Этот юзернейм занят'})}
  }
  await run('delete from codes where login=?',[login]);
  const token=crypto.randomBytes(24).toString('hex');
  await run('insert into sessions values(?,?,?)',[token,u.id,Date.now()]);
  res.json({token});
}));
app.get('/api/sync',ah(async(req,res)=>{
  const uid=await needAuth(req,res);if(!uid)return;
  const me=await one('select id,name,username from users where id=?',[uid]);
  const groups=await all('select g.id,g.title,g.code from chat_groups g join gmembers m on m.gid=g.id where m.uid=?',[uid]);
  const cnt=await all('select gid,count(*) c from gmembers where gid in (select gid from gmembers where uid=?) group by gid',[uid]);
  groups.forEach(g=>g.count=(cnt.find(c=>c.gid===g.id)||{}).c||1);
  const messages=await all(`select * from (select id,chat,uid,text,ts from messages where chat like ? or chat like ? or chat in (select 'g:'||gid from gmembers where uid=?) order by ts desc limit 800) order by ts`,[`dm:${uid}:%`,`dm:%:${uid}`,uid]);
  const ids=new Set();
  messages.forEach(m=>{ids.add(m.uid);const d=/^dm:(\d+):(\d+)$/.exec(m.chat);if(d){ids.add(+d[1]);ids.add(+d[2])}});
  const co=await all('select u.id,u.name,u.username from users u where u.id in (select uid from gmembers where gid in (select gid from gmembers where uid=?))',[uid]);
  co.forEach(u=>ids.add(u.id));
  const list=[...ids];
  const users=list.length?await all(`select id,name,username from users where id in (${list.map(()=>'?').join(',')})`,list):[];
  res.json({me,users,groups,messages});
}));
app.get('/api/search',ah(async(req,res)=>{
  const uid=await needAuth(req,res);if(!uid)return;
  const q=cleanUn(req.query.q).replace(/[^a-z0-9_]/g,'');
  if(!q)return res.json({users:[]});
  res.json({users:await all('select id,name,username from users where username like ? and id!=? order by username limit 10',[q+'%',uid])});
}));
app.post('/api/profile',ah(async(req,res)=>{
  const uid=await needAuth(req,res);if(!uid)return;
  const name=String(req.body.name||'').trim().slice(0,24),un=cleanUn(req.body.username);
  if(!name)return res.status(400).json({error:'Введите имя'});
  if(!UNAME.test(un))return res.status(400).json({error:BADUN});
  const ex=await one('select id from users where username=?',[un]);
  if(ex&&ex.id!==uid)return res.status(400).json({error:'Этот юзернейм занят'});
  try{await run('update users set name=?,username=? where id=?',[name,un,uid])}catch(e){return res.status(400).json({error:'Этот юзернейм занят'})}
  res.json({me:{id:uid,name,username:un}});
}));
app.post('/api/group',ah(async(req,res)=>{
  const uid=await needAuth(req,res);if(!uid)return;
  const title=String(req.body.title||'').trim().slice(0,40);
  if(!title)return res.status(400).json({error:'Введите название группы'});
  const code=crypto.randomBytes(8).toString('hex');
  const r=await run('insert into chat_groups(title,code,owner,created) values(?,?,?,?)',[title,code,uid,Date.now()]);
  const id=Number(r.lastInsertRowid);
  await run('insert into gmembers values(?,?)',[id,uid]);
  res.json({group:{id,title,code,count:1}});
}));
app.post('/api/join',ah(async(req,res)=>{
  const uid=await needAuth(req,res);if(!uid)return;
  const g=await one('select id,title,code from chat_groups where code=?',[String(req.body.code||'')]);
  if(!g)return res.status(404).json({error:'Ссылка-приглашение недействительна'});
  const had=await one('select 1 x from gmembers where gid=? and uid=?',[g.id,uid]);
  await run('insert or ignore into gmembers values(?,?)',[g.id,uid]);
  g.count=(await one('select count(*) c from gmembers where gid=?',[g.id])).c;
  if(!had){
    const u=await one('select id,name,username from users where id=?',[uid]);
    broadcast((await all('select uid from gmembers where gid=?',[g.id])).map(x=>x.uid),{type:'joined',gid:g.id,count:g.count,u});
  }
  res.json({group:g});
}));

const server=http.createServer(app),wss=new WebSocketServer({server,path:'/ws'}),clients=new Map();
function broadcast(uids,payload){
  const s=JSON.stringify(payload);
  for(const [uid,set] of clients)if(!uids||uids.includes(uid))for(const w of set)if(w.readyState===1)w.send(s);
}
async function members(chat,uid){
  const g=/^g:(\d+)$/.exec(chat);
  if(g){const l=(await all('select uid from gmembers where gid=?',[+g[1]])).map(x=>x.uid);return l.includes(uid)?l:false}
  const m=/^dm:(\d+):(\d+)$/.exec(chat);if(!m)return false;
  const a=+m[1],b=+m[2];
  if(a>=b||(uid!==a&&uid!==b))return false;
  const r=await one('select count(*) c from users where id in (?,?)',[a,b]);
  return r.c===2?[a,b]:false;
}
wss.on('connection',(ws,req)=>{
  let uid=null,me=null,hits=[];
  const token=new URL(req.url,'http://x').searchParams.get('token');
  const ready=(async()=>{
    uid=await auth(token);
    if(!uid){ws.close(4001);return}
    me=await one('select id,name,username from users where id=?',[uid]);
    if(!clients.has(uid))clients.set(uid,new Set());clients.get(uid).add(ws);
  })().catch(e=>{console.error(e);ws.close()});
  ws.isAlive=true;ws.on('pong',()=>{ws.isAlive=true});
  ws.on('message',async raw=>{
    try{
      await ready;if(!uid)return;
      const d=JSON.parse(raw),now=Date.now();
      hits=hits.filter(t=>now-t<10000);if(hits.length>=20)return;hits.push(now);
      const text=String(d.text||'').trim().slice(0,4000),to=await members(d.chat,uid);
      if(!text||to===false)return;
      const r=await run('insert into messages(chat,uid,text,ts) values(?,?,?,?)',[d.chat,uid,text,now]);
      broadcast(to,{type:'msg',m:{id:Number(r.lastInsertRowid),chat:d.chat,uid,text,ts:now},u:me});
    }catch(e){console.error(e)}
  });
  ws.on('close',()=>{const s=clients.get(uid);if(s){s.delete(ws);if(!s.size)clients.delete(uid)}});
});
setInterval(()=>{wss.clients.forEach(w=>{if(!w.isAlive)return w.terminate();w.isAlive=false;w.ping()})},30000);

(async()=>{
  await dbc.batch([
    'create table if not exists users(id integer primary key,login text unique,name text,username text unique,created integer)',
    'create table if not exists codes(login text primary key,code text,exp integer,tries integer default 0,sent integer)',
    'create table if not exists sessions(token text primary key,uid integer,created integer)',
    'create table if not exists messages(id integer primary key,chat text,uid integer,text text,ts integer)',
    'create index if not exists mc on messages(chat,ts)',
    'create table if not exists chat_groups(id integer primary key,title text,code text unique,owner integer,created integer)',
    'create table if not exists gmembers(gid integer,uid integer,primary key(gid,uid))'
  ],'write');
  server.listen(E.PORT||3000,()=>console.log('Мессенджер запущен на порту '+(E.PORT||3000)+(E.TURSO_URL?' (облачная база)':' (локальная база)')));
})().catch(e=>{console.error('Не удалось подключиться к базе:',e);process.exit(1)});
