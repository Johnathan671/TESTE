const express=require('express'),{Pool}=require('pg'),crypto=require('crypto'),fs=require('fs/promises'),path=require('path');
const pool=new Pool({connectionString:process.env.DATABASE_URL}),q=(s,p)=>pool.query(s,p).then(r=>r.rows);
const STORE=path.resolve(process.env.STORAGE_DIR||'./storage'),PROD=process.env.NODE_ENV==='production';
const ROLES=['admin','diretor','acionista','conselheiro','auditor','leitor'];
const PERM={admin:['member:manage','company:edit','doc:write','doc:read','audit:read'],diretor:['company:edit','doc:write','doc:read'],acionista:['doc:read'],conselheiro:['doc:read'],auditor:['doc:read','audit:read'],leitor:['doc:read']};
const VIS={restrito:['admin','diretor'],conselho:['admin','diretor','conselheiro','auditor'],acionistas:['admin','diretor','conselheiro','auditor','acionista'],geral:ROLES};
const TYPES=['estatuto','livro','ata_assembleia','ata_conselho','apoio'];
const sha=s=>crypto.createHash('sha256').update(s).digest('hex');
const hash=pw=>{const s=crypto.randomBytes(16);return s.toString('hex')+':'+crypto.scryptSync(pw,s,64).toString('hex')};
const verify=(pw,h)=>{const[s,k]=h.split(':'),a=crypto.scryptSync(pw,Buffer.from(s,'hex'),64);return crypto.timingSafeEqual(a,Buffer.from(k,'hex'))};
const tries=new Map(),limited=k=>{const n=(tries.get(k)||[]).filter(t=>Date.now()-t<9e5);tries.set(k,n);return n.length>=5};
const app=express();app.disable('x-powered-by');
app.use((req,res,next)=>{res.set({'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY','Content-Security-Policy':"default-src 'self'; style-src 'self' 'unsafe-inline'"});req.cid=crypto.randomUUID();next()});
app.use(express.json({limit:'100kb'}));
app.param(['cid','id','uid'],(req,res,next,v)=>/^[0-9a-f-]{36}$/i.test(v)?next():res.status(404).json({erro:'Não encontrado'}));
const audit=(req,company,resource,action,result='ok')=>q('insert into audit_events(company_id,actor_id,resource,action,result,ip,correlation_id) values($1,$2,$3,$4,$5,$6,$7)',[company,req.user?.id||null,resource,action,result,req.ip,req.cid]).catch(e=>console.error('auditoria:',e.message));
async function auth(req,res,next){const m=/(?:^|; )sid=([a-f0-9]{64})/.exec(req.headers.cookie||'');if(!m)return res.status(401).json({erro:'Não autenticado'});
const[s]=await q('select s.csrf,u.id,u.email,u.name from sessions s join users u on u.id=s.user_id where s.id=$1 and s.revoked_at is null and s.expires_at>now()',[sha(m[1])]);
if(!s)return res.status(401).json({erro:'Sessão inválida'});req.user={id:s.id,email:s.email,name:s.name};req.csrf=s.csrf;req.sid=sha(m[1]);
if(!['GET','HEAD'].includes(req.method)&&req.headers['x-csrf-token']!==s.csrf)return res.status(403).json({erro:'Token CSRF inválido'});next()}
// Isolamento: a companhia vem da URL, mas só vale se houver associação do usuário. Não-membro recebe 404.
const scope=perm=>async(req,res,next)=>{const[m]=await q('select role from memberships where company_id=$1 and user_id=$2',[req.params.cid,req.user.id]);
if(!m){audit(req,null,'companhia','acesso_negado','negado');return res.status(404).json({erro:'Não encontrado'})}
if(perm&&!PERM[m.role].includes(perm)){audit(req,req.params.cid,'companhia',perm,'negado');return res.status(403).json({erro:'Sem permissão'})}
req.role=m.role;next()};
const visFor=r=>Object.keys(VIS).filter(k=>VIS[k].includes(r));
app.post('/api/register',async(req,res)=>{const{email,name,password}=req.body||{};
if(!/^\S+@\S+\.\S+$/.test(email||'')||!name||(password||'').length<12)return res.status(400).json({erro:'Informe e-mail, nome e senha com 12 ou mais caracteres'});
try{await q('insert into users(email,name,pass_hash) values($1,$2,$3)',[email.toLowerCase(),String(name).slice(0,100),hash(password)])}catch{return res.status(409).json({erro:'Não foi possível concluir o cadastro'})}
res.status(201).json({ok:true})});
app.post('/api/login',async(req,res)=>{const{email='',password=''}=req.body||{},k=req.ip+email.toLowerCase();
if(limited(k))return res.status(429).json({erro:'Muitas tentativas. Aguarde 15 minutos.'});
const[u]=await q('select id,pass_hash from users where email=$1',[email.toLowerCase()]);
if(!u||!verify(password,u.pass_hash)){tries.get(k).push(Date.now());return res.status(401).json({erro:'E-mail ou senha incorretos'})}
const t=crypto.randomBytes(32).toString('hex'),csrf=crypto.randomBytes(16).toString('hex');
await q("insert into sessions(id,user_id,csrf,expires_at) values($1,$2,$3,now()+interval '7 days')",[sha(t),u.id,csrf]);
res.cookie('sid',t,{httpOnly:true,sameSite:'lax',secure:PROD,maxAge:6048e5,path:'/'});req.user={id:u.id};audit(req,null,'sessao','login');res.json({csrf})});
app.post('/api/logout',auth,async(req,res)=>{await q('update sessions set revoked_at=now() where id=$1',[req.sid]);res.clearCookie('sid');res.json({ok:true})});
app.get('/api/me',auth,async(req,res)=>res.json({user:req.user,csrf:req.csrf,companies:await q('select c.id,c.razao_social,m.role from memberships m join companies c on c.id=m.company_id where m.user_id=$1 order by 2',[req.user.id])}));
app.post('/api/convites/aceitar',auth,async(req,res)=>{const[i]=await q('select id,company_id,role from invitations where token_hash=$1 and accepted_at is null and expires_at>now() and lower(email)=lower($2)',[sha(String(req.body?.token||'')),req.user.email]);
if(!i)return res.status(404).json({erro:'Convite inválido ou expirado'});
await q('insert into memberships(company_id,user_id,role) values($1,$2,$3) on conflict do nothing',[i.company_id,req.user.id,i.role]);await q('update invitations set accepted_at=now() where id=$1',[i.id]);
audit(req,i.company_id,'convite','aceitar');res.json({ok:true})});
app.post('/api/companies',auth,async(req,res)=>{const{razao_social,cnpj,nire,junta}=req.body||{};if(!razao_social)return res.status(400).json({erro:'Informe a razão social'});
const c=await pool.connect();try{await c.query('begin');const{rows:[co]}=await c.query('insert into companies(razao_social,cnpj,nire,junta) values($1,$2,$3,$4) returning id',[String(razao_social).slice(0,200),cnpj||null,nire||null,junta||null]);
await c.query("insert into memberships(company_id,user_id,role) values($1,$2,'admin')",[co.id,req.user.id]);await c.query('commit');audit(req,co.id,'companhia','criar');res.status(201).json(co)}catch(e){await c.query('rollback');throw e}finally{c.release()}});
const C='/api/companies/:cid';
app.get(C+'/documents',auth,scope('doc:read'),async(req,res)=>res.json(await q(`select d.id,d.name,d.type,d.status,d.visibility,d.act_date,v.version_no versao,v.sha256,v.state,v.backup_state from documents d
 left join lateral(select * from document_versions x where x.document_id=d.id order by version_no desc limit 1) v on true where d.company_id=$1 and d.visibility=any($2) order by d.created_at desc`,[req.params.cid,visFor(req.role)])));
app.post(C+'/documents',auth,scope('doc:write'),async(req,res)=>{const{name,type,visibility='restrito',act_date}=req.body||{};
if(!name||!TYPES.includes(type)||!VIS[visibility])return res.status(400).json({erro:'Dados do documento inválidos'});
const[d]=await q('insert into documents(company_id,name,type,visibility,act_date,created_by) values($1,$2,$3,$4,$5,$6) returning id',[req.params.cid,String(name).slice(0,200),type,visibility,act_date||null,req.user.id]);
audit(req,req.params.cid,'documento:'+d.id,'criar');res.status(201).json(d)});
// Upload: binário em diretório privado (fora de /public). Hash calculado no servidor. backup_state fica 'pendente' até um job confirmar.
app.put(C+'/documents/:id/versions',auth,scope('doc:write'),express.raw({type:()=>true,limit:'20mb'}),async(req,res)=>{
const[d]=await q('select id from documents where id=$1 and company_id=$2',[req.params.id,req.params.cid]);if(!d)return res.status(404).json({erro:'Não encontrado'});
if(!Buffer.isBuffer(req.body)||!req.body.length)return res.status(400).json({erro:'Arquivo vazio'});
let fn='arquivo';try{fn=decodeURIComponent(req.headers['x-filename']||'arquivo')}catch{}fn=fn.replace(/[^\w. \-]/g,'_').slice(0,120);
const key=crypto.randomUUID();await fs.mkdir(STORE,{recursive:true,mode:0o700});await fs.writeFile(path.join(STORE,key),req.body,{mode:0o600});
const[v]=await q('insert into document_versions(company_id,document_id,version_no,storage_key,sha256,size,filename,created_by) values($1,$2,(select coalesce(max(version_no),0)+1 from document_versions where document_id=$2),$3,$4,$5,$6,$7) returning version_no,sha256,state,backup_state',
[req.params.cid,d.id,key,crypto.createHash('sha256').update(req.body).digest('hex'),req.body.length,fn,req.user.id]);
audit(req,req.params.cid,'documento:'+d.id,'versao_enviar');res.status(201).json(v)});
app.get(C+'/documents/:id/versions/:n/download',auth,scope('doc:read'),async(req,res)=>{
const[v]=await q('select v.storage_key,v.filename,d.visibility from document_versions v join documents d on d.id=v.document_id and d.company_id=v.company_id where v.company_id=$1 and v.document_id=$2 and v.version_no=$3',[req.params.cid,req.params.id,parseInt(req.params.n)||0]);
if(!v||!VIS[v.visibility].includes(req.role))return res.status(404).json({erro:'Não encontrado'});
res.set({'Content-Type':'application/octet-stream','Content-Disposition':`attachment; filename="${v.filename}"`});res.send(await fs.readFile(path.join(STORE,v.storage_key)));audit(req,req.params.cid,'documento:'+req.params.id,'baixar')});
app.get(C+'/members',auth,scope('doc:read'),async(req,res)=>res.json(await q('select u.id,u.name,u.email,m.role from memberships m join users u on u.id=m.user_id where m.company_id=$1 order by u.name',[req.params.cid])));
app.post(C+'/members/invite',auth,scope('member:manage'),async(req,res)=>{const{email,role}=req.body||{};if(!/^\S+@\S+\.\S+$/.test(email||'')||!ROLES.includes(role))return res.status(400).json({erro:'E-mail ou papel inválido'});
const t=crypto.randomBytes(24).toString('base64url');await q("insert into invitations(company_id,email,role,token_hash,expires_at) values($1,$2,$3,$4,now()+interval '7 days')",[req.params.cid,email.toLowerCase(),role,sha(t)]);
audit(req,req.params.cid,'convite','criar');res.status(201).json({token:t,aviso:'Sem envio de e-mail no MVP: entregue o token por canal seguro. Ele aparece só desta vez.'})});
app.patch(C+'/members/:uid',auth,scope('member:manage'),async(req,res)=>{const role=req.body?.role;if(!ROLES.includes(role))return res.status(400).json({erro:'Papel inválido'});
const[a]=await q("select count(*)::int n from memberships where company_id=$1 and role='admin'",[req.params.cid]),[t]=await q('select role from memberships where company_id=$1 and user_id=$2',[req.params.cid,req.params.uid]);
if(!t)return res.status(404).json({erro:'Não encontrado'});if(t.role==='admin'&&role!=='admin'&&a.n<2)return res.status(409).json({erro:'A companhia precisa de ao menos um administrador'});
await q('update memberships set role=$3 where company_id=$1 and user_id=$2',[req.params.cid,req.params.uid,role]);audit(req,req.params.cid,'membro:'+req.params.uid,'papel_alterar');res.json({ok:true})});
app.get(C+'/audit',auth,scope('audit:read'),async(req,res)=>res.json(await q('select a.at,u.name ator,a.resource,a.action,a.result,a.correlation_id from audit_events a left join users u on u.id=a.actor_id where a.company_id=$1 order by a.at desc limit 200',[req.params.cid])));
app.use(express.static(path.join(__dirname,'public')));
app.use((e,req,res,next)=>{console.error(req.cid,e.message);res.status(500).json({erro:'Erro interno',correlacao:req.cid})});
if(require.main===module)app.listen(process.env.PORT||3000,'127.0.0.1',()=>console.log('Ativa em http://localhost:'+(process.env.PORT||3000)));
module.exports={app,pool};
