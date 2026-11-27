'use strict';
const PERM={admin:['member:manage','company:edit','doc:write','doc:read','audit:read'],diretor:['company:edit','doc:write','doc:read'],acionista:['doc:read'],conselheiro:['doc:read'],auditor:['doc:read','audit:read'],leitor:['doc:read']};
const TIPOS={estatuto:'Estatuto',livro:'Livro societário',ata_assembleia:'Ata de assembleia',ata_conselho:'Ata de conselho',apoio:'Documento de apoio'};
const VIS={restrito:'Restrito (administradores e diretores)',conselho:'Conselho',acionistas:'Acionistas',geral:'Geral'};
const PAPEIS={admin:'Administrador',diretor:'Diretor',acionista:'Acionista',conselheiro:'Conselheiro',auditor:'Auditor',leitor:'Leitor'};
const S={csrf:null,user:null,companies:[],cid:null,tab:'documentos'};
const can=p=>{const c=S.companies.find(x=>x.id===S.cid);return !!c&&PERM[c.role].includes(p)};
const root=document.getElementById('app');

function h(tag,attrs,...kids){const e=document.createElement(tag);
 for(const[k,v]of Object.entries(attrs||{})){if(k.startsWith('aria-'))e.setAttribute(k,String(v));else if(k.startsWith('on'))e.addEventListener(k.slice(2),v);else if(v===true)e.setAttribute(k,'');else if(v!==false&&v!=null)e.setAttribute(k,v)}
 for(const c of kids.flat())if(c!=null&&c!==false)e.append(c.nodeType?c:document.createTextNode(c));return e}
let tt;function toast(m){const t=document.getElementById('toast');t.textContent=m;t.classList.add('on');clearTimeout(tt);tt=setTimeout(()=>t.classList.remove('on'),3500)}
async function api(method,url,body,raw){
 const o={method,headers:{},credentials:'same-origin'};
 if(method!=='GET')o.headers['X-CSRF-Token']=S.csrf||'';
 if(raw){o.body=raw.body;Object.assign(o.headers,raw.headers)}else if(body!==undefined){o.body=JSON.stringify(body);o.headers['Content-Type']='application/json'}
 const r=await fetch(url,o);let d=null;try{d=await r.json()}catch{}
 if(!r.ok){const e=new Error((d&&d.erro)||'Não foi possível concluir a ação');e.status=r.status;throw e}return d}
const fmtDate=d=>d?new Date(d).toLocaleDateString('pt-BR',{timeZone:'UTC'}):'—';
const fmtTime=d=>new Date(d).toLocaleString('pt-BR');
function form(onSubmit,okMsg,...kids){const err=h('p',{class:'err',role:'alert'});const btn=h('button',{class:'btn',type:'submit'},okMsg.label);
 const f=h('form',{onsubmit:async ev=>{ev.preventDefault();err.textContent='';btn.disabled=true;try{await onSubmit(Object.fromEntries(new FormData(f)),f)}catch(e){err.textContent=e.message}finally{btn.disabled=false}}},kids,err,btn);return f}
const field=(label,name,o={})=>h('label',{},label,o.options?h('select',{name,required:o.required},...Object.entries(o.options).map(([v,t])=>h('option',{value:v},t))):h('input',{name,type:o.type||'text',required:o.required,minlength:o.min,autocomplete:o.ac,maxlength:o.max}));

/* ---------- acesso ---------- */
function viewAuth(mode='login'){
 const reg=mode==='register';
 const f=form(async d=>{
   if(reg){await api('POST','/api/register',d)}
   const r=await api('POST','/api/login',{email:d.email,password:d.password});S.csrf=r.csrf;await load()},
  {label:reg?'Criar conta':'Entrar'},
  reg&&field('Nome','name',{required:true,ac:'name',max:100}),
  field('E-mail','email',{type:'email',required:true,ac:'email'}),
  field('Senha'+(reg?' (mínimo de 12 caracteres)':''),'password',{type:'password',required:true,min:reg?12:1,ac:reg?'new-password':'current-password'}));
 root.replaceChildren(h('div',{class:'auth'},
  h('section',{class:'brand'},h('h1',{},'Ativa'),h('p',{},'Estatutos, livros e atas da companhia, com versões e acesso por papel.')),
  h('div',{},h('div',{class:'formwrap'},h('div',{style:'padding:3rem 3rem 0'},h('h2',{},reg?'Criar conta':'Entrar')),
   (()=>{f.style.padding='1.25rem 3rem';f.style.maxWidth='440px';return f})(),
   h('p',{style:'padding:0 3rem'},reg?'Já tem conta? ':'Ainda não tem conta? ',h('button',{class:'link',onclick:()=>viewAuth(reg?'login':'register')},reg?'Entrar':'Criar conta'))))))}

/* ---------- aplicação ---------- */
async function load(){
 try{const d=await api('GET','/api/me');S.user=d.user;S.csrf=d.csrf;S.companies=d.companies}
 catch(e){if(e.status===401){return viewAuth()}root.replaceChildren(h('div',{style:'padding:2rem;max-width:60ch'},h('h2',{},'Não foi possível carregar'),h('p',{class:'err'},e.message),h('p',{},'Abra o site pelo servidor (npm start), em http://localhost:3000. Não abra o index.html direto do arquivo. Confirme também que o banco está de pé e que o npm run migrate foi executado.')));return}
 if(!S.companies.some(c=>c.id===S.cid))S.cid=S.companies[0]?.id||null;
 if(!can('audit:read')&&S.tab==='auditoria'||!can('doc:read')&&S.tab!=='documentos')S.tab='documentos';
 render()}
function render(){
 const co=S.companies.find(c=>c.id===S.cid);
 root.replaceChildren(
  h('div',{class:'top'},h('strong',{},'Ativa'),h('span',{},S.user.name+' ',h('button',{class:'link',onclick:async()=>{await api('POST','/api/logout',{}).catch(()=>{});S.csrf=null;viewAuth()}},'Sair'))),
  h('div',{class:'layout'},sidebar(),h('main',{},co?mainCompany(co):h('div',{class:'empty'},'Você ainda não participa de nenhuma companhia. Crie uma ou aceite um convite ao lado.'))));
 if(co)loadTab()}
function sidebar(){
 return h('aside',{},h('h3',{},'Companhias'),
  h('ul',{},S.companies.map(c=>h('li',{},h('button',{'aria-current':c.id===S.cid,onclick:()=>{S.cid=c.id;S.tab='documentos';render()}},c.razao_social,h('small',{},PAPEIS[c.role]))))),
  h('details',{},h('summary',{},'Nova companhia'),form(async(d,f)=>{const c=await api('POST','/api/companies',d);S.cid=c.id;toast('Companhia criada');await load()},{label:'Criar companhia'},
    field('Razão social','razao_social',{required:true,max:200}),field('CNPJ','cnpj'),field('NIRE','nire'),field('Junta comercial','junta'))),
  h('details',{},h('summary',{},'Tenho um convite'),form(async(d,f)=>{await api('POST','/api/convites/aceitar',{token:d.token.trim()});toast('Convite aceito');await load()},{label:'Aceitar convite'},
    field('Código do convite','token',{required:true}))))}
function mainCompany(co){
 const tabs=[['documentos','Documentos',true],['membros','Membros',can('doc:read')],['auditoria','Auditoria',can('audit:read')]].filter(t=>t[2]);
 return [h('header',{},h('h2',{},co.razao_social),h('p',{class:'muted'},'Seu papel: '+PAPEIS[co.role])),
  h('div',{class:'tabs',role:'tablist'},tabs.map(([k,t])=>h('button',{role:'tab','aria-selected':S.tab===k,onclick:()=>{S.tab=k;render()}},t))),
  h('div',{id:'tab'},h('p',{class:'loading'},'Carregando…'))]}
async function loadTab(){
 const box=document.getElementById('tab'),base=`/api/companies/${S.cid}`;
 try{const fn={documentos:tabDocs,membros:tabMembers,auditoria:tabAudit}[S.tab];box.replaceChildren(...await fn(base))}
 catch(e){box.replaceChildren(h('p',{class:'err',role:'alert'},e.message))}}

async function tabDocs(base){
 const docs=await api('GET',base+'/documents'),out=[];
 if(can('doc:write'))out.push(h('details',{},h('summary',{},'Novo documento'),form(async(d,f)=>{if(!d.act_date)delete d.act_date;await api('POST',base+'/documents',d);toast('Documento criado');f.reset();loadTab()},{label:'Criar documento'},
  h('div',{class:'grid2'},field('Nome','name',{required:true,max:200}),field('Tipo','type',{options:TIPOS,required:true}),field('Quem pode ver','visibility',{options:VIS}),field('Data do ato','act_date',{type:'date'})))));
 if(!docs.length){out.push(h('div',{class:'empty'},can('doc:write')?'Nenhum documento ainda. Crie o primeiro acima e envie o arquivo.':'Nenhum documento disponível para o seu papel.'));return out}
 out.push(h('div',{class:'scroll'},h('table',{},h('thead',{},h('tr',{},['Documento','Tipo','Visibilidade','Data do ato','Versão','Integridade (SHA-256)','Backup',''].map(t=>h('th',{},t)))),
  h('tbody',{},docs.map(d=>h('tr',{},
   h('td',{},d.name),h('td',{},TIPOS[d.type]||d.type),h('td',{},h('span',{class:'tag'},d.visibility)),h('td',{},fmtDate(d.act_date)),
   h('td',{},d.versao?'v'+d.versao:'Sem arquivo'),h('td',{},d.sha256?h('code',{title:d.sha256},d.sha256.slice(0,12)+'…'):'—'),
   h('td',{},d.versao?h('span',{class:'tag'+(d.backup_state==='pendente'?' warn':'')},d.backup_state==='pendente'?'Pendente':d.backup_state):'—'),
   h('td',{},
    d.versao&&h('a',{class:'btn small ghost',href:`${base}/documents/${d.id}/versions/${d.versao}/download`},'Baixar'),' ',
    can('doc:write')&&h('label',{class:'btn small',style:'margin:0'},d.versao?'Nova versão':'Enviar arquivo',h('input',{type:'file',hidden:true,onchange:async ev=>{
     const file=ev.target.files[0];if(!file)return;
     if(file.size>20*1024*1024){toast('O arquivo excede 20 MB');return}
     try{await api('PUT',`${base}/documents/${d.id}/versions`,undefined,{body:file,headers:{'X-Filename':encodeURIComponent(file.name),'Content-Type':'application/octet-stream'}});toast('Versão enviada');loadTab()}catch(e){toast(e.message)}}})))))))));
 return out}

async function tabMembers(base){
 const ms=await api('GET',base+'/members'),out=[];
 if(can('member:manage'))out.push(h('details',{},h('summary',{},'Convidar pessoa'),(()=>{const res=h('div');const f=form(async(d,fm)=>{const r=await api('POST',base+'/members/invite',d);
  res.replaceChildren(h('p',{},'Convite criado. Envie este código por um canal seguro. Ele aparece só desta vez.'),h('code',{class:'token'},r.token));fm.reset()},{label:'Gerar convite'},
  h('div',{class:'grid2'},field('E-mail','email',{type:'email',required:true}),field('Papel','role',{options:PAPEIS,required:true})));return h('div',{},f,res)})()));
 out.push(h('div',{class:'scroll'},h('table',{},h('thead',{},h('tr',{},['Nome','E-mail','Papel'].map(t=>h('th',{},t)))),
  h('tbody',{},ms.map(m=>h('tr',{},h('td',{},m.name),h('td',{},m.email),h('td',{},can('member:manage')?(()=>{
   const s=h('select',{'aria-label':'Papel de '+m.name,onchange:async()=>{try{await api('PATCH',`${base}/members/${m.id}`,{role:s.value});toast('Papel atualizado');loadTab()}catch(e){toast(e.message);s.value=m.role}}},
    ...Object.entries(PAPEIS).map(([v,t])=>h('option',{value:v,selected:v===m.role},t)));return s})():PAPEIS[m.role])))))));
 return out}

async function tabAudit(base){
 const ev=await api('GET',base+'/audit');
 if(!ev.length)return[h('div',{class:'empty'},'Nenhum evento registrado.')];
 return[h('p',{class:'muted'},'Os 200 eventos mais recentes. Registros não podem ser alterados nem apagados.'),
  h('div',{class:'scroll'},h('table',{},h('thead',{},h('tr',{},['Quando','Quem','Recurso','Ação','Resultado','Correlação'].map(t=>h('th',{},t)))),
   h('tbody',{},ev.map(e=>h('tr',{},h('td',{},fmtTime(e.at)),h('td',{},e.ator||'—'),h('td',{},e.resource),h('td',{},e.action),h('td',{},h('span',{class:'tag'+(e.result!=='ok'?' warn':'')},e.result)),h('td',{},h('code',{},String(e.correlation_id).slice(0,8))))))))]}

load();
