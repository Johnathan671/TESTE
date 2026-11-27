// Cria o esquema do banco. Uso: npm run migrate            (só o esquema)
//                              npm run migrate -- --seed   (esquema + usuário fictício)
const { Client } = require('pg');
const crypto = require('crypto');

const SQL = `
create table if not exists users(
  id uuid primary key default gen_random_uuid(),
  email text not null unique,
  name text not null,
  pass_hash text not null,
  created_at timestamptz not null default now());

create table if not exists sessions(
  id text primary key,
  user_id uuid not null references users(id) on delete cascade,
  csrf text not null,
  expires_at timestamptz not null,
  revoked_at timestamptz,
  created_at timestamptz not null default now());

create table if not exists companies(
  id uuid primary key default gen_random_uuid(),
  razao_social text not null,
  cnpj text, nire text, junta text,
  created_at timestamptz not null default now());

create table if not exists memberships(
  company_id uuid not null references companies(id) on delete cascade,
  user_id uuid not null references users(id) on delete cascade,
  role text not null check (role in ('admin','diretor','acionista','conselheiro','auditor','leitor')),
  primary key (company_id, user_id));

create table if not exists invitations(
  id uuid primary key default gen_random_uuid(),
  company_id uuid not null references companies(id) on delete cascade,
  email text not null,
  role text not null check (role in ('admin','diretor','acionista','conselheiro','auditor','leitor')),
  token_hash text not null,
  expires_at timestamptz not null,
  accepted_at timestamptz,
  created_at timestamptz not null default now());

create table if not exists documents(
  id uuid primary key default gen_random_uuid(),
  company_id uuid not null references companies(id) on delete cascade,
  name text not null,
  type text not null check (type in ('estatuto','livro','ata_assembleia','ata_conselho','apoio')),
  status text not null default 'ativo',
  visibility text not null default 'restrito' check (visibility in ('restrito','conselho','acionistas','geral')),
  act_date date,
  created_by uuid references users(id),
  created_at timestamptz not null default now(),
  unique (id, company_id));

create table if not exists document_versions(
  id uuid primary key default gen_random_uuid(),
  company_id uuid not null,
  document_id uuid not null,
  version_no int not null,
  storage_key text not null,
  sha256 text not null,
  size bigint not null,
  filename text not null,
  state text not null default 'ativo',
  backup_state text not null default 'pendente',
  created_by uuid references users(id),
  created_at timestamptz not null default now(),
  unique (document_id, version_no),
  foreign key (document_id, company_id) references documents(id, company_id) on delete cascade);

create table if not exists audit_events(
  id bigserial primary key,
  "at" timestamptz not null default now(),
  company_id uuid,
  actor_id uuid,
  resource text not null,
  action text not null,
  result text not null default 'ok',
  ip text,
  correlation_id uuid);

create index if not exists audit_company_at on audit_events(company_id, "at" desc);
create index if not exists doc_company on documents(company_id);

create or replace function audit_no_change() returns trigger language plpgsql as
$$ begin raise exception 'audit_events é somente de inclusão'; end $$;
drop trigger if exists audit_immutable on audit_events;
create trigger audit_immutable before update or delete on audit_events
  for each row execute function audit_no_change();
`;

const hash = pw => {
  const s = crypto.randomBytes(16);
  return s.toString('hex') + ':' + crypto.scryptSync(pw, s, 64).toString('hex');
};

(async () => {
  if (!process.env.DATABASE_URL) {
    console.error('DATABASE_URL não definida. Crie o arquivo .env (copie de .env.example).');
    process.exit(1);
  }
  const c = new Client({ connectionString: process.env.DATABASE_URL });
  await c.connect();
  try {
    await c.query('begin');
    await c.query(SQL);
    if (process.argv.includes('--seed')) {
      const pw = crypto.randomBytes(9).toString('base64url'); // 12 caracteres
      const email = 'demo@ativa.local';
      const { rows: [u] } = await c.query(
        `insert into users(email,name,pass_hash) values($1,'Usuário Demo',$2)
         on conflict (email) do update set pass_hash=excluded.pass_hash returning id`, [email, hash(pw)]);
      const { rows: ex } = await c.query(
        `select c.id from companies c join memberships m on m.company_id=c.id
         where m.user_id=$1 and c.razao_social='Empresa Demo S.A.'`, [u.id]);
      if (!ex.length) {
        const { rows: [co] } = await c.query(`insert into companies(razao_social) values('Empresa Demo S.A.') returning id`);
        await c.query(`insert into memberships(company_id,user_id,role) values($1,$2,'admin')`, [co.id, u.id]);
      }
      console.log('\nUsuário fictício criado:\n  e-mail: ' + email + '\n  senha:  ' + pw + '\n');
    }
    await c.query('commit');
    console.log('Esquema do banco pronto.');
  } catch (e) {
    await c.query('rollback');
    console.error('Falha na migração:', e.message);
    process.exitCode = 1;
  } finally {
    await c.end();
  }
})();
