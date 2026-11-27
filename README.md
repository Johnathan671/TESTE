# Ativa — MVP (incremento 1)
Requisitos: Node 20.6+ e Docker (para o PostgreSQL local).

    docker compose up -d
    cp .env.example .env
    npm install
    npm run migrate -- --seed   # cria esquema e usuário FICTÍCIO (a senha é impressa no terminal)
    npm start                   # http://localhost:3000
    npm test                    # testes de isolamento entre companhias (use um banco de desenvolvimento)

## O que existe
- Cadastro/login com sessão em cookie HttpOnly (token guardado como hash), CSRF por cabeçalho, limite de tentativas, senhas com scrypt.
- Companhias, membros, papéis e convites; autorização no servidor por companhia ativa + associação + papel + visibilidade do documento.
- Isolamento: `scope()` no servidor (não-membro recebe 404) e FK composta `(company_id, document_id)` no banco.
- Documentos e versões: binário em `STORAGE_DIR` (privado, fora de `public/`), SHA-256 calculado no servidor, download autorizado.
- Auditoria somente de inclusão (trigger bloqueia UPDATE/DELETE), sem conteúdo de documentos.

## Ainda não existe
MFA e recuperação de conta; Row Level Security; antimalware; armazenamento S3 e criptografia em repouso; job de backup/restauração (`backup_state` fica `pendente` até existir); envio de e-mail dos convites; minutas e regras jurídicas versionadas; planos e cobrança; revogação de sessões pela interface; cabeçalho HSTS/HTTPS (use proxy TLS em produção); revisão de segurança e jurídica antes de dados reais.
