# DNS Whalebone Check (Terminais Desktop)

Validador multiplataforma (Windows, macOS e Linux) de bloqueios DNS (**Whalebone / NOS**) em **Arquitetura Hexagonal (Ports & Adapters)**, com suporte a **Modo Sandbox** (mini-proxy DNS local + EDNS0 sem alterar o host) e **Modo Sistema**, inspeção TLS, sonda HTTP/HTTPS com connection pinning, captura de evidências visuais e exportação segura.

---

## Principais Funções

1. **Modos de Execução Claros (Sandbox vs. Sistema)**
   - **Modo Sandbox (`sandbox`)**: inicia um mini-proxy DNS local efêmero em `127.0.0.1:<porta>` (sem exigir `root` ou Docker), sem alterar `/etc/resolv.conf` ou configurações de rede do host, injetando opções **EDNS0** configuradas no `.env` (ou via CLI) e isolando o navegador headless com `--host-resolver-rules`.
   - **Modo Sistema (`system`)**: executa as consultas diretamente contra os servidores DNS escolhidos usando as ferramentas do host, com resolução isolada (`configure=False` no `dnspython`).

2. **Suporte Dinâmico a EDNS0 (RFC 6891)**
   - Permite configurar **zero, um ou múltiplos pares** `EDNS0_CODE` e `EDNS0_ID` (ex.: `11:22:33:44:55:66@aa:bb:cc:dd:ee:ff` ou `11:22:33:44:55:66`) via `.env` ou `--edns0`.
   - Quando nenhum par está configurado, os pacotes DNS são enviados **sem** seção EDNS0.

3. **Pipeline de Auditoria DNS → TLS → HTTP → Evidência**
   - **Resolução DNS Isolada**: consulta `A` via UDP (`timeout = 5s`) com fallback automático para TCP (quando a flag `TC` está ativa ou em erro UDP), resolução de `CNAME` e medição de latência (`ms`). Em falha DNS, aplica curto-circuito imediato em TLS e HTTP (`status="000"`, `ssl_status="DNS FALHOU"`).
   - **Handshake TLS em Duas Passadas**: tenta `TLSv1.3` com fallback para `TLSv1.2` direto no `target_ip:443` com SNI original; executa passada estrita (validação de CA) e passada `CERT_NONE` para extrair CN, expiração, SHA-256 e gravar dump PEM em `tls_logs/`.
   - **Sonda HTTP/HTTPS Pinada**: conecta diretamente ao IP resolvido preservando `Host` e `SNI`, segue até 4 redirects (`Location`, `<meta refresh>`, `window.location`), executa **retry ECMP** (até `6 × 250ms` quando o corpo retornado for `< 64` bytes, comum em `/passthrough`) e resolve até 10 hosts de subrecursos.
   - **Evidência Visual (`1200px`)**: captura via navegador desktop headless (Chrome/Edge/Brave/Chromium) com detecção de tela em branco, fallback automático para renderização Pillow (layout oficial NOS/Whalebone ou card estruturado) e **banner condicionado ao veredito `is_blocked`** (verde quando permitido, vermelho quando bloqueado).

4. **Relatórios, Exportação Segura e Re-exportação**
   - **`report.csv` incremental**: UTF-8, `csv.QUOTE_ALL`, `flush()` após cada URL, contendo as 20 colunas padrão mais a 21ª coluna `is_blocked` (`true` | `false`).
   - **`run.log` com sigilo**: registra toda a execução mascarando senhas SCP como `***`.
   - **Arquivamento e SCP**: compactação em `.tar.gz` ou `.zip` e envio via `scp` usando `SSH_ASKPASS` (`SSH_ASKPASS_REQUIRE=force`) com fallback para `PTY` em sistemas POSIX, além de rejeição de metacaracteres de shell em host/usuário.
   - **Re-exportação**: opção no menu interativo (`[5]`) para compactar e enviar um diretório `test_results_*` já existente sem rodar novos testes de rede.

---

## Requisitos

- Python `>= 3.9`
- Dependências declaradas em [pyproject.toml](pyproject.toml):
  - `dnspython >= 2.6.1`
  - `Pillow >= 10.3.0`
- Opcionais no sistema:
  - Navegador desktop (Chrome, Edge, Brave ou Chromium) para captura real de página (se ausente, usa fallback Pillow automaticamente).
  - Cliente `scp` (OpenSSH) caso utilize envio remoto.

---

## Instalação

### Com `uv` (Recomendado)

Não é necessário criar ambiente virtual manualmente — o `uv` resolve as dependências do [pyproject.toml](pyproject.toml) automaticamente:

```bash
# Menu interativo
uv run dns-whalebone-check

# Ou com argumentos da CLI
uv run dns-whalebone-check --sandbox --dns 10.36.41.114 8.8.8.8
```

### Com `pip` / `venv`

```bash
# No diretório Terminais_Desktop/
python3 -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

---

## Como Utilizar

### 1. Menu Interativo

Execute com `uv run`, com o comando instalado ou via módulo:

```bash
uv run dns-whalebone-check
# ou (com venv ativado)
dns-whalebone-check
# ou
PYTHONPATH=src python3 -m dns_whalebone_check.bootstrap
```

No menu interativo você poderá:
1. Selecionar um dos **Use Cases** (`1`, `2`, `3`), informar **IPs DNS manualmente** (`4`), **re-exportar** um diretório existente (`5`) ou usar o `.env` (`6`).
2. Escolher explicitamente o **Modo de Execução**:
   - `[1] Modo Sandbox` (proxy DNS local `127.0.0.1` + EDNS0 do `.env`, sem alterar o host)
   - `[2] Modo Sistema` (ferramentas/configurações do sistema/host)
3. Definir arquivamento (`.tar.gz`, `.zip` ou nenhum) e envio opcional via SCP.

### 2. Via Linha de Comando (CLI)

**Modo Sandbox com EDNS0 dinâmico:**
```bash
uv run dns-whalebone-check --sandbox --dns 10.36.41.114 8.8.8.8 \
  --edns0 65001=11:22:33:44:55:66@aa:bb:cc:dd:ee:ff \
  --edns0 65002=11:22:33:44:55:66 \
  --urls https://www.google.com https://malware.test.attacker.online
```

**Modo Sistema usando Use Case e arquivamento ZIP:**
```bash
uv run dns-whalebone-check --system --use-case 1 --archive zip
```

**Execução automática a partir do `.env`:**
```bash
uv run dns-whalebone-check --from-env --env-file .env
```

**Opções principais da CLI:**
- `--sandbox` / `--system` / `--execution-mode {sandbox,system}`: define o modo de isolamento.
- `--edns0 CODE=ID`: adiciona par EDNS0 (repetível para múltiplos pares).
- `--dns <IP ...>`: lista de servidores DNS (maior precedência).
- `--use-case {1,2,3}`: seleciona Use Case pré-configurado.
- `--urls <URL ...>`: lista de domínios ou URLs (domínios sem esquema são normalizados para `https://`).
- `--from-env` / `--env-file <caminho>`: carrega configurações diretamente do `.env`.
- `--mode {auto,desktop,headless-card}`: modo de captura visual.
- `--output-dir <dir>`: diretório de saída (padrão: `./test_results_YYYYMMDD_HHMMSS`).
- `--archive {none,tar,zip}`: compactação ao final da execução.
- `--scp-host`, `--scp-port`, `--scp-user`, `--scp-path`: envio remoto via SCP.

---

## Configuração via `.env`

Crie um arquivo `.env` no diretório de execução (ou passe `--env-file`):

```dotenv
# Modo de execução opcional: sandbox | system
EXECUTION_MODE=sandbox

# Servidores DNS e URLs padrão
DNS_SERVERS=10.36.41.114,8.8.8.8
DOMAINS=www.google.com,malware.test.attacker.online,phishing.test.attacker.online

# Customização opcional dos Use Cases
USE_CASE_1_DNS=10.36.41.114,8.8.8.8

# Pares EDNS0 opcionais (deixe comentado/vazio para NÃO enviar EDNS0)
EDNS0_CODE_1=65001
EDNS0_ID_1=11:22:33:44:55:66@aa:bb:cc:dd:ee:ff
EDNS0_CODE_2=65002
EDNS0_ID_2=11:22:33:44:55:66

# Alternativa em par único ou lista:
# EDNS0_CODE=65001
# EDNS0_ID=11:22:33:44:55:66
# EDNS0_OPTIONS=65001=11:22:33:44:55:66@aa:bb:cc:dd:ee:ff,65002=11:22:33:44:55:66

# Exportação opcional
ARCHIVE_FORMAT=zip
SCP_ENABLED=false
SCP_HOST=192.168.1.50
SCP_PORT=22
SCP_USER=auditor
SCP_REMOTE_PATH=~/evidencias/
# SCP_PASSWORD= (omitir para digitação oculta segura)

# Se true, executa direto sem abrir o menu interativo
AUTO_RUN=false
```

---

## Estrutura do Projeto (Arquitetura Hexagonal)

```text
Terminais_Desktop/
├── pyproject.toml
├── README.md
├── dns_whalebone_check.py                  # Script legado preservado para referência/paridade
├── src/dns_whalebone_check/
│   ├── bootstrap.py                        # Composition Root (DI explícita)
│   ├── domain/
│   │   ├── models.py                       # Entidades e Value Objects
│   │   └── services.py                     # Regras puras (veredito is_blocked, extração Whalebone)
│   ├── application/
│   │   ├── ports.py                        # Contratos Protocol
│   │   ├── run_audit.py                    # Caso de uso principal de auditoria
│   │   └── reexport.py                     # Caso de uso de re-exportação
│   └── adapters/
│       ├── inbound/                        # cli.py, env_loader.py, menu.py
│       └── outbound/                       # dns_resolver.py, sandbox_dns_proxy.py, tls_inspector.py,
│                                           # http_probe.py, browser_capture.py, pillow_renderer.py,
│                                           # report_writer.py, exporter.py
└── tests/
    ├── unit/
    ├── integration/
    └── parity/
```

---

## Testes

Execute a suíte de testes unitários, de integração e de paridade com:

```bash
uv run --extra dev pytest -v
# ou (com venv ativado)
pytest -v
```
