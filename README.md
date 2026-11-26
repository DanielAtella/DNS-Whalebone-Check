# DNS Whalebone Check

Repositório unificado com as ferramentas de auditoria e validação de bloqueios DNS (**Whalebone**) para **Terminais Desktop** e **Terminais Móveis (Android)**.

## Estrutura do Repositório

- [`Terminais_Desktop/`](Terminais_Desktop/README.md) — Validador multiplataforma (Windows, macOS e Linux) via CLI/menu (`dns-whalebone-check`), com **Modo Sandbox** (mini-proxy DNS local + **EDNS0**) e **Modo Sistema**, inspeção TLS, sonda HTTP/HTTPS e captura de evidências.
- [`Terminais_Moveis/`](Terminais_Moveis/README.md) — Ferramenta CLI (`whalebone-check` em `Terminais_Moveis/ConsoleLab/`) para auditoria em terminais móveis Android via **ConsoleLab**, **ADB** ou **Termux**, com seleção de slot SIM por **MSISDN**, captura de telas e relatórios estruturados.

---

## Pré-requisitos

- **Python** `>= 3.9`
- **[uv](https://docs.astral.sh/uv/)** instalado no sistema

---

## Como Utilizar (Diretório por Caso de Teste)

Para manter cada execução organizada e isolada (configurações, logs, relatórios e evidências), crie um **novo diretório** na raiz do repositório com o nome do caso de teste que será executado, copie o `.env.example` correspondente para dentro dele como `.env`, preencha os valores necessários e execute o comando `uv run --project ...` de dentro desse diretório.

Ambas as ferramentas detectam automaticamente o arquivo `.env` do diretório atual (`cwd`).

---

### 1. Terminais Desktop — Exemplo de Caso `EDNS0`

1. **Crie o diretório do caso e copie o modelo de `.env`:**

   ```bash
   mkdir -p EDNS0
   cp Terminais_Desktop/.env.example EDNS0/.env
   ```

2. **Edite `EDNS0/.env`** e preencha os parâmetros necessários para o teste (por exemplo, `EXECUTION_MODE=sandbox`, `DNS_SERVERS`, `DOMAINS` e os pares `EDNS0_CODE_*` / `EDNS0_ID_*`):

   ```dotenv
   EXECUTION_MODE=sandbox
   DNS_SERVERS=10.36.41.114,8.8.8.8
   DOMAINS=www.google.com,malware.test.attacker.online
   EDNS0_CODE_1=65001
   EDNS0_ID_1=11:22:33:44:55:66@aa:bb:cc:dd:ee:ff
   ```

3. **Acesse o diretório `EDNS0` e execute o projeto:**

   ```bash
   cd EDNS0
   uv run --project ../Terminais_Desktop dns-whalebone-check
   ```

   Para executar diretamente a partir do `.env` sem abrir o menu interativo:

   ```bash
   uv run --project ../Terminais_Desktop dns-whalebone-check --from-env
   ```

---

### 2. Terminais Móveis — Exemplo de Caso `MSISDN`

> **Nota:** O arquivo `pyproject.toml` do projeto de terminais móveis fica em `Terminais_Moveis/ConsoleLab/`, portanto o `--project` deve apontar para `../Terminais_Moveis/ConsoleLab`.

1. **Crie o diretório do caso e copie o modelo de `.env`:**

   ```bash
   mkdir -p MSISDN
   cp Terminais_Moveis/.env.example MSISDN/.env
   ```

2. **Edite `MSISDN/.env`** e preencha as credenciais do ConsoleLab, servidores DNS, IPs de bloqueio e o `TARGET_MSISDN` do teste:

   ```dotenv
   CONSOLELAB_BASE_URL=https://seu-consolelab.exemplo
   CONSOLELAB_API_KEY=seu_token_aqui
   DNS_SERVERS=8.8.8.8,1.1.1.1
   BLOCK_IPS=10.0.0.1
   TARGET_MSISDN=+351910000000
   URLS=https://example.com,https://malware.test
   ```

3. **Acesse o diretório `MSISDN` e execute o projeto:**

   ```bash
   cd MSISDN
   uv run --project ../Terminais_Moveis/ConsoleLab whalebone-check
   ```

   Exemplos úteis adicionais dentro de `MSISDN/`:

   ```bash
   # Listar dispositivos disponíveis no ConsoleLab
   uv run --project ../Terminais_Moveis/ConsoleLab whalebone-check --list-devices

   # Executar em um dispositivo específico com suporte a banner visual (Pillow)
   uv run --project ../Terminais_Moveis/ConsoleLab --extra imaging whalebone-check --udids <ADB_SERIAL_OU_DEVICE_ID>
   ```

---

## Documentação Detalhada

Para detalhes completos sobre flags de CLI, variáveis de ambiente, arquitetura e testes de cada ferramenta, consulte os READMEs individuais:

- [README — Terminais Desktop](Terminais_Desktop/README.md)
- [README — Terminais Móveis (ConsoleLab)](Terminais_Moveis/README.md)
