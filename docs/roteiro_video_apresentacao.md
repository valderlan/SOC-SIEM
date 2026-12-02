# Roteiro de Gravação de Vídeo Sem Áudio (5 a 8 min — Somente Tela)

Este guia foi feito para você gravar um **vídeo sem microfone (somente captura de tela)**, onde o próprio terminal exibe **quadros explicativos limpos em português** antes e depois de cada cena para quem assiste entender tudo apenas lendo a tela.

O script [`scripts/demo_video.ps1`](../scripts/demo_video.ps1) limpa a tela a cada etapa (`Clear-Host`), exibe o título, explica o que vai acontecer, executa os comandos e pausa esperando você apertar **`ENTER`**.

---

## Parte 1 — Preparar ANTES de apertar REC (não grave esta parte)

1. Abra o **Docker Desktop** e confirme que ele está ativo.
2. Abra o **PowerShell** na raiz do repositório (`SOC-SIEM`), aumente a fonte (`Ctrl + Roda do Mouse`) para ficar bem legível e rode:
   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
   .\scripts\up.ps1 -SkipBuild
   .\scripts\demo_video.ps1 -Prepare
   ```
   *(Confirme no final `STAGE 4 STATUS: READY` e `ACCESS: OPEN`.)*
3. Abra o **navegador** e deixe estas **4 abas abertas e já logadas**, nesta ordem:
   - **Aba 1:** `http://127.0.0.1:8081` *(site alvo Nginx)*
   - **Aba 2:** `http://127.0.0.1:8025` *(Mailpit — clique em **Delete all** no topo para começar vazio)*
   - **Aba 3:** `http://localhost:3001` *(Shuffle — `admin` / `soclab-shuffle-admin`, aberto no workflow **`SOC Lab - Wazuh Automated Response`**)*
   - **Aba 4:** `https://localhost` *(Wazuh Dashboard — `admin` / `SecretPassword`, aberto em **`Open SOC Lab - SOC Overview`** com filtro **`Last 15 minutes`**)*
4. Volte para o **PowerShell** e rode:
   ```powershell
   .\scripts\demo_video.ps1
   ```
   A **Tela de Abertura** (com o diagrama completo da arquitetura e a tabela da política de resposta) vai aparecer limpa e parada na tela.

---

## Parte 2 — Apertar REC e Gravar (só apertar `ENTER` e trocar de aba)

> **Regra de ouro para vídeo sem áudio:** toda vez que aparecer um texto novo ou você abrir uma aba do navegador, **espere 4 a 6 segundos parado** antes de clicar de novo, para dar tempo de quem assiste ler com calma!

| Passo | O que você faz | Tempo de pausa para leitura | O que aparece para quem assiste |
| :---: | :--- | :---: | :--- |
| **1** | **Aperta REC** já na **Tela de Abertura** do PowerShell | `6–8s` | Diagrama da arquitetura completa (`Kali -> Linux Target -> Wazuh -> Shuffle -> API FastAPI -> nftables/Mailpit/Dashboard`) e resumo da política. |
| **2** | Aperta **`ENTER`** (**Cena 1/6**) $\rightarrow$ espera rodar $\rightarrow$ vai na **Aba 1 (Nginx)** $\rightarrow$ volta ao PowerShell | `4s` no terminal + `3s` na Aba 1 | `STAGE 4 STATUS: READY`, `/ready` (`linux-nftables`, `dry_run=False`), `ACCESS: OPEN` e o site alvo funcionando. |
| **3** | Aperta **`ENTER`** (**Cena 2/6 — `recon`**) $\rightarrow$ espera rodar $\rightarrow$ mostra rapidamente a **Aba 2 (Mailpit)** $\rightarrow$ volta ao PowerShell | `5s` no terminal + `3s` na Aba 2 | Suricata detecta `LOW/MEDIUM`, API registra `action: LOG`, acesso continua `OPEN` e Mailpit segue vazio (sem spam). |
| **4** | Aperta **`ENTER`** (**Cena 3/6 — `web` SQLi**) $\rightarrow$ espera rodar $\rightarrow$ vai na **Aba 2 (Mailpit)** e clica no e-mail **`HIGH - NOTIFY`** $\rightarrow$ volta ao PowerShell | `4s` no terminal + `6s` no e-mail | Defesa em profundidade (2 alertas `HIGH`: NIDS + HIDS), `action: NOTIFY` com `evidence_path`, acesso segue `OPEN` e e-mail enriquecido no Mailpit. |
| **5** | Aperta **`ENTER`** (**Cena 4/6 — `ssh` + `/etc/passwd`**) $\rightarrow$ espera rodar $\rightarrow$ passa nas **4 abas do navegador** nesta ordem: | `5s` no terminal + `5s` em cada aba | Terminal mostra **`ACCESS: BLOCKED`** e a regra real **`ip saddr 172.28.0.200 drop`** no `nftables`! |
| | $\hookrightarrow$ **Aba 1 (Nginx):** aperta **`F5`** | `4s` | Prova que o site continua funcionando no Windows (só o IP do atacante foi bloqueado). |
| | $\hookrightarrow$ **Aba 2 (Mailpit):** clica no e-mail **`CRITICAL - BLOCK_IP`** | `6s` | Mostra `Executed: True`, `Adapter: linux-nftables` e caminho da evidência. |
| | $\hookrightarrow$ **Aba 3 (Shuffle):** clica na aba **`Debug`** (topo central) e clica na execução mais recente | `6s` | Mostra o workflow `SOC Lab - Wazuh Automated Response` com execuções `FINISHED`. |
| | $\hookrightarrow$ **Aba 4 (Wazuh Dashboard):** clica em **`Refresh`** (canto superior direito) e rola devagar até embaixo | `10s` | Mostra os 6 gráficos (`Total`, `Severidade`, `Host/Decoder`, `Tendência`, `Suricata NIDS`, **`Respostas Automatizadas do SOAR`**) e a tabela de **Threat Hunting**. |
| **6** | Volta ao PowerShell e aperta **`ENTER`** (**Cena 5/6 — Evidência Forense**) | `6s` | Mostra o JSON limpo da evidência forense capturada em `logs/evidence/` cabendo inteiro na tela. |
| **7** | Aperta **`ENTER`** (**Cena 6/6 — Unblock + Testes**) $\rightarrow$ espera terminar $\rightarrow$ **aperta STOP** | `5s` na tela final | Mostra `soclab unblock 172.28.0.200`, `nftables` limpo, acesso voltando para `ACCESS: OPEN` e **`97 passed`** no `pytest`. |

---

## Parte 3 — Checklist Antes de Enviar o Código + Vídeo

1. **Se entregar via GitHub:** faça o commit e envie o link do repositório + o arquivo do vídeo (`.gitignore` já impede envio de `.env`, `.venv/`, `infra/wazuh-docker/`, `logs/` e `runtime/`).
2. **Se entregar em arquivo `.zip`:** inclua `src/`, `tests/`, `scripts/`, `docs/`, `infra/` (**sem** `infra/wazuh-docker/`), `compose.yaml`, `Dockerfile`, `pyproject.toml`, `.env.example`, `.gitignore`, `.gitattributes` e `README.md`. **Não inclua** `.env`, `.venv/`, `runtime/`, `logs/`, `.pytest_tmp/` nem caches.
