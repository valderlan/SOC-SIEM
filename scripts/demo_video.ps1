[CmdletBinding()]
param(
    [switch]$Prepare
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $projectRoot

$soclabExe = Join-Path $projectRoot ".venv\Scripts\soclab.exe"
$pytestExe = Join-Path $projectRoot ".venv\Scripts\pytest.exe"
if (-not (Test-Path $soclabExe)) {
    throw "Executavel .venv\Scripts\soclab.exe nao encontrado. Rode 'uv sync' ou '.\scripts\up.ps1' primeiro."
}

function Show-Banner {
    param(
        [string]$Title,
        [string[]]$Lines
    )
    Clear-Host
    Write-Host "==============================================================================" -ForegroundColor Cyan
    Write-Host "  $Title" -ForegroundColor Cyan
    Write-Host "==============================================================================" -ForegroundColor Cyan
    foreach ($line in $Lines) {
        Write-Host "  $line" -ForegroundColor White
    }
    Write-Host "------------------------------------------------------------------------------" -ForegroundColor DarkCyan
}

function Show-Command {
    param([string]$Text)
    Write-Host ""
    Write-Host ">>> $Text" -ForegroundColor Yellow
}

function Show-Takeaway {
    param([string[]]$Lines)
    Write-Host ""
    Write-Host "------------------------------------------------------------------------------" -ForegroundColor Green
    foreach ($line in $Lines) {
        Write-Host "  $line" -ForegroundColor Green
    }
    Write-Host "------------------------------------------------------------------------------" -ForegroundColor Green
}

function Wait-Step {
    Write-Host ""
    $null = Read-Host "Pressione ENTER para continuar"
}

if ($Prepare.IsPresent) {
    Show-Banner "OPEN SOC LAB - PREPARACAO DO AMBIENTE" @(
        "Validando servicos, removendo bloqueios residuais e verificando conectividade inicial..."
    )

    Show-Command "docker compose --profile full exec -T soclab soclab unblock 172.28.0.200"
    docker compose --profile full exec -T soclab soclab unblock 172.28.0.200 | Out-Null

    Show-Command "soclab stage4 verify --quick"
    & $soclabExe stage4 verify --quick

    Show-Command "soclab attack check"
    & $soclabExe attack check

    Show-Takeaway @(
        "Ambiente pronto! Interfaces web do laboratorio:",
        "  - Servidor Web Alvo : http://127.0.0.1:8081",
        "  - Mailpit Webmail   : http://127.0.0.1:8025",
        "  - Shuffle SOAR      : http://localhost:3001",
        "  - Wazuh Dashboard   : https://localhost"
    )
    exit 0
}

# ============================================================================
# VISAO GERAL DA ARQUITETURA
# ============================================================================
Show-Banner "OPEN SOC LAB - AMBIENTE SOC/SIEM 100% OPEN-SOURCE" @(
    "Arquitetura integrada em Docker (rede isolada soclab-net 172.28.0.0/24):",
    "",
    "  [Kali Attacker .200] ---> [Linux Target .20: Nginx + SSH + Suricata + Wazuh Agent]",
    "                                         |",
    "                                         v (logs de host + EVE JSON da rede)",
    "                                   [Wazuh SIEM] ---> [Shuffle SOAR] ---> [API FastAPI]",
    "                                                                              |",
    "                                     +--------------------+-------------------+",
    "                                     v                    v                   v",
    "                              [nftables DROP]      [Mailpit E-mail]    [Evidencias +",
    "                           (isolado no container)  (HIGH / CRITICAL)    Auditoria SIEM]",
    "",
    "Politica de resposta automatica (API FastAPI):",
    "  - LOW / MEDIUM -> LOG      (apenas auditoria, sem bloqueio e sem spam)",
    "  - HIGH         -> NOTIFY   (evidencia forense + e-mail, sem bloqueio)",
    "  - CRITICAL     -> BLOCK_IP (bloqueio real no nftables + evidencia + e-mail)",
    "  - Salvaguarda  -> redes internas protegidas (172.28.0.0/25); host Windows em dry-run"
)
Wait-Step

# ============================================================================
# ETAPA 1/6: Verificacao do ambiente e estado inicial
# ============================================================================
Show-Banner "ETAPA 1/6 - VERIFICACAO DO AMBIENTE E ESTADO INICIAL" @(
    "Validando Wazuh SIEM, Suricata NIDS, Shuffle SOAR, Mailpit, API FastAPI,",
    "Wazuh Dashboard e a conectividade inicial do atacante (172.28.0.200)."
)

Show-Command "soclab stage4 verify --quick"
& $soclabExe stage4 verify --quick

Show-Command "Invoke-RestMethod -Uri http://127.0.0.1:8080/ready"
Invoke-RestMethod -Uri "http://127.0.0.1:8080/ready" | Format-Table -AutoSize

Show-Command "soclab attack check"
& $soclabExe attack check

Show-Takeaway @(
    "Resultado: Ambiente READY | API em modo LIVE isolado (linux-nftables) | Kali = OPEN",
    "Servidor Web monitorado: http://127.0.0.1:8081"
)
Wait-Step

# ============================================================================
# ETAPA 2/6: Cenario 1 - Reconhecimento (LOW / MEDIUM -> LOG)
# ============================================================================
Show-Banner "ETAPA 2/6 - CENARIO 1: RECONHECIMENTO (LOW / MEDIUM -> ACAO: LOG)" @(
    "Simulacao: ICMP ping, port scan Nmap (22, 80, 8080) e sonda HTTP em /admin.",
    "Politica: registrar eventos em auditoria (LOG), sem bloqueio e sem disparo de e-mail."
)

Show-Command "soclab attack recon"
& $soclabExe attack recon

Write-Host "`nAguardando processamento do pipeline Suricata -> Wazuh -> Shuffle -> API..." -ForegroundColor DarkGray
Start-Sleep -Seconds 5

Show-Command "soclab nids alerts --limit 5"
& $soclabExe nids alerts --limit 5

Show-Command "Get-Content .\logs\audit.jsonl -Tail 2"
Get-Content .\logs\audit.jsonl -Tail 2

Show-Command "soclab attack check"
& $soclabExe attack check

Show-Takeaway @(
    "Resultado: Suricata detectou LOW/MEDIUM | API decidiu action=LOG | Kali segue OPEN",
    "Mailpit (sem disparo de alerta para severidade LOW/MEDIUM): http://127.0.0.1:8025"
)
Wait-Step

# ============================================================================
# ETAPA 3/6: Cenario 2 - Web SQL Injection (HIGH -> NOTIFY + Evidencia + Email)
# ============================================================================
Show-Banner "ETAPA 3/6 - CENARIO 2: WEB SQL INJECTION (HIGH -> ACAO: NOTIFY)" @(
    "Simulacao: requisicao HTTP com padrao UNION SELECT contra o Nginx.",
    "Defesa em profundidade: Suricata (NIDS) + log Nginx/Wazuh Agent (HIDS).",
    "Politica: NOTIFY + coleta de evidencia JSON + notificacao SMTP (ainda sem bloqueio)."
)

Show-Command "soclab attack web"
& $soclabExe attack web

Write-Host "`nAguardando correlacao SIEM -> Shuffle -> API -> Mailpit..." -ForegroundColor DarkGray
Start-Sleep -Seconds 8

Show-Command "soclab nids alerts --limit 3 --severity high"
& $soclabExe nids alerts --limit 3 --severity high

Show-Command "Get-Content .\logs\audit.jsonl -Tail 2"
Get-Content .\logs\audit.jsonl -Tail 2

Show-Command "soclab attack check"
& $soclabExe attack check

Show-Takeaway @(
    "Resultado: Alertas HIGH (NIDS + HIDS) | action=NOTIFY + evidence_path | Kali segue OPEN",
    "Notificacao enviada ao Mailpit: http://127.0.0.1:8025"
)
Wait-Step

# ============================================================================
# ETAPA 4/6: Cenario 3 - Brute-Force SSH & Path Traversal (CRITICAL -> BLOCK_IP)
# ============================================================================
Show-Banner "ETAPA 4/6 - CENARIO 3: BRUTE-FORCE SSH & /etc/passwd (CRITICAL -> BLOCK_IP)" @(
    "Simulacao: 6 tentativas falhas de SSH + tentativa de Path Traversal (/etc/passwd).",
    "Politica: Wazuh eleva para nivel 13 (CRITICAL) -> Shuffle -> API FastAPI aplica",
    "bloqueio real no firewall nftables do container alvo (ip saddr 172.28.0.200 drop)."
)

Show-Command "soclab attack ssh"
& $soclabExe attack ssh

Write-Host "`nAguardando correlacao SIEM -> Shuffle -> API -> nftables + Mailpit..." -ForegroundColor DarkGray
Start-Sleep -Seconds 10

Show-Command "soclab attack check"
& $soclabExe attack check

Show-Command "docker compose --profile full exec linux-target nft list chain inet filter input"
docker compose --profile full exec linux-target nft list chain inet filter input

Show-Takeaway @(
    "Resultado: IP 172.28.0.200 BLOQUEADO (timeout) com regra DROP ativa no nftables!",
    "Interfaces para inspecao do incidente:",
    "  - Servidor Web Alvo : http://127.0.0.1:8081 (acesso legitimo preservado)",
    "  - Mailpit Webmail   : http://127.0.0.1:8025 (alerta CRITICAL - BLOCK_IP)",
    "  - Shuffle SOAR      : http://localhost:3001 (execucoes do workflow)",
    "  - Wazuh Dashboard   : https://localhost     (Open SOC Lab - SOC Overview)"
)
Wait-Step

# ============================================================================
# ETAPA 5/6: Evidencia Forense JSON
# ============================================================================
Show-Banner "ETAPA 5/6 - COLETA AUTOMATICA DE EVIDENCIA FORENSE (logs/evidence/)" @(
    "Snapshot JSON gerado automaticamente pela API FastAPI no momento do incidente",
    "contendo o alerta normalizado e os metadados da decisao aplicada no firewall."
)

$latestEvidence = Get-ChildItem .\logs\evidence\ -Filter *.json | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if ($null -ne $latestEvidence) {
    Show-Command "Evidencia mais recente: logs\evidence\$($latestEvidence.Name)"
    $parsed = Get-Content $latestEvidence.FullName -Raw | ConvertFrom-Json
    $summary = [ordered]@{
        file        = "logs/evidence/$($latestEvidence.Name)"
        captured_at = $parsed.captured_at
        alert       = [ordered]@{
            alert_id     = $parsed.alert.alert_id
            severity     = $parsed.alert.severity
            src_ip       = $parsed.alert.src_ip
            dst_ip       = $parsed.alert.dst_ip
            dst_port     = $parsed.alert.dst_port
            protocol     = $parsed.alert.protocol
            signature_id = $parsed.alert.signature_id
            signature    = $parsed.alert.signature
        }
        response    = $parsed.response
    }
    $summary | ConvertTo-Json -Depth 4
}
else {
    Write-Host "Nenhum arquivo de evidencia encontrado em logs\evidence\." -ForegroundColor Red
}

Show-Takeaway @(
    "Resultado: Evidencia forense JSON persistida em disco (alert + response executed=true)"
)
Wait-Step

# ============================================================================
# ETAPA 6/6: Rollback (Desbloqueio) e Testes Automatizados
# ============================================================================
Show-Banner "ETAPA 6/6 - ROLLBACK (DESBLOQUEIO) E TESTES AUTOMATIZADOS" @(
    "Encerramento do incidente removendo a regra do nftables (soclab unblock),",
    "confirmando o retorno da conectividade e validando a suite de 97 testes unitarios."
)

Show-Command "docker compose --profile full exec soclab soclab unblock 172.28.0.200"
docker compose --profile full exec soclab soclab unblock 172.28.0.200

Show-Command "docker compose --profile full exec linux-target nft list chain inet filter input"
docker compose --profile full exec linux-target nft list chain inet filter input

Show-Command "soclab attack check"
& $soclabExe attack check

if (Test-Path $pytestExe) {
    Show-Command "pytest --basetemp .\.pytest_tmp -q"
    & $pytestExe --basetemp .\.pytest_tmp -q
}

Show-Takeaway @(
    "DEMONSTRACAO CONCLUIDA COM SUCESSO!",
    "HIDS + NIDS + SIEM + SOAR + Bloqueio Real Isolado + Evidencias + Dashboard + 97 Testes."
)
