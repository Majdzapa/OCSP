# =============================================================================
# Windows PowerShell helper: Start Incert OCSP with PostgreSQL 16 + Utimaco
# Usage:
#   .\scripts\start-postgres-utimaco.ps1          # Docker mode (PostgreSQL + Utimaco)
#   .\scripts\start-postgres-utimaco.ps1 -Local   # Native Windows JVM (cs_pkcs11_R3.dll) + Docker Postgres/RabbitMQ
# =============================================================================
param(
    [switch]$Local
)

$ErrorActionPreference = "Stop"
$UtimacoDir = Join-Path $PWD "ocsp-responder\src\main\resources\utimaco"
$CfgPath = Join-Path $UtimacoDir "cs_pkcs11_R3.cfg"

if ($Local) {
    Write-Host "[*] Starting PostgreSQL 16 and RabbitMQ in Docker..." -ForegroundColor Cyan
    docker compose -f docker-compose.yml -f docker-compose.postgres.yml up -d postgres rabbitmq

    $env:CS_PKCS11_R3_CFG = $CfgPath
    Write-Host "[*] CS_PKCS11_R3_CFG=$env:CS_PKCS11_R3_CFG" -ForegroundColor Green
    Write-Host "[*] Starting ocsp-responder natively with profile=local (PostgreSQL + SELF_MANAGEMENT + Utimaco)..." -ForegroundColor Cyan
    mvn -f ocsp-responder\pom.xml spring-boot:run -Dspring-boot.run.profiles=local
} else {
    Write-Host "[*] Starting full Docker stack (PostgreSQL 16 + Utimaco + ocsp-responder)..." -ForegroundColor Cyan
    docker compose -f docker-compose.yml -f docker-compose.postgres.yml -f docker-compose.utimaco.yml up --build -d
    docker compose ps
}

