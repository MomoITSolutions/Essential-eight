#!/usr/bin/env bash
# One-shot deploy for Azure App Service (Linux, Node 22).
# Works from Azure Cloud Shell (shell.azure.com) — no local install needed:
#   1. Upload this project zip via Cloud Shell's Upload button, then:
#      unzip essential-eight-azure.zip && cd e8-azure
#   2. ./deploy.sh <app-name> <resource-group> <entra-client-id> <entra-tenant-id>
set -euo pipefail

APP_NAME="${1:?Usage: ./deploy.sh <app-name> <resource-group> <client-id> <tenant-id>}"
RG="${2:?resource group required}"
CLIENT_ID="${3:?Entra client id required}"
TENANT_ID="${4:?Entra tenant id required}"
LOCATION="${LOCATION:-australiaeast}"
SKU="${SKU:-B1}"

echo "==> Creating/updating app '$APP_NAME' in '$RG' ($LOCATION, $SKU)"
az webapp up --name "$APP_NAME" --resource-group "$RG" --location "$LOCATION" \
  --runtime "NODE:22-lts" --sku "$SKU" --os-type Linux

echo "==> Setting build + Entra app settings"
az webapp config appsettings set --name "$APP_NAME" --resource-group "$RG" --settings \
  SCM_DO_BUILD_DURING_DEPLOYMENT=true \
  VITE_ENTRA_CLIENT_ID="$CLIENT_ID" \
  VITE_ENTRA_TENANT_ID="$TENANT_ID" >/dev/null

echo "==> Redeploying so Oryx rebuilds with the Vite env vars baked in"
az webapp up --name "$APP_NAME" --resource-group "$RG" --runtime "NODE:22-lts" --os-type Linux

echo ""
echo "Deployed: https://${APP_NAME}.azurewebsites.net"
echo "Reminder: add that URL as an SPA redirect URI on the Entra app registration."
