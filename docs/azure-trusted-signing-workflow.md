# Azure Trusted Signing CI Integration

Local and scripted builds already support Authenticode code signing directly via
`scripts\build-installer.ps1 -SignThumbprint <CERT_SHA1>` (or the
`HCK_SIGN_THUMBPRINT` environment variable), signing every release `.exe` prior
to WiX packaging and signing the final `.msi` prior to `.sha256` generation.

To enable passwordless OIDC **Azure Trusted Signing** in GitHub Actions
(`.github/workflows/release.yml`), add `id-token: write` under `jobs.build.permissions`
and insert the following optional steps immediately before packaging the ZIP and
immediately after `dotnet wix build`:

```yaml
      - name: Optional Azure Login for Trusted Signing
        if: ${{ vars.AZURE_TRUSTED_SIGNING_ENDPOINT != '' && secrets.AZURE_CLIENT_ID != '' }}
        uses: azure/login@v2
        with:
          client-id: ${{ secrets.AZURE_CLIENT_ID }}
          tenant-id: ${{ secrets.AZURE_TENANT_ID }}
          subscription-id: ${{ secrets.AZURE_SUBSCRIPTION_ID }}

      - name: Sign Release Executables (Azure Trusted Signing)
        if: ${{ vars.AZURE_TRUSTED_SIGNING_ENDPOINT != '' && secrets.AZURE_CLIENT_ID != '' }}
        uses: azure/trusted-signing-action@v0.5.1
        with:
          azure-tenant-id: ${{ secrets.AZURE_TENANT_ID }}
          azure-client-id: ${{ secrets.AZURE_CLIENT_ID }}
          use-federated-token: true
          endpoint: ${{ vars.AZURE_TRUSTED_SIGNING_ENDPOINT }}
          trusted-signing-account-name: ${{ vars.AZURE_TRUSTED_SIGNING_ACCOUNT }}
          certificate-profile-name: ${{ vars.AZURE_TRUSTED_SIGNING_CERT_PROFILE }}
          files-folder: target/release
          files-folder-filter: housecat-taskman.exe,hck.exe,hck-service.exe,hck-updater.exe
          file-digest: SHA256
          timestamp-rfc3161: http://timestamp.acs.microsoft.com
          timestamp-digest: SHA256
```

And after `dotnet wix build` (before computing the `.msi.sha256` file):

```yaml
      - name: Sign MSI Installer (Azure Trusted Signing)
        if: ${{ vars.AZURE_TRUSTED_SIGNING_ENDPOINT != '' && secrets.AZURE_CLIENT_ID != '' }}
        uses: azure/trusted-signing-action@v0.5.1
        with:
          azure-tenant-id: ${{ secrets.AZURE_TENANT_ID }}
          azure-client-id: ${{ secrets.AZURE_CLIENT_ID }}
          use-federated-token: true
          endpoint: ${{ vars.AZURE_TRUSTED_SIGNING_ENDPOINT }}
          trusted-signing-account-name: ${{ vars.AZURE_TRUSTED_SIGNING_ACCOUNT }}
          certificate-profile-name: ${{ vars.AZURE_TRUSTED_SIGNING_CERT_PROFILE }}
          files-folder: dist
          files-folder-filter: msi
          file-digest: SHA256
          timestamp-rfc3161: http://timestamp.acs.microsoft.com
          timestamp-digest: SHA256
```
