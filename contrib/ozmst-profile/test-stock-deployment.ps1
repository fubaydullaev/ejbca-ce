# Run with PowerShell 7 and a local Docker engine. Only disposable test containers are used.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$PSNativeCommandUseErrorActionPreference = $false
function Invoke-Docker {
    & docker @args
    if ($LASTEXITCODE -ne 0) { throw "Docker command failed: $($args[0])" }
}
function Wait-Application {
    param([string[]]$Command, [string]$ReadyPattern)
    for ($attempt = 0; $attempt -lt 60; $attempt++) {
        if ((& docker inspect --format '{{.State.Status}}' $container) -ne 'running') {
            throw 'Test application container stopped during startup'
        }
        $output = & docker exec $container @Command 2>&1
        if ($LASTEXITCODE -eq 0 -and ($output -join "`n") -match $ReadyPattern) { return }
        Start-Sleep -Seconds 5
    }
    throw 'Application CLI did not become ready'
}
$container = 'ozmst-deployment-test-' + [Guid]::NewGuid().ToString('N').Substring(0,12)
$directory = Join-Path ([IO.Path]::GetTempPath()) $container
New-Item -ItemType Directory -Path $directory | Out-Null
$password = [Guid]::NewGuid().ToString('N')
$created = $false
try {
    Invoke-Docker run -d --name $container --network none --hostname localhost -e TLS_SETUP_ENABLED=simple 'keyfactor/ejbca-ce@sha256:ef574ed81c1e2bb335902f1097b09f9408fe32f2c3abbccfe80999d1c9b50164' | Out-Null
    $created = $true
    $cli = '/opt/keyfactor/ejbca/bin/ejbca.sh'
    Wait-Application @($cli, 'ca', 'listcas') 'CA Name: ManagementCA'
    $store = Join-Path $directory 'baseline.p12'
    $request = Join-Path $directory 'baseline.csr'
    & keytool -genkeypair -alias baseline -keyalg RSA -keysize 2048 -dname CN=OzmstBaseline -validity 7 -storetype PKCS12 -keystore $store -storepass $password -keypass $password -noprompt
    if ($LASTEXITCODE -ne 0) { throw 'RSA key generation failed' }
    & keytool -certreq -alias baseline -keystore $store -storepass $password -file $request
    if ($LASTEXITCODE -ne 0) { throw 'RSA CSR generation failed' }
    Invoke-Docker cp $request "${container}:/tmp/baseline.csr"
    Invoke-Docker exec $container $cli ra addendentity --username baseline --dn CN=OzmstBaseline --caname ManagementCA --type 1 --token USERGENERATED --password $password
    Invoke-Docker exec $container $cli createcert --username baseline --password $password -c /tmp/baseline.csr -f /tmp/baseline.pem
    $issued = Join-Path $directory 'baseline.pem'
    Invoke-Docker cp "${container}:/tmp/baseline.pem" $issued
    $certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem([IO.File]::ReadAllText($issued))
    $csr = [System.Security.Cryptography.X509Certificates.CertificateRequest]::LoadSigningRequestPem(
        [IO.File]::ReadAllText($request).Replace("NEW CERTIFICATE REQUEST", "CERTIFICATE REQUEST"),
        [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    if (($certificate.PublicKey.EncodedKeyValue.RawData -join ',') -ne ($csr.PublicKey.EncodedKeyValue.RawData -join ',')) {
        throw 'Issued certificate key differs from CSR'
    }
    $certificate.Dispose()
    $manifest = Get-Content (Join-Path $PSScriptRoot 'pki-specimens.json') -Raw | ConvertFrom-Json
    $fixture = $manifest.specimens | Where-Object kind -eq 'csr' | Select-Object -First 1
    $synthetic = Join-Path $directory 'synthetic.csr'
    $pem = "-----BEGIN CERTIFICATE REQUEST-----`n" + [Convert]::ToBase64String(
        [Convert]::FromHexString($fixture.der), [Base64FormattingOptions]::InsertLineBreaks) + "`n-----END CERTIFICATE REQUEST-----`n"
    [IO.File]::WriteAllText($synthetic, $pem)
    Invoke-Docker cp $synthetic "${container}:/tmp/synthetic.csr"
    Invoke-Docker exec $container $cli ra addendentity --username synthetic --dn CN=OzmstSynthetic --caname ManagementCA --type 1 --token USERGENERATED --password $password
    $result = & docker exec $container $cli createcert --username synthetic --password $password -c /tmp/synthetic.csr -f /tmp/synthetic.pem 2>&1
    $code = $LASTEXITCODE
    if ($code -eq 0 -or ($result -join "`n") -notmatch 'NoSuchAlgorithmException: no such algorithm: 1\.2\.860\.3\.15\.2\.1\.2\.1 for provider BC') {
        throw "Unexpected stock provider result: $($result -join '`n')"
    }
    Invoke-Docker exec $container sh -c 'test ! -s /tmp/synthetic.pem'
    Write-Output 'EJBCA deployment: RSA CSR issued; explicit synthetic OZmSt CSR rejected at BC key OID registration.'
} finally {
    if ($created) { & docker rm -f $container | Out-Null }
    $resolved = [IO.Path]::GetFullPath($directory)
    $expected = [IO.Path]::GetFullPath((Join-Path ([IO.Path]::GetTempPath()) $container))
    if ($resolved -eq $expected -and (Split-Path -Leaf $resolved) -eq $container) {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
