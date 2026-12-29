# Requires the isolated synthetic CA deployment and PowerShell 7.4+.
# Supply only the public CLI exports. All HTTP traffic stays inside the container.
#Requires -Version 7.4
param([Parameter(Mandatory)][string]$Container,
      [Parameter(Mandatory)][string]$PublicDir,
      [Parameter(Mandatory)][string]$ProviderDir,
      [switch]$CheckRevocation)
$ErrorActionPreference='Stop'
$network=docker inspect --format '{{.HostConfig.NetworkMode}}' $Container
if($LASTEXITCODE -or $network -ne 'none'){throw 'Expected a network-isolated test instance'}
$dir=(Get-Item -LiteralPath $PublicDir).FullName
$bundle=(Get-Item -LiteralPath $ProviderDir).FullName
$tmp=Join-Path ([IO.Path]::GetTempPath()) ('crl-evidence-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $tmp | Out-Null
try {
    $cp="$tmp;$bundle\bcprov.jar;$bundle\bcpkix.jar;$bundle\bcutil.jar"
    javac -proc:none -cp $cp -d $tmp "$PSScriptRoot\VerifyCrlStore.java"
    if($LASTEXITCODE){throw 'Compilation failed'}
    $index=java "-Dorg.bouncycastle.ozmst.algorithm2.config=$bundle\synthetic-profiles.properties" -cp $cp VerifyCrlStore $dir
    if($LASTEXITCODE -or $index -notmatch '^[A-Za-z0-9+/]{27}=$'){throw 'Invalid signed reference set'}
    $base='https://localhost:8443/ejbca/publicweb/crls/search.cgi?iHash='+[Uri]::EscapeDataString($index)
    $destination='/tmp/'+(Split-Path $tmp -Leaf)+'.der'
    $cases=[ordered]@{
        ''='complete.crl'
        '&delta='='delta.crl'
        '&crlnumber=1'='initial.crl'
        '&crlnumber=2'='complete.crl'
        '&crlnumber=3&delta='='delta.crl'
        '&crlnumber=3'='delta.crl'
        '&crlnumber=99'=$null
    }
    foreach($query in $cases.Keys){
        # This loopback deployment uses an ephemeral self-signed TLS certificate.
        $status=docker exec $Container curl --max-time 12 -ksS -o $destination -w '%{http_code}' "$base$query"
        if($LASTEXITCODE){throw "CRL retrieval failed $query"}
        docker exec $Container cat $destination > "$tmp\response.der"
        if($LASTEXITCODE){throw 'Cannot read servlet response'}
        $file=$cases[$query]
        if($file){
            if($status -ne '200' -or (Get-FileHash "$tmp\response.der").Hash -ne (Get-FileHash "$dir\$file").Hash){
                throw "Unexpected list for $query ($status)"
            }
            if($CheckRevocation){
                # Use the actual downloaded responses as PKIX inputs.
                $name=switch($file){
                    'initial.crl' {'ozmst-initial.crl'}
                    'complete.crl' {'ozmst-revoked.crl'}
                    'delta.crl' {'ozmst-delta.crl'}
                }
                Copy-Item "$tmp\response.der" "$tmp\$name"
            }
        }elseif($status -ne '204' -or (Get-Item "$tmp\response.der").Length -ne 0){
            throw 'Missing number must return an empty HTTP 204'
        }
        "HTTP $status $query $file"
    }
    if($CheckRevocation){
        Copy-Item "$dir\root.pem" "$tmp\ozmst-root-ca.pem"
        Copy-Item "$dir\root-leaf.pem" "$tmp\ozmst-root-leaf.pem"
        Copy-Item "$dir\delta-leaf.pem" "$tmp\ozmst-delta-leaf.pem"
        Copy-Item "$dir\root-leaf-request.csr" $tmp
        Copy-Item "$tmp\ozmst-revoked.crl" "$tmp\ozmst-delta-base.crl"
        javac -proc:none -cp $cp -d $tmp "$PSScriptRoot\VerifyRootCaDeployment.java"
        if($LASTEXITCODE){throw 'Revocation verifier compilation failed'}
        java "-Dorg.bouncycastle.ozmst.algorithm2.config=$bundle\synthetic-profiles.properties" -cp $cp VerifyRootCaDeployment $tmp
        if($LASTEXITCODE){throw 'HTTP revocation verification failed'}
    }
} finally {
    if($destination){docker exec $Container rm -f $destination | Out-Null}
    Remove-Item -LiteralPath $tmp -Recurse -Force
}
