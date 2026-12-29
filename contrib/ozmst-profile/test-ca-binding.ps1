# Fresh isolated CA only. Requires PowerShell 7.4+, JDK 21 and the pinned local Docker image.
#Requires -Version 7.4
param([Parameter(Mandatory)][string]$ProviderDir,
      [Parameter(Mandatory)][string]$PatchedDir,
      [Parameter(Mandatory)][string]$EarLib,
      [Parameter(Mandatory)][string]$CliLib)
$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$false
$ec=$PSScriptRoot
$en='synthetic-binding-'+[guid]::NewGuid().ToString('N')
$d=Join-Path ([IO.Path]::GetTempPath()) $en
$ei=(Select-String -Path "$ec\test-stock-deployment.ps1" -Pattern 'keyfactor/ejbca-ce@sha256:[a-f0-9]{64}' | select -First 1).Matches.Value
$eccli='/opt/keyfactor/ejbca/bin/ejbca.sh'
$bundle=(Get-Item -LiteralPath $ProviderDir).FullName
$cpdir=(Get-Item -LiteralPath $PatchedDir).FullName
$option="-Dorg.bouncycastle.ozmst.algorithm2.config=$bundle\synthetic-profiles.properties"
$ecp="$d;$bundle\bcprov.jar;$bundle\bcutil.jar;$bundle\bcpkix.jar;$cpdir\cesecore-common.jar;$cpdir\cesecore-x509ca.jar;$EarLib\*"
$src="$ec/../../modules/ejbca-ejb-cli/src/org/ejbca/ui/cli/ca"
$created=$false

function Invoke-Ca {
    $diagnostic=docker exec $en $eccli @args 2>&1
    if($LASTEXITCODE){throw "CLI failed: $($args[0]) $($args[1])"}
    return $diagnostic
}
function RunCa {
    $null=Invoke-Ca @args
}
function Enroll([string]$leaf,[string]$user,[string]$subject,[string]$output,[switch]$Negative){
    $code=[guid]::NewGuid().ToString('N')
    RunCa ra addendentity --username $user --dn "CN=$subject" --caname OzmstRootCA --type 1 --token USERGENERATED --certprofile OzmstRootLeaf --eeprofile OzmstRootEntity --password $code
    $lines=docker exec $en $eccli createcert --username $user --password $code -c "/tmp/fixture/${leaf}-leaf-request.csr" -f "/tmp/fixture/$output" 2>&1
    $status=$LASTEXITCODE
    if($Negative){
        if(!$status -or !($lines -match 'Public key in the CA certificate does not match the configured certSignKey')){
            throw 'Expected certificate signing-key rejection'
        }
        docker exec $en test ! -s "/tmp/fixture/$output"
        if($LASTEXITCODE){throw 'Unexpected certificate returned'}
    } elseif($status){throw 'Control leaf issuance failed'}
}

function Export-Public([string]$file) {
    docker exec $en cat "/tmp/fixture/$file" > "$d\$file"
    if($LASTEXITCODE -or !(Get-Item "$d\$file").Length){throw "Missing public artifact $file"}
}

function Check-Distribution([string]$file,[int]$number,[switch]$Delta) {
    Export-Public $file
    $suffix=if($Delta){'&delta='}else{''}
    foreach($query in @($suffix,("&crlnumber=$number"+$suffix))){
        # The self-signed endpoint is reachable only on the isolated container loopback.
        $status=docker exec $en curl -ksS --max-time 12 -o /tmp/fixture/public-response.der -w '%{http_code}' "$base$query"
        if($LASTEXITCODE -or $status -ne '200'){throw "Distribution failed for $file $query (HTTP $status)"}
        docker exec $en cat /tmp/fixture/public-response.der > "$d\response.der"
        if($LASTEXITCODE -or [IO.File]::ReadAllBytes("$d\response.der").Length -eq 0 -or
           (Get-FileHash "$d\response.der").Hash -ne (Get-FileHash "$d\$file").Hash){
            throw "Different HTTP and CLI evidence for $file $query"
        }
    }
    "Latest and numbered HTTP responses match $file (list $number)"
}

function Check-Missing([int]$number) {
    $status=docker exec $en curl -ksS --max-time 12 -o /dev/null -w '%{http_code}:%{size_download}' "$base&crlnumber=$number"
    if($LASTEXITCODE -or $status -ne '204:0'){throw "Unexpected publication for list $number ($status)"}
    "List $number unavailable as expected (HTTP 204)"
}

function Assert-RejectedList([switch]$Delta) {
    $cmd=@('ca','createcrl','--caname','OzmstRootCA')
    if($Delta){$cmd+='-delta'}
    $crl=docker exec $en $eccli @cmd 2>&1
    $code=$LASTEXITCODE
    if(!$code -or !($crl -match 'Cannot verify the signature of the CRL')){
        throw "Required explicit CRL rejection with a nonzero exit. Received $code"
    }
    "Rejected alternate signer (delta=$Delta) with exit $code"
}

try {
    New-Item -ItemType Directory $d | Out-Null
    javac -proc:none -cp "$cpdir\ejbca-ejb-cli.jar;$ecp;$CliLib\*" -d $d "$src/BaseCaAdminCommand.java" "$src/CaCreateCrlCommand.java" "$ec/EndEntityFixture.java" "$ec/RootCaFixture.java" "$ec/VerifyCaSignerBinding.java"
    if($LASTEXITCODE){throw 'Compilation failed'}
    Copy-Item "$cpdir\ejbca-ejb-cli.jar" "$d\ejbca-ejb-cli.jar"
    jar uf "$d\ejbca-ejb-cli.jar" -C $d org
    if($LASTEXITCODE){throw 'CLI packaging failed'}
$argsEC=@('run','-d','--name',$en,'--network','none','--hostname','localhost','-e','TLS_SETUP_ENABLED=simple','-e','JAVA_TOOL_OPTIONS=-Dorg.bouncycastle.ozmst.algorithm2.config=/tmp/synthetic-profiles.properties')
function MapJar($file,$target){
    if(!(Test-Path -LiteralPath $file)){throw "Missing $file"}
    $script:argsEC+='--mount',"type=bind,source=$file,target=$target,readonly"
}
$dist='/opt/keyfactor/ejbca/dist'
$wf='/opt/keyfactor/wildfly-39.0.1.Final/modules/system/layers/base/org/bouncycastle'
foreach($lib in 'bcprov','bcutil','bcpkix'){
 foreach($dest in "$wf/$lib.jar","$wf/$lib/main/$lib-jdk18on-1.83.jar","$dist/ejbca.ear/lib/$lib-jdk18on-1.84.jar","$dist/ejbca-ejb-cli/lib/$lib-jdk18on-1.84.jar","$dist/clientToolBox/lib/$lib-jdk18on-1.84.jar"){
 MapJar "$bundle\$lib.jar" $dest
 }
}
MapJar "$bundle\synthetic-profiles.properties" /tmp/synthetic-profiles.properties
foreach($lib in 'cesecore-common','cesecore-x509ca'){MapJar "$cpdir\$lib.jar" "$dist/ejbca.ear/lib/$lib.jar"}
MapJar "$cpdir\cesecore-common.jar" "$dist/ejbca-ejb-cli/lib/cesecore-common.jar"
MapJar "$d\ejbca-ejb-cli.jar" "$dist/ejbca-ejb-cli/ejbca-ejb-cli.jar"

docker @argsEC $ei | Out-Null
if($LASTEXITCODE){throw 'Isolated container start failed'}
$created=$true
for($attempt=0;$attempt -lt 60;$attempt++){
    $ready=docker exec $en $eccli ca listcas 2>&1
    if(!$LASTEXITCODE -and ($ready -match 'CA Name: ManagementCA')){break}
    Start-Sleep -Seconds 3
}
if($attempt -eq 60){throw 'ManagementCA unavailable'}
$pin=[Security.Cryptography.RandomNumberGenerator]::GetInt32(10000000,99999999)
docker exec $en mkdir -p /tmp/fixture
if($LASTEXITCODE){throw 'Fixture directory'}
java $option -cp $ecp RootCaFixture $d
if($LASTEXITCODE){throw 'Fixture generation failed'}
[IO.File]::WriteAllLines("$d\ca-token.properties",@('certSignKey=ozmstSign','crlSignKey=ozmstSign','defaultKey=defaultKey','keyEncryptKey=defaultKey','testKey=defaultKey'))
tar -C $d -cf - root-profile leaf-profile ca-token.properties root-signing-private.pem root-signing-public.pem root-leaf-request.csr | docker exec -i $en tar -xf - -C /tmp/fixture
if($LASTEXITCODE){throw 'Fixture generation failed'}
RunCa ca importprofiles -d /tmp/fixture/root-profile
RunCa cryptotoken create --token OzmstRootToken --pin $pin --autoactivate true --type SoftCryptoToken
RunCa cryptotoken generatekey --token OzmstRootToken --alias defaultKey --keyspec 2048
RunCa cryptotoken importkeypair --token OzmstRootToken --alias ozmstSign --privkey-file /tmp/fixture/root-signing-private.pem --pubkey-file /tmp/fixture/root-signing-public.pem --key-algorithm 1.2.860.3.15.2.1.2.1 --key-spec 1.2.860.3.15.2.1.2.2.2.2 --auth-code $pin --privkey-pass $pin
RunCa ca init --caname OzmstRootCA --dn CN=OzmstRootCA --tokenName OzmstRootToken --tokenPass $pin --tokenprop /tmp/fixture/ca-token.properties -v 3 --policy null -s 1.2.860.3.15.2.1.2.2.2.2 -certprofile OzmstRoot
RunCa ca importprofiles -d /tmp/fixture/leaf-profile
$caid=(docker exec $en $eccli ca listcas 2>&1 | Select-String 'CA Name: OzmstRootCA' -Context 0,1).Context.PostContext -replace '.* Id: ',''
if($caid -notmatch '^-?\d+$'){throw 'Missing CA ID'}
New-Item -Type Directory "$d\entity-profile" | Out-Null
java $option -cp $ecp EndEntityFixture $caid "$d\entity-profile\entityprofile_OzmstRootEntity-7713.xml" 7712
if($LASTEXITCODE){throw 'Entity profile generation failed'}
java $option -cp $ecp RootCaFixture $d delta-leaf
if($LASTEXITCODE){throw 'Delta request generation failed'}
tar -C $d -cf - entity-profile delta-leaf-request.csr | docker exec -i $en tar -xf - -C /tmp/fixture
if($LASTEXITCODE){throw 'Fixture generation failed'}
RunCa ca importprofiles -d /tmp/fixture/entity-profile
$other="$d\other"
java $option -cp $ecp RootCaFixture $other
if($LASTEXITCODE){throw 'Second key generation failed'}
docker exec $en mkdir -p /tmp/other
tar -C $other -cf - root-signing-private.pem root-signing-public.pem | docker exec -i $en tar -xf - -C /tmp/other
if($LASTEXITCODE){throw 'Second fixture transfer failed'}
RunCa cryptotoken create --token SyntheticAlternateB --pin $pin --autoactivate true --type SoftCryptoToken
RunCa cryptotoken generatekey --token SyntheticAlternateB --alias defaultKey --keyspec 2048
RunCa cryptotoken importkeypair --token SyntheticAlternateB --alias ozmstSign --privkey-file /tmp/other/root-signing-private.pem --pubkey-file /tmp/other/root-signing-public.pem --key-algorithm 1.2.860.3.15.2.1.2.1 --key-spec 1.2.860.3.15.2.1.2.2.2.2 --auth-code $pin --privkey-pass $pin
RunCa ca getcacert OzmstRootCA /tmp/fixture/root.pem
Export-Public root.pem
$index=java $option -cp $ecp VerifyCaSignerBinding $d --issuer-index
if($LASTEXITCODE -or $index -notmatch '^[A-Za-z0-9+/]{27}=$'){throw 'Invalid issuer lookup index'}
$base='https://localhost:8443/ejbca/publicweb/crls/search.cgi?iHash='+[Uri]::EscapeDataString($index)
RunCa ca getcrl OzmstRootCA /tmp/fixture/initial.crl
Check-Distribution initial.crl 1
Enroll root OzmstRootEndEntity OzmstRootEndEntity root-leaf.pem
'Baseline issuance passed'
RunCa ca changecatoken --caname OzmstRootCA --cryptotoken SyntheticAlternateB --execute
Enroll delta OzmstDeltaLeaf OzmstDeltaLeaf wrong.pem -Negative
'Alternate signing key rejected for certificate'
Assert-RejectedList
RunCa ca getcrl OzmstRootCA /tmp/fixture/during.crl
Check-Distribution during.crl 1
Check-Missing 2
RunCa ca changecatoken --caname OzmstRootCA --cryptotoken OzmstRootToken --execute
Enroll delta RestoredTestLeaf OzmstDeltaLeaf restored-leaf.pem
RunCa ca createcrl --caname OzmstRootCA
RunCa ca getcrl OzmstRootCA /tmp/fixture/restored.crl
Check-Distribution restored.crl 2

# Establish signed evidence before testing a second, delta-only failure.
RunCa ca editca OzmstRootCA deltaCRLPeriod 3600000
RunCa ra revokeendentity --username OzmstRootEndEntity -r 1
RunCa ca createcrl --caname OzmstRootCA -delta
RunCa ca getcrl OzmstRootCA /tmp/fixture/before-delta.crl -delta
Check-Distribution before-delta.crl 3 -Delta
RunCa ra revokeendentity --username RestoredTestLeaf -r 1
RunCa ca changecatoken --caname OzmstRootCA --cryptotoken SyntheticAlternateB --execute
Assert-RejectedList -Delta
RunCa ca getcrl OzmstRootCA /tmp/fixture/during-delta.crl -delta
Check-Distribution during-delta.crl 3 -Delta
RunCa ca getcrl OzmstRootCA /tmp/fixture/during-base.crl
Check-Distribution during-base.crl 2
Check-Missing 4
RunCa ca changecatoken --caname OzmstRootCA --cryptotoken OzmstRootToken --execute
RunCa ca createcrl --caname OzmstRootCA -delta
RunCa ca getcrl OzmstRootCA /tmp/fixture/restored-delta.crl -delta
Check-Distribution restored-delta.crl 4 -Delta
RunCa ca getcrl OzmstRootCA /tmp/fixture/final-base.crl
Check-Distribution final-base.crl 2
Copy-Item "$other\root-signing-public.pem" "$d\alternate.pem"
Export-Public root-leaf.pem
Export-Public restored-leaf.pem
java $option -cp $ecp VerifyCaSignerBinding $d
if($LASTEXITCODE){throw 'Independent exported evidence checks failed'}
} finally {
    if($created){docker rm -f $en | Out-Null}
    if(Test-Path -LiteralPath $d){Remove-Item -LiteralPath $d -Recurse -Force}
}
