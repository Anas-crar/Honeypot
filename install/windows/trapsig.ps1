param(
    [Parameter(Position = 0)]
    [ValidateSet("install", "update", "backup", "add-sensor", "start", "stop", "status", "doctor", "uninstall")]
    [string]$Action = "status",
    [string]$BaseVm = "stage0-test",
    [ValidateSet("vm-a", "vm-b", "vm-c")]
    [string]$SensorId = "vm-a",
    [string]$JoinCommand = "",
    [switch]$AllSensors,
    [string]$SshUser = "debian",
    [switch]$DeleteVMs
)

$ErrorActionPreference = "Stop"
$VBox = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$CentralVm = "trapsig-central"
$CentralHostOnlyIp = "192.168.56.10"
$SensorHostOnlyIps = @{
    "vm-a" = "192.168.56.11"
    "vm-b" = "192.168.56.12"
    "vm-c" = "192.168.56.13"
}

function function Sync-RepoToCentral([string]$SshIp) {
    Write-Host "Syncing TRAPSIG repository to ${SshUser}@${SshIp} ..."
    $tmpTar = Join-Path $env:TEMP "trapsig-sync.tar.gz"
    Push-Location $RepoRoot
    try {
        if (Test-Path $tmpTar) { Remove-Item $tmpTar -Force }
        tar --exclude=node_modules --exclude=.next --exclude=__pycache__ --exclude=.pytest_cache -czf $tmpTar central devices sensor install docs
        if ($LASTEXITCODE -ne 0) { throw "Failed to pack repository archive." }
        scp -o StrictHostKeyChecking=accept-new $tmpTar "${SshUser}@${SshIp}:~/trapsig-src.tar.gz"
        if ($LASTEXITCODE -ne 0) { throw "Failed to upload repository to $CentralVm." }
    } finally {
        if (Test-Path $tmpTar) { Remove-Item $tmpTar -Force }
        Pop-Location
    }
}

Require-VBox {
    if (-not (Test-Path $VBox)) {
        throw "VirtualBox not found at $VBox. Install VirtualBox 7.2.x first."
    }
}

function Get-WifiAdapter {
    $up = Get-NetAdapter | Where-Object { $_.Status -eq "Up" -and $_.InterfaceDescription -match "Wi-Fi|Wireless" } | Select-Object -First 1
    if (-not $up) {
        $up = Get-NetAdapter | Where-Object { $_.Status -eq "Up" -and $_.Name -notmatch "VirtualBox|vEthernet|Loopback" } | Select-Object -First 1
    }
    return $up
}

function Ensure-HostOnly {
    $ifs = & $VBox list hostonlyifs
    $nameLine = $ifs | Select-String "^Name:" | Select-Object -First 1
    if (-not $nameLine) {
        & $VBox hostonlyif create | Out-Null
        $ifs = & $VBox list hostonlyifs
        $nameLine = $ifs | Select-String "^Name:" | Select-Object -First 1
    }
    $ifName = ($nameLine -replace "^Name:\s*", "").Trim()
    & $VBox hostonlyif ipconfig $ifName --ip 192.168.56.1 --netmask 255.255.255.0 | Out-Null
    $dhcps = & $VBox list dhcpservers
    if (-not ($dhcps -match [regex]::Escape($ifName))) {
        & $VBox dhcpserver add --interface=$ifName --server-ip=192.168.56.100 --netmask=255.255.255.0 --lower-ip=192.168.56.101 --upper-ip=192.168.56.254 --enable | Out-Null
    }
    return $ifName
}

function Find-VmSshIp([string]$VmName, [string]$PreferredStaticIp) {
    if (Test-Connection -ComputerName $PreferredStaticIp -Count 1 -Quiet -ErrorAction SilentlyContinue) {
        return $PreferredStaticIp
    }
    101..115 | ForEach-Object { ping -n 1 -w 150 "192.168.56.$_" | Out-Null }
    $mac = ((& $VBox showvminfo $VmName --machinereadable | Select-String '^macaddress2=') -replace '.*="(.*)"','$1') -replace '(..)','$1-' -replace '-$',''
    $nbr = Get-NetNeighbor -AddressFamily IPv4 | Where-Object { $_.IPAddress -like "192.168.56.*" -and $_.LinkLayerAddress -eq $mac } | Select-Object -First 1
    if ($nbr) { return $nbr.IPAddress }
    return $null
}

function Ensure-VmRunning([string]$VmName, [int]$MemoryMb, [int]$Cpus) {
    $hostOnly = Ensure-HostOnly
    $wifi = Get-WifiAdapter
    if (-not $wifi) { throw "Connect to your lab Wi-Fi network before running this command." }

    $vms = & $VBox list vms
    if (-not ($vms -match [regex]::Escape("`"$VmName`""))) {
        Write-Host "Cloning $VmName from $BaseVm ..."
        & $VBox clonevm $BaseVm --name $VmName --register
        & $VBox modifyvm $VmName --memory $MemoryMb --cpus $Cpus `
            --nic1 bridged --bridgeadapter1 $wifi.InterfaceDescription --nicpromisc1 allow-all `
            --nic2 hostonly --hostonlyadapter2 $hostOnly
    }

    $running = & $VBox list runningvms
    if (-not ($running -match [regex]::Escape("`"$VmName`""))) {
        & $VBox startvm $VmName --type headless
    }
}

function Wait-ForSsh([string]$VmName, [string]$PreferredStaticIp) {
    Write-Host "Waiting for SSH on $VmName ..."
    for ($i = 0; $i -lt 30; $i++) {
        $sshIp = Find-VmSshIp $VmName $PreferredStaticIp
        if ($sshIp) { return $sshIp }
        Start-Sleep 2
    }
    throw "Could not reach $VmName on Host-Only network."
}

function Invoke-Doctor {
    Write-Host "=== TRAPSIG Main PC Doctor ==="
    $os = Get-CimInstance Win32_OperatingSystem
    $freeGb = [math]::Round((Get-PSDrive C).Free / 1GB, 1)
    $freeRamMb = [math]::Round($os.FreePhysicalMemory / 1024, 0)
    Write-Host ("[INFO] OS: {0} | Free C: {1} GB | Free RAM: {2} MB" -f $os.Caption, $freeGb, $freeRamMb)
    if ($freeRamMb -lt 2560) {
        Write-Host "[WARN] Free RAM is below 2560 MB target; close unused apps before running all 4 VMs."
    } else {
        Write-Host "[PASS] Free RAM meets 2.5 GB target."
    }
    $wifi = Get-WifiAdapter
    if ($wifi) { Write-Host "[PASS] Active lab adapter: $($wifi.InterfaceDescription)" } else { Write-Host "[FAIL] No active Wi-Fi/network adapter found." }
    if (Test-Path $VBox) { Write-Host "[PASS] VirtualBox: $(& $VBox --version)" } else { Write-Host "[FAIL] VirtualBox missing." }
    $pwr = Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue
    if ($pwr -and $pwr.BatteryStatus -eq 1) {
        Write-Host "[WARN] Laptop is running on battery! Plug in AC power for demos."
    } else {
        Write-Host "[PASS] AC power connected (or desktop)."
    }
    $sleepOut = & powercfg /q SCHEME_CURRENT SUB_SLEEP STANDBYIDLE 2>$null
    $acMatch = ($sleepOut | Select-String "Current AC Power Setting Index:\s*0x([0-9a-fA-F]+)") | Select-Object -First 1
    if ($acMatch) {
        $sec = [Convert]::ToInt32($acMatch.Matches[0].Groups[1].Value, 16)
        if ($sec -eq 0) {
            Write-Host "[PASS] AC sleep timeout is Never (0s)."
        } else {
            Write-Host "[WARN] AC sleep timeout is ${sec}s; set Windows AC sleep to Never before demos."
        }
    }
    $running = & $VBox list runningvms
    Write-Host "[INFO] Running VMs:`n$running"
}

function Provision-SensorVm([string]$TargetId, [string]$JoinCmd) {
    $vmName = "trapsig-$TargetId"
    $staticIp = $SensorHostOnlyIps[$TargetId]
    Ensure-VmRunning $vmName 1024 1
    $sshIp = Wait-ForSsh $vmName $staticIp
    Write-Host "Configuring Host-Only IP (${staticIp}) and SSH isolation on ${vmName} (${sshIp})..."
    $remoteSetup = @"
set -e
cat <<EOF | sudo tee /etc/network/interfaces.d/enp0s8 >/dev/null
auto enp0s8
iface enp0s8 inet static
    address ${staticIp}
    netmask 255.255.255.0
EOF
sudo ip addr replace ${staticIp}/24 dev enp0s8 2>/dev/null || sudo ip addr add ${staticIp}/24 dev enp0s8 2>/dev/null || true
sudo systemctl disable --now ssh.socket 2>/dev/null || true
sudo systemctl enable ssh.service
printf 'ListenAddress %s\nAddressFamily inet\n' '${staticIp}' | sudo tee /etc/ssh/sshd_config.d/99-trapsig.conf >/dev/null
sudo systemctl restart ssh
sudo systemctl disable --now avahi-daemon.socket avahi-daemon.service 2>/dev/null || true
"@
    $remoteOneLine = ($remoteSetup -replace "`r", "")
    ssh -t "${SshUser}@${sshIp}" $remoteOneLine
    Start-Sleep 2
    if ($JoinCmd) {
        Write-Host "Running provided join command inside ${vmName} (${staticIp})..."
        ssh -t "${SshUser}@${staticIp}" $JoinCmd
    } else {
        Write-Host ""
        Write-Host "=== Sensor VM ${vmName} ready ==="
        Write-Host "1. Open http://${CentralHostOnlyIp}:3000/honeypots and generate a join code for ${TargetId}."
        Write-Host "2. SSH in from Main PC:  ssh ${SshUser}@${staticIp}"
        Write-Host "3. Paste the one-line python3 join command inside the SSH session."
    }
}

function Sync-RepoToCentral([string]$SshIp) {
    Write-Host "Syncing TRAPSIG repository to ${SshUser}@${SshIp} ..."
    $tmpTar = Join-Path $env:TEMP "trapsig-sync.tar.gz"
    Push-Location $RepoRoot
    try {
        if (Test-Path $tmpTar) { Remove-Item $tmpTar -Force }
        tar --exclude=node_modules --exclude=.next --exclude=__pycache__ --exclude=.pytest_cache -czf $tmpTar central devices sensor install docs
        if ($LASTEXITCODE -ne 0) { throw "Failed to pack repository archive." }
        scp -o StrictHostKeyChecking=accept-new $tmpTar "${SshUser}@${SshIp}:~/trapsig-src.tar.gz"
        if ($LASTEXITCODE -ne 0) { throw "Failed to upload repository to $CentralVm." }
    } finally {
        if (Test-Path $tmpTar) { Remove-Item $tmpTar -Force }
        Pop-Location
    }
}

Require-VBox

switch ($Action) {
    "doctor" { Invoke-Doctor }
    "status" { & $VBox list vms; Write-Host "--- Running ---"; & $VBox list runningvms }
    "start" {
        $vms = & $VBox list vms
        if ($vms -match [regex]::Escape("`"$CentralVm`"")) { & $VBox startvm $CentralVm --type headless }
        foreach ($slot in $SensorHostOnlyIps.Keys) {
            $vm = "trapsig-$slot"
            if ($vms -match [regex]::Escape("`"$vm`"")) { & $VBox startvm $vm --type headless }
        }
        Write-Host "Waiting for dashboard at http://${CentralHostOnlyIp}:3000 ..."
    }
    "stop" {
        $running = & $VBox list runningvms
        foreach ($slot in $SensorHostOnlyIps.Keys) {
            $vm = "trapsig-$slot"
            if ($running -match [regex]::Escape("`"$vm`"")) { & $VBox controlvm $vm acpipowerbutton }
        }
        if ($running -match [regex]::Escape("`"$CentralVm`"")) { & $VBox controlvm $CentralVm acpipowerbutton }
    }
    "uninstall" {
        if (-not $DeleteVMs) {
            Write-Host "Pass -DeleteVMs after confirming you want to delete TRAPSIG VMs."
            exit 0
        }
        $ans = Read-Host "Type DELETE to permanently remove $CentralVm and any trapsig-vm-* VMs"
        if ($ans -eq "DELETE") {
            $vms = & $VBox list vms
            foreach ($name in @($CentralVm, "trapsig-vm-a", "trapsig-vm-b", "trapsig-vm-c")) {
                if ($vms -match [regex]::Escape("`"$name`"")) {
                    & $VBox controlvm $name poweroff 2>$null
                    Start-Sleep 2
                    & $VBox unregistervm $name --delete
                    Write-Host "Removed $name."
                }
            }
        }
    }
    "add-sensor" {
        if ($AllSensors) {
            foreach ($slot in @("vm-a", "vm-b", "vm-c")) {
                Provision-SensorVm $slot ""
            }
        } else {
            Provision-SensorVm $SensorId $JoinCommand
        }
    }
    "update" {
        Ensure-VmRunning $CentralVm 3072 2
        $sshIp = Wait-ForSsh $CentralVm $CentralHostOnlyIp
        Sync-RepoToCentral $sshIp
        Write-Host "Updating TRAPSIG files and rebuilding changed containers (preserving /var/lib/trapsig and Elasticsearch data)..."
        ssh -t "${SshUser}@${sshIp}" "sudo mkdir -p /opt/trapsig && sudo rm -rf /opt/trapsig/* && sudo tar -xzf ~/trapsig-src.tar.gz -C /opt/trapsig && rm -f ~/trapsig-src.tar.gz && sudo chown -R ${SshUser}:${SshUser} /opt/trapsig && find /opt/trapsig -name '*.sh' -exec sed -i 's/\r$//' {} + && find /opt/trapsig -name '*.sh' -exec chmod +x {} + && cd /opt/trapsig/central && sudo docker compose up -d --build"
        if ($LASTEXITCODE -ne 0) { throw "Central update failed inside $CentralVm." }
        Write-Host "Update complete. Dashboard: http://${CentralHostOnlyIp}:3000"
    }
    "backup" {
        Ensure-VmRunning $CentralVm 3072 2
        $sshIp = Wait-ForSsh $CentralVm $CentralHostOnlyIp
        $backupDir = Join-Path $RepoRoot "backups"
        New-Item -ItemType Directory -Force -Path $backupDir | Out-Null
        $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
        $localArchive = Join-Path $backupDir "trapsig-central-$stamp.tar.gz"
        Write-Host "Backing up /var/lib/trapsig (settings, certs, models) from ${CentralVm}..."
        ssh -t "${SshUser}@${sshIp}" "sudo tar -czf ~/trapsig-backup.tar.gz -C /var/lib trapsig && sudo chown ${SshUser}:${SshUser} ~/trapsig-backup.tar.gz"
        if ($LASTEXITCODE -ne 0) { throw "Failed to create remote backup on $CentralVm." }
        scp -o StrictHostKeyChecking=accept-new "${SshUser}@${sshIp}:~/trapsig-backup.tar.gz" $localArchive
        if ($LASTEXITCODE -ne 0) { throw "Failed to copy backup archive to Main PC." }
        ssh "${SshUser}@${sshIp}" "rm -f ~/trapsig-backup.tar.gz"
        Write-Host "Saved backup to $localArchive (kept local, ignored by git)."
    }
    "install" {
        Invoke-Doctor
        $vms = & $VBox list vms
        $running = & $VBox list runningvms
        if (($vms -match [regex]::Escape("`"$CentralVm`"")) -and -not ($running -match [regex]::Escape("`"$CentralVm`""))) {
            & $VBox modifyvm $CentralVm --memory 3072
        }
        Ensure-VmRunning $CentralVm 3072 2
        $sshIp = Wait-ForSsh $CentralVm $CentralHostOnlyIp
        Sync-RepoToCentral $sshIp
        Write-Host "Running install/central/setup.sh inside $CentralVm ..."
        ssh -t "${SshUser}@${sshIp}" "if [ -f /opt/trapsig/central/docker-compose.yml ]; then cd /opt/trapsig/central && sudo docker compose down; fi && sudo mkdir -p /opt/trapsig && sudo rm -rf /opt/trapsig/* && sudo tar -xzf ~/trapsig-src.tar.gz -C /opt/trapsig && rm -f ~/trapsig-src.tar.gz && sudo chown -R ${SshUser}:${SshUser} /opt/trapsig && find /opt/trapsig -name '*.sh' -exec sed -i 's/\r$//' {} + && find /opt/trapsig -name '*.sh' -exec chmod +x {} + && bash /opt/trapsig/install/central/setup.sh /opt/trapsig"
        if ($LASTEXITCODE -ne 0) { throw "Central setup failed inside $CentralVm." }

        $reg = Read-Host "Register Windows sign-in autostart task for ${CentralVm}? (y/N)"
        if ($reg -eq "y") {
            $act = New-ScheduledTaskAction -Execute $VBox -Argument "startvm $CentralVm --type headless"
            $trg = New-ScheduledTaskTrigger -AtLogOn
            Register-ScheduledTask -TaskName "TRAPSIG-Central" -Action $act -Trigger $trg -Force | Out-Null
            Write-Host "Registered TRAPSIG-Central logon task."
        }

        Start-Process "http://${CentralHostOnlyIp}:3000"
        Write-Host "Done! Dashboard opened at http://${CentralHostOnlyIp}:3000"
    }
}
