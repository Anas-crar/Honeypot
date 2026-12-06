param(
    [Parameter(Position = 0)]
    [ValidateSet("install", "start", "stop", "status", "doctor", "uninstall")]
    [string]$Action = "status",
    [string]$BaseVm = "stage0-test",
    [string]$SshUser = "debian",
    [switch]$DeleteVMs
)

$ErrorActionPreference = "Stop"
$VBox = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$CentralVm = "trapsig-central"
$CentralHostOnlyIp = "192.168.56.10"

function Require-VBox {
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

function Find-CentralSshIp {
    if (Test-Connection -ComputerName $CentralHostOnlyIp -Count 1 -Quiet -ErrorAction SilentlyContinue) {
        return $CentralHostOnlyIp
    }
    101..115 | ForEach-Object { ping -n 1 -w 150 "192.168.56.$_" | Out-Null }
    $mac = ((& $VBox showvminfo $CentralVm --machinereadable | Select-String '^macaddress2=') -replace '.*="(.*)"','$1') -replace '(..)','$1-' -replace '-$',''
    $nbr = Get-NetNeighbor -AddressFamily IPv4 | Where-Object { $_.IPAddress -like "192.168.56.*" -and $_.LinkLayerAddress -eq $mac } | Select-Object -First 1
    if ($nbr) { return $nbr.IPAddress }
    return $null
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
    $running = & $VBox list runningvms
    Write-Host "[INFO] Running VMs:`n$running"
}

Require-VBox

switch ($Action) {
    "doctor" { Invoke-Doctor }
    "status" { & $VBox list vms; Write-Host "--- Running ---"; & $VBox list runningvms }
    "start" {
        & $VBox startvm $CentralVm --type headless
        Write-Host "Waiting for dashboard at http://${CentralHostOnlyIp}:3000 ..."
    }
    "stop" {
        & $VBox controlvm $CentralVm acpipowerbutton
    }
    "uninstall" {
        if (-not $DeleteVMs) {
            Write-Host "Pass -DeleteVMs after confirming you want to delete $CentralVm."
            exit 0
        }
        $ans = Read-Host "Type DELETE to permanently remove $CentralVm"
        if ($ans -eq "DELETE") {
            & $VBox controlvm $CentralVm poweroff 2>$null
            Start-Sleep 2
            & $VBox unregistervm $CentralVm --delete
            Write-Host "Removed $CentralVm."
        }
    }
    "install" {
        Invoke-Doctor
        $hostOnly = Ensure-HostOnly
        $wifi = Get-WifiAdapter
        if (-not $wifi) { throw "Connect to your lab Wi-Fi network before running install." }

        $vms = & $VBox list vms
        if (-not ($vms -match [regex]::Escape("`"$CentralVm`""))) {
            Write-Host "Cloning $CentralVm from $BaseVm ..."
            & $VBox clonevm $BaseVm --name $CentralVm --register
            & $VBox modifyvm $CentralVm --memory 4096 --cpus 2 `
                --nic1 bridged --bridgeadapter1 $wifi.InterfaceDescription --nicpromisc1 allow-all `
                --nic2 hostonly --hostonlyadapter2 $hostOnly
        }

        $running = & $VBox list runningvms
        if (-not ($running -match [regex]::Escape("`"$CentralVm`""))) {
            & $VBox startvm $CentralVm --type headless
        }

        Write-Host "Waiting for SSH on $CentralVm ..."
        $sshIp = $null
        for ($i = 0; $i -lt 30; $i++) {
            $sshIp = Find-CentralSshIp
            if ($sshIp) { break }
            Start-Sleep 2
        }
        if (-not $sshIp) { throw "Could not reach $CentralVm on Host-Only network." }
        Write-Host "Syncing TRAPSIG repository to ${SshUser}@${sshIp} ..."
        $tmpTar = Join-Path $env:TEMP "trapsig-sync.tar.gz"
        Push-Location $RepoRoot
        try {
            if (Test-Path $tmpTar) { Remove-Item $tmpTar -Force }
            tar --exclude=node_modules --exclude=.next --exclude=__pycache__ --exclude=.pytest_cache -czf $tmpTar central devices sensor install docs
            if ($LASTEXITCODE -ne 0) { throw "Failed to pack repository archive." }
            scp -o StrictHostKeyChecking=accept-new $tmpTar "${SshUser}@${sshIp}:~/trapsig-src.tar.gz"
            if ($LASTEXITCODE -ne 0) { throw "Failed to upload repository to $CentralVm." }
        } finally {
            if (Test-Path $tmpTar) { Remove-Item $tmpTar -Force }
            Pop-Location
        }
        Write-Host "Running install/central/setup.sh inside $CentralVm ..."
        ssh -t "${SshUser}@${sshIp}" "sudo mkdir -p /opt/trapsig && sudo rm -rf /opt/trapsig/* && sudo tar -xzf ~/trapsig-src.tar.gz -C /opt/trapsig && rm -f ~/trapsig-src.tar.gz && sudo chown -R ${SshUser}:${SshUser} /opt/trapsig && find /opt/trapsig -name '*.sh' -exec sed -i 's/\r$//' {} + && find /opt/trapsig -name '*.sh' -exec chmod +x {} + && bash /opt/trapsig/install/central/setup.sh /opt/trapsig"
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
