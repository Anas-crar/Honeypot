param(
    [Parameter(Position = 0)]
    [ValidateSet("install", "update", "backup", "add-sensor", "add-attacker", "start", "stop", "status", "doctor", "demo-ready", "uninstall")]
    [string]$Action = "status",
    [string]$BaseVm = "stage0-test",
    [ValidateSet("vm-a", "vm-b", "vm-c")]
    [string]$SensorId = "vm-a",
    [string]$JoinCommand = "",
    [switch]$AllSensors,
    [string]$SshUser = "debian",
    [string]$PiSshUser = "berry",
    [string]$LabPath = "",
    [string]$AttackerIp = "",
    [int]$TimeoutSeconds = 120,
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

$SensorLabels = @{
    "pi" = "Pi"
    "vm-a" = "sensor VM A"
    "vm-b" = "sensor VM B"
    "vm-c" = "sensor VM C"
}
$AllSensorSlots = @("pi", "vm-a", "vm-b", "vm-c")
$CentralApiBase = "http://${CentralHostOnlyIp}:8000"
$DashboardUrl = "http://${CentralHostOnlyIp}:3000"
$AttackerVm = "trapsig-attacker"
$AttackerMemoryMb = 768
$AttackerCpus = 1
$AttackerRamWarnMb = 3328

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
    $pass = 0
    $warn = 0
    $fail = 0
    $os = Get-CimInstance Win32_OperatingSystem
    $freeGb = [math]::Round((Get-PSDrive C).Free / 1GB, 1)
    $freeRamMb = [math]::Round($os.FreePhysicalMemory / 1024, 0)
    Write-Host ("[INFO] OS: {0} | Free C: {1} GB | Free RAM: {2} MB" -f $os.Caption, $freeGb, $freeRamMb)
    if ($freeRamMb -lt 2560) {
        Write-Host "[WARN] Free RAM is below 2560 MB target. -> Fix: Close unused apps before running all 4 VMs."
        $warn++
    } else {
        Write-Host "[PASS] Free RAM meets 2.5 GB target."
        $pass++
    }
    $wifi = Get-WifiAdapter
    if ($wifi) {
        Write-Host "[PASS] Active lab adapter: $($wifi.InterfaceDescription)"
        $pass++
    } else {
        Write-Host "[FAIL] No active Wi-Fi/network adapter found. -> Fix: Connect Main PC to the lab Wi-Fi/hotspot."
        $fail++
    }
    if (Test-Path $VBox) {
        Write-Host "[PASS] VirtualBox: $(& $VBox --version)"
        $pass++
    } else {
        Write-Host "[FAIL] VirtualBox missing. -> Fix: Install VirtualBox 7.2.x at $VBox."
        $fail++
    }
    $pwr = Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue
    if ($pwr -and $pwr.BatteryStatus -eq 1) {
        Write-Host "[WARN] Laptop is running on battery! -> Fix: Plug in AC power for demos."
        $warn++
    } else {
        Write-Host "[PASS] AC power connected (or desktop)."
        $pass++
    }
    $sleepOut = & powercfg /q SCHEME_CURRENT SUB_SLEEP STANDBYIDLE 2>$null
    $acMatch = ($sleepOut | Select-String "Current AC Power Setting Index:\s*0x([0-9a-fA-F]+)") | Select-Object -First 1
    if ($acMatch) {
        $sec = [Convert]::ToInt32($acMatch.Matches[0].Groups[1].Value, 16)
        if ($sec -eq 0) {
            Write-Host "[PASS] AC sleep timeout is Never (0s)."
            $pass++
        } else {
            Write-Host "[WARN] AC sleep timeout is ${sec}s. -> Fix: Set Windows AC sleep timeout to Never before demos."
            $warn++
        }
    }
    $running = & $VBox list runningvms
    Write-Host "[INFO] Running VMs:`n$running"
    return @{ Pass = $pass; Warn = $warn; Fail = $fail }
}

function Add-DemoCheck {
    param(
        [hashtable]$State,
        [ValidateSet("PASS", "WARN", "FAIL")]
        [string]$Status,
        [string]$Machine,
        [string]$Check,
        [string]$Detail = "",
        [string]$Fix = ""
    )
    $msg = "[$Status] [$Machine] $Check"
    if ($Detail) { $msg += ": $Detail" }
    if ($Fix) { $msg += " -> Fix: $Fix" }
    Write-Host $msg
    switch ($Status) {
        "PASS" { $State.Pass++ }
        "WARN" { $State.Warn++ }
        "FAIL" { $State.Fail++ }
    }
}

function Invoke-ApiJson {
    param(
        [string]$Method,
        [string]$Uri,
        $Body = $null,
        [int]$ReqTimeoutSec = 10
    )
    $params = @{
        Method = $Method
        Uri = $Uri
        TimeoutSec = $ReqTimeoutSec
        ErrorAction = "Stop"
    }
    if ($null -ne $Body) {
        $params.ContentType = "application/json"
        $params.Body = ($Body | ConvertTo-Json -Depth 6 -Compress)
    }
    return Invoke-RestMethod @params
}

function Wait-ForSshSafe([string]$VmName, [string]$PreferredStaticIp, [int]$MaxWaitSec = 45) {
    $deadline = (Get-Date).AddSeconds($MaxWaitSec)
    while ((Get-Date) -lt $deadline) {
        $sshIp = Find-VmSshIp $VmName $PreferredStaticIp
        if ($sshIp) { return $sshIp }
        Start-Sleep 2
    }
    return $null
}

function Invoke-DemoReady {
    $checks = @{ Pass = 0; Warn = 0; Fail = 0 }
    $effectiveLab = if ($LabPath) { $LabPath } else { Join-Path $RepoRoot "lab.json" }
    $simScript = Join-Path $RepoRoot "simulator\trapsig_sim.py"
    $resetDeclined = $false

    Write-Host "=== TRAPSIG Demo-Ready Check (Main PC) ==="

    # Step 1: Start existing VMs (never power on Pi) and wait for Central health.
    Write-Host "`n--- Step 1: Start VMs and wait for Central health ---"
    $vms = & $VBox list vms
    $running = & $VBox list runningvms
    foreach ($entry in @(
        @{ Name = $CentralVm; Label = "central VM" },
        @{ Name = "trapsig-vm-a"; Label = "sensor VM A" },
        @{ Name = "trapsig-vm-b"; Label = "sensor VM B" },
        @{ Name = "trapsig-vm-c"; Label = "sensor VM C" }
    )) {
        if (-not ($vms -match [regex]::Escape("`"$($entry.Name)`""))) {
            Add-DemoCheck $checks "FAIL" $entry.Label "VM exists" "$($entry.Name) not found in VirtualBox" "Run install/windows/trapsig.ps1 install or add-sensor"
            continue
        }
        if ($running -match [regex]::Escape("`"$($entry.Name)`"")) {
            Add-DemoCheck $checks "PASS" $entry.Label "VM running" "$($entry.Name) already running"
        } else {
            & $VBox startvm $entry.Name --type headless | Out-Null
            if ($LASTEXITCODE -eq 0) {
                Add-DemoCheck $checks "PASS" $entry.Label "VM started" "$($entry.Name) started headless"
            } else {
                Add-DemoCheck $checks "FAIL" $entry.Label "VM start" "VBoxManage startvm failed for $($entry.Name)" "Check VirtualBox status or run .\install\windows\trapsig.ps1 status"
            }
        }
    }

    $apiOk = $false
    $esOk = $false
    $hasEsField = $false
    $dashOk = $false
    $healthDeadline = (Get-Date).AddSeconds($TimeoutSeconds)
    Write-Host "Waiting up to ${TimeoutSeconds}s for Admin API, Elasticsearch, and Dashboard..."
    while ((Get-Date) -lt $healthDeadline) {
        if (-not $apiOk -or ($hasEsField -and -not $esOk)) {
            try {
                $h = Invoke-ApiJson -Method "GET" -Uri "$CentralApiBase/health" -ReqTimeoutSec 5
                if ($h.status -eq "ok") { $apiOk = $true }
                if ($h.PSObject.Properties.Name -contains "elasticsearch_ready") {
                    $hasEsField = $true
                    if ($h.elasticsearch_ready -eq $true) { $esOk = $true }
                }
            } catch { }
        }
        if (-not $dashOk) {
            try {
                $resp = Invoke-WebRequest -Uri "$DashboardUrl/" -UseBasicParsing -TimeoutSec 5 -ErrorAction Stop
                if ($resp.StatusCode -eq 200) { $dashOk = $true }
            } catch { }
        }
        if ($apiOk -and $dashOk -and ($esOk -or -not $hasEsField)) { break }
        Start-Sleep 3
    }

    if ($apiOk) {
        Add-DemoCheck $checks "PASS" "central VM" "Admin API health" "$CentralApiBase/health returned ok"
    } else {
        Add-DemoCheck $checks "FAIL" "central VM" "Admin API health" "Timed out waiting for $CentralApiBase/health" "ssh -t ${SshUser}@${CentralHostOnlyIp} 'cd /opt/trapsig/central && sudo docker compose logs admin-api'"
    }
    if ($esOk) {
        Add-DemoCheck $checks "PASS" "central VM" "Elasticsearch health" "elasticsearch_ready=true"
    } elseif ($apiOk -and -not $hasEsField) {
        Add-DemoCheck $checks "WARN" "central VM" "Elasticsearch health" "/health omits elasticsearch_ready (pre-Stage-9 admin-api); Step 2 central doctor verifies Elasticsearch directly" "Run .\install\windows\trapsig.ps1 update later to deploy Stage 9"
    } else {
        Add-DemoCheck $checks "FAIL" "central VM" "Elasticsearch health" "Timed out waiting for Elasticsearch" "ssh -t ${SshUser}@${CentralHostOnlyIp} 'cd /opt/trapsig/central && sudo docker compose logs elasticsearch'"
    }
    if ($dashOk) {
        Add-DemoCheck $checks "PASS" "central VM" "Dashboard health" "$DashboardUrl returned HTTP 200"
    } else {
        Add-DemoCheck $checks "FAIL" "central VM" "Dashboard health" "Timed out waiting for $DashboardUrl" "ssh -t ${SshUser}@${CentralHostOnlyIp} 'cd /opt/trapsig/central && sudo docker compose logs web'"
    }

    # Step 2: Doctor checks (Main PC, central VM + disk < 85%, sensor VM A/B/C).
    # Pi doctor runs right after Step 3 once Pi's current lab_ip is confirmed online.
    Write-Host "`n--- Step 2: Doctor checks and central VM disk use ---"
    $pcDoc = Invoke-Doctor
    if ($pcDoc.Warn -gt 0) {
        Add-DemoCheck $checks "WARN" "Main PC" "Main PC doctor warnings" "$($pcDoc.Warn) warning(s) printed above (does not block READY)" "Review [WARN] lines above before presenting"
    }
    if ($pcDoc.Fail -eq 0) {
        Add-DemoCheck $checks "PASS" "Main PC" "Main PC doctor" "$($pcDoc.Pass) passed, $($pcDoc.Fail) failed"
    } else {
        Add-DemoCheck $checks "FAIL" "Main PC" "Main PC doctor" "$($pcDoc.Fail) failed check(s) printed above" "Fix the [FAIL] items above and re-run demo-ready"
    }

    $centralSshIp = Wait-ForSshSafe $CentralVm $CentralHostOnlyIp 30
    if ($centralSshIp) {
        Write-Host "Running doctor and disk check on central VM (${SshUser}@${centralSshIp}) — if prompted, enter the password for ${SshUser}@${centralSshIp}."
        $centralCmd = 'sudo bash /opt/trapsig/install/central/doctor.sh; d=$?; p=$(df --output=pcent / | tail -n 1 | tr -dc 0-9); echo Root disk use: ${p:-unknown}%; r=0; test $d -eq 0 || r=10; test ${p:-999} -ge 85 && r=$((r+20)); exit $r'
        & ssh -t -o ConnectTimeout=5 "${SshUser}@${centralSshIp}" $centralCmd
        $cCode = $LASTEXITCODE
        if ($cCode -eq 0) {
            Add-DemoCheck $checks "PASS" "central VM" "Central doctor" "All checks passed"
            Add-DemoCheck $checks "PASS" "central VM" "Root disk use (< 85%)" "Under 85%"
        } elseif ($cCode -eq 10) {
            Add-DemoCheck $checks "FAIL" "central VM" "Central doctor" "One or more checks failed above" "ssh -t ${SshUser}@${centralSshIp} 'sudo bash /opt/trapsig/install/central/doctor.sh'"
            Add-DemoCheck $checks "PASS" "central VM" "Root disk use (< 85%)" "Under 85%"
        } elseif ($cCode -eq 20) {
            Add-DemoCheck $checks "PASS" "central VM" "Central doctor" "All checks passed"
            Add-DemoCheck $checks "FAIL" "central VM" "Root disk use (< 85%)" "Root filesystem is at or above 85%" "ssh -t ${SshUser}@${centralSshIp} 'sudo docker builder prune -af; df -h /'"
        } elseif ($cCode -eq 30) {
            Add-DemoCheck $checks "FAIL" "central VM" "Central doctor" "One or more checks failed above" "ssh -t ${SshUser}@${centralSshIp} 'sudo bash /opt/trapsig/install/central/doctor.sh'"
            Add-DemoCheck $checks "FAIL" "central VM" "Root disk use (< 85%)" "Root filesystem is at or above 85%" "ssh -t ${SshUser}@${centralSshIp} 'sudo docker builder prune -af; df -h /'"
        } else {
            Add-DemoCheck $checks "FAIL" "central VM" "Central doctor and disk check" "SSH or sudo failed (exit $cCode)" "Check SSH/password and run: ssh -t ${SshUser}@${centralSshIp} 'sudo bash /opt/trapsig/install/central/doctor.sh; df -h /'"
        }
    } else {
        Add-DemoCheck $checks "FAIL" "central VM" "Central SSH" "Unreachable on Host-Only network" "Wait for central VM to boot and re-run demo-ready"
    }

    foreach ($slot in @("vm-a", "vm-b", "vm-c")) {
        $label = $SensorLabels[$slot]
        $prefIp = $SensorHostOnlyIps[$slot]
        $vmName = "trapsig-$slot"
        $sIp = Wait-ForSshSafe $vmName $prefIp 20
        if ($sIp) {
            Write-Host "Running doctor on ${label} (${SshUser}@${sIp}) — if prompted, enter the password for ${SshUser}@${sIp}."
            & ssh -t -o ConnectTimeout=5 "${SshUser}@${sIp}" "sudo /opt/trapsig/sensor/doctor.sh"
            if ($LASTEXITCODE -eq 0) {
                Add-DemoCheck $checks "PASS" $label "Sensor doctor" "All checks passed"
            } else {
                Add-DemoCheck $checks "FAIL" $label "Sensor doctor" "Failed (exit $LASTEXITCODE)" "ssh -t ${SshUser}@${sIp} 'sudo /opt/trapsig/sensor/doctor.sh'"
            }
        } else {
            Add-DemoCheck $checks "FAIL" $label "Sensor SSH" "Unreachable at $prefIp" "Check $vmName is booted and Host-Only IP $prefIp is configured"
        }
    }

    # Step 3: Check pi, vm-a, vm-b, vm-c are online (wait for Pi without powering it on), then run Pi doctor.
    Write-Host "`n--- Step 3: Verify all four sensors are online (and run Pi doctor) ---"
    $sensorMap = @{}
    if ($apiOk) {
        $promptedPi = $false
        $onlineDeadline = (Get-Date).AddSeconds($TimeoutSeconds)
        while ((Get-Date) -lt $onlineDeadline) {
            try {
                $resp = Invoke-ApiJson -Method "GET" -Uri "$CentralApiBase/api/sensors" -ReqTimeoutSec 5
                $sensorMap = @{}
                foreach ($s in @($resp.sensors)) {
                    $sensorMap[[string]$s.sensor_id] = $s
                }
            } catch { }
            $missing = @($AllSensorSlots | Where-Object { -not $sensorMap.ContainsKey($_) -or -not $sensorMap[$_].online })
            if ($missing.Count -eq 0) { break }
            if (-not $promptedPi -and ($missing -contains "pi")) {
                Write-Host "Pi is not online yet. Power on the Pi now (waiting up to ${TimeoutSeconds}s)..."
                $promptedPi = $true
            }
            Start-Sleep 3
        }
    }

    foreach ($slot in $AllSensorSlots) {
        $label = $SensorLabels[$slot]
        if ($sensorMap.ContainsKey($slot) -and $sensorMap[$slot].online) {
            Add-DemoCheck $checks "PASS" $label "Sensor online" "lab_ip=$($sensorMap[$slot].lab_ip)"
        } elseif (-not $apiOk) {
            Add-DemoCheck $checks "FAIL" $label "Sensor online" "Skipped because Admin API is unhealthy" "Fix Admin API health first"
        } else {
            $fixMsg = if ($slot -eq "pi") {
                "Power on the Pi, connect it to the lab Wi-Fi, then re-run demo-ready"
            } else {
                "Check trapsig-$slot and run: ssh -t ${SshUser}@$($SensorHostOnlyIps[$slot]) 'sudo systemctl status trapsig-sensor'"
            }
            Add-DemoCheck $checks "FAIL" $label "Sensor online" "Offline or not joined" $fixMsg
        }
    }

    if ($sensorMap.ContainsKey("pi") -and $sensorMap["pi"].online -and $sensorMap["pi"].lab_ip) {
        $piIp = [string]$sensorMap["pi"].lab_ip
        Write-Host "Running doctor on Pi (${PiSshUser}@${piIp}) — if prompted, enter the password for ${PiSshUser}@${piIp}."
        & ssh -t -o ConnectTimeout=5 "${PiSshUser}@${piIp}" "sudo /opt/trapsig/sensor/doctor.sh"
        if ($LASTEXITCODE -eq 0) {
            Add-DemoCheck $checks "PASS" "Pi" "Sensor doctor" "All checks passed"
        } else {
            Add-DemoCheck $checks "FAIL" "Pi" "Sensor doctor" "Failed (exit $LASTEXITCODE)" "ssh -t ${PiSshUser}@${piIp} 'sudo /opt/trapsig/sensor/doctor.sh'"
        }
    } else {
        Add-DemoCheck $checks "FAIL" "Pi" "Sensor doctor" "Skipped because Pi is not online" "Power on the Pi, confirm it appears on $DashboardUrl/honeypots, then re-run demo-ready"
    }

    # Step 4: Apply the demo set and wait until all four devices are running.
    Write-Host "`n--- Step 4: Apply demo set and wait for devices ---"
    $assigned = @{}
    if (-not $apiOk) {
        Add-DemoCheck $checks "FAIL" "central VM" "Apply demo set" "Skipped because Admin API is unhealthy" "Fix Admin API health first"
    } else {
        try {
            $demoRes = Invoke-ApiJson -Method "POST" -Uri "$CentralApiBase/api/demo-set" -ReqTimeoutSec 15
            foreach ($p in $demoRes.assigned.PSObject.Properties) {
                $assigned[$p.Name] = [string]$p.Value
            }
            $skippedProps = @($demoRes.skipped.PSObject.Properties)
            if ($skippedProps.Count -gt 0) {
                foreach ($sp in $skippedProps) {
                    $lbl = if ($SensorLabels.ContainsKey($sp.Name)) { $SensorLabels[$sp.Name] } else { $sp.Name }
                    Add-DemoCheck $checks "FAIL" $lbl "Demo set assignment" "Skipped: $($sp.Value)" "Open $DashboardUrl/honeypots and verify the sensor is joined and compatible"
                }
            } else {
                Add-DemoCheck $checks "PASS" "central VM" "Apply demo set" "Assigned $($assigned.Count) slot(s)"
            }
        } catch {
            Add-DemoCheck $checks "FAIL" "central VM" "Apply demo set" $_.Exception.Message "Open $DashboardUrl/honeypots and click Apply Demo Set"
        }

        if ($assigned.Count -gt 0) {
            Write-Host "Waiting up to ${TimeoutSeconds}s for assigned demo-set devices to report running..."
            $devDeadline = (Get-Date).AddSeconds($TimeoutSeconds)
            $latestSensors = @{}
            while ((Get-Date) -lt $devDeadline) {
                try {
                    $resp = Invoke-ApiJson -Method "GET" -Uri "$CentralApiBase/api/sensors" -ReqTimeoutSec 5
                    $latestSensors = @{}
                    foreach ($s in @($resp.sensors)) {
                        $latestSensors[[string]$s.sensor_id] = $s
                    }
                } catch { }
                $notReady = @($assigned.Keys | Where-Object {
                    -not $latestSensors.ContainsKey($_) -or
                    $latestSensors[$_].running_device -ne $assigned[$_] -or
                    $latestSensors[$_].device_status -ne "running"
                })
                if ($notReady.Count -eq 0) { break }
                Start-Sleep 3
            }
            foreach ($slot in $AllSensorSlots) {
                if (-not $assigned.ContainsKey($slot)) { continue }
                $label = $SensorLabels[$slot]
                $want = $assigned[$slot]
                $cur = $latestSensors[$slot]
                if ($cur -and $cur.running_device -eq $want -and $cur.device_status -eq "running") {
                    Add-DemoCheck $checks "PASS" $label "Device running" "$want (running)"
                } else {
                    $state = if ($cur) { "running_device=$($cur.running_device), status=$($cur.device_status)" } else { "sensor missing" }
                    Add-DemoCheck $checks "FAIL" $label "Device running" "Expected $want, got $state" "Check $DashboardUrl/honeypots and sensor logs: sudo journalctl -u trapsig-sensor -n 30"
                }
            }
        }
    }

    # Step 5: Check rules, ML, and anomaly detection are all ready (never retrain/delete).
    Write-Host "`n--- Step 5: Verify detection engines are ready ---"
    $trainFix = "ssh -t ${SshUser}@${CentralHostOnlyIp} 'sudo docker exec trapsig-admin-api python3 -m detection.train --models-dir /data/models --report-md /data/models/MODEL_REPORT.md --runs-per-class 16 --seed 42'"
    if (-not $apiOk) {
        Add-DemoCheck $checks "FAIL" "central VM" "Detection engines" "Skipped because Admin API is unhealthy" "Fix Admin API health first"
    } else {
        try {
            $det = Invoke-ApiJson -Method "GET" -Uri "$CentralApiBase/api/detection/status" -ReqTimeoutSec 10
            if ($det.engines.rules.ready -eq $true) {
                Add-DemoCheck $checks "PASS" "central VM" "Rules engine" "$($det.rule_count) rules active"
            } else {
                Add-DemoCheck $checks "FAIL" "central VM" "Rules engine" "Not ready" "Check admin-api logs on central VM"
            }
            if ($det.engines.ml.ready -eq $true) {
                Add-DemoCheck $checks "PASS" "central VM" "ML classifier" "Ready ($($det.engines.ml.model_version))"
            } else {
                Add-DemoCheck $checks "FAIL" "central VM" "ML classifier" "Not ready" $trainFix
            }
            if ($det.engines.anomaly.ready -eq $true) {
                Add-DemoCheck $checks "PASS" "central VM" "Anomaly detector" "Ready ($($det.engines.anomaly.model_version))"
            } else {
                Add-DemoCheck $checks "FAIL" "central VM" "Anomaly detector" "Not ready" $trainFix
            }
        } catch {
            Add-DemoCheck $checks "FAIL" "central VM" "Detection engines" $_.Exception.Message "Check $CentralApiBase/api/detection/status"
        }
    }

    # Step 6: Run simulator sync and preflight.
    Write-Host "`n--- Step 6: Simulator sync and preflight ---"
    $pyExe = $null
    if (Get-Command python -ErrorAction SilentlyContinue) {
        $pyExe = "python"
    } elseif (Get-Command py -ErrorAction SilentlyContinue) {
        $pyExe = "py"
    }
    if (-not (Test-Path $effectiveLab)) {
        Add-DemoCheck $checks "FAIL" "Main PC" "Simulator sync" "lab.json not found at $effectiveLab" "Export lab.json from $DashboardUrl/settings (Simulator Pack) and save it to $effectiveLab"
        Add-DemoCheck $checks "FAIL" "Main PC" "Simulator preflight" "Skipped because lab.json is missing" "Export lab.json from $DashboardUrl/settings first"
    } elseif (-not $pyExe) {
        Add-DemoCheck $checks "FAIL" "Main PC" "Simulator sync" "Python not found on PATH" "Install Python 3.12+ and re-run demo-ready"
        Add-DemoCheck $checks "FAIL" "Main PC" "Simulator preflight" "Skipped because Python is missing" "Install Python 3.12+ and re-run demo-ready"
    } elseif (-not (Test-Path $simScript)) {
        Add-DemoCheck $checks "FAIL" "Main PC" "Simulator sync" "Missing $simScript" "Verify repository checkout is complete"
        Add-DemoCheck $checks "FAIL" "Main PC" "Simulator preflight" "Skipped because simulator script is missing" "Verify repository checkout is complete"
    } else {
        Write-Host "Running simulator sync..."
        & $pyExe $simScript --lab $effectiveLab sync
        if ($LASTEXITCODE -eq 0) {
            Add-DemoCheck $checks "PASS" "Main PC" "Simulator sync" "Targets synced to $effectiveLab"
            Write-Host "Running simulator preflight..."
            & $pyExe $simScript --lab $effectiveLab preflight
            if ($LASTEXITCODE -eq 0) {
                Add-DemoCheck $checks "PASS" "Main PC" "Simulator preflight" "All running devices confirmed in Central ES"
            } else {
                Add-DemoCheck $checks "FAIL" "Main PC" "Simulator preflight" "Failed (exit $LASTEXITCODE)" "Verify Wi-Fi connectivity and run: $pyExe $simScript --lab $effectiveLab preflight"
            }
        } else {
            Add-DemoCheck $checks "FAIL" "Main PC" "Simulator sync" "Failed (exit $LASTEXITCODE)" "Re-export lab.json from $DashboardUrl/settings if Central lab IP or token changed"
            Add-DemoCheck $checks "FAIL" "Main PC" "Simulator preflight" "Skipped because simulator sync failed" "Fix simulator sync first"
        }
    }

    # Step 7 (LAST): Confirm with owner before demo mode ON, clear events/detections, reset adaptation scores.
    Write-Host "`n--- Step 7: Clean state for demo (requires confirmation) ---"
    $ans = Read-Host "Type YES to turn Demo Mode ON, clear events and detections, and reset adaptation scores (models and decision history are kept)"
    if (([string]$ans).Trim().ToUpper() -ne "YES") {
        $resetDeclined = $true
        Add-DemoCheck $checks "FAIL" "central VM" "Clean-state reset" "Declined by owner; nothing was changed or cleared" "Re-run demo-ready and type YES to reset the screen"
    } elseif (-not $apiOk) {
        Add-DemoCheck $checks "FAIL" "central VM" "Clean-state reset" "Skipped because Admin API is unhealthy" "Fix Admin API health first"
    } else {
        try {
            $cfgRes = Invoke-ApiJson -Method "POST" -Uri "$CentralApiBase/api/adaptation/config" -Body @{ demo_mode = $true } -ReqTimeoutSec 10
            if ($cfgRes.demo_mode -eq $true) {
                Add-DemoCheck $checks "PASS" "central VM" "Demo mode ON" "outcome_window_seconds=$($cfgRes.outcome_window_seconds)"
            } else {
                Add-DemoCheck $checks "FAIL" "central VM" "Demo mode ON" "API did not report demo_mode=true" "Toggle Demo Mode ON at $DashboardUrl/adaptive-defence"
            }
        } catch {
            Add-DemoCheck $checks "FAIL" "central VM" "Demo mode ON" $_.Exception.Message "Toggle Demo Mode ON at $DashboardUrl/adaptive-defence"
        }

        try {
            $clrRes = Invoke-ApiJson -Method "POST" -Uri "$CentralApiBase/api/data/clear" -ReqTimeoutSec 15
            $clrDetail = if ($clrRes.PSObject.Properties.Name -contains "status") {
                "status=$($clrRes.status)"
            } else {
                "events=$($clrRes.cleared_events), detections=$($clrRes.cleared_detections), dead_letters=$($clrRes.cleared_dead_letters)"
            }
            Add-DemoCheck $checks "PASS" "central VM" "Clear events and detections" $clrDetail
        } catch {
            Add-DemoCheck $checks "FAIL" "central VM" "Clear events and detections" $_.Exception.Message "Use Clear Events & Detections at $DashboardUrl/settings"
        }

        try {
            $rstRes = Invoke-ApiJson -Method "POST" -Uri "$CentralApiBase/api/adaptation/reset" -ReqTimeoutSec 15
            $wantNonce = [int]$rstRes.reset_nonce
            Add-DemoCheck $checks "PASS" "central VM" "Reset adaptation scores" "reset_nonce=$wantNonce (models and decision history preserved)"

            $resetWait = [math]::Min($TimeoutSeconds, 45)
            Write-Host "Waiting up to ${resetWait}s for all sensors to clear active policies (nonce=$wantNonce)..."
            $rstDeadline = (Get-Date).AddSeconds($resetWait)
            $unconfirmed = @($AllSensorSlots)
            $activeCount = -1
            while ((Get-Date) -lt $rstDeadline) {
                try {
                    $ad = Invoke-ApiJson -Method "GET" -Uri "$CentralApiBase/api/adaptation" -ReqTimeoutSec 5
                    $activeCount = @($ad.active_actions).Count
                    $rstMap = @{}
                    foreach ($rs in @($ad.reset_status)) {
                        $rstMap[[string]$rs.sensor_id] = $rs
                    }
                    $unconfirmed = @($AllSensorSlots | Where-Object {
                        -not $rstMap.ContainsKey($_) -or
                        $rstMap[$_].confirmed -ne $true -or
                        [int]$rstMap[$_].confirmed_nonce -lt $wantNonce
                    })
                    if ($activeCount -eq 0 -and $unconfirmed.Count -eq 0) { break }
                } catch { }
                Start-Sleep 2
            }
            if ($activeCount -eq 0 -and $unconfirmed.Count -eq 0) {
                Add-DemoCheck $checks "PASS" "All sensors" "Active policies cleared" "All 4 sensors confirmed nonce=$wantNonce"
            } else {
                $why = "active_actions=$activeCount; unconfirmed=$($unconfirmed -join ', ')"
                Add-DemoCheck $checks "FAIL" "All sensors" "Active policies cleared" $why "Check unconfirmed sensors at $DashboardUrl/adaptive-defence and ensure trapsig-sensor is running"
            }
        } catch {
            Add-DemoCheck $checks "FAIL" "central VM" "Reset adaptation scores" $_.Exception.Message "Run Reset to Starting Scores at $DashboardUrl/adaptive-defence"
        }
    }

    Write-Host "`nSummary: $($checks.Pass) passed, $($checks.Warn) warnings, $($checks.Fail) failed"
    if ($resetDeclined) {
        Write-Host "NOT READY: screen not reset"
        exit 1
    }
    if ($checks.Fail -eq 0) {
        Write-Host "OVERALL: READY"
        exit 0
    }
    Write-Host "OVERALL: NOT READY"
    exit 1
}

function Test-SafeLabIpv4([string]$IpText) {
    $clean = ([string]$IpText).Trim()
    $parsed = $null
    if (-not [System.Net.IPAddress]::TryParse($clean, [ref]$parsed)) { return $false }
    if ($parsed.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { return $false }
    $b = $parsed.GetAddressBytes()
    if ($b[0] -eq 192 -and $b[1] -eq 168 -and $b[2] -eq 56) { return $false }
    if ($b[0] -eq 169 -and $b[1] -eq 254) { return $false }
    if ($b[0] -eq 127 -or $b[0] -eq 0) { return $false }
    $isRfc1918 = ($b[0] -eq 10) -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168)
    return $isRfc1918
}

function Get-ActiveWifiIpv4Prefix($WifiAdapter) {
    $addr = Get-NetIPAddress -InterfaceIndex $WifiAdapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { Test-SafeLabIpv4 $_.IPAddress } |
        Select-Object -First 1
    if (-not $addr) { return $null }
    $parts = $addr.IPAddress.Split(".")
    if ($parts.Length -ne 4) { return $null }
    return "$($parts[0]).$($parts[1]).$($parts[2])"
}

function Invoke-SubnetSweep([string]$Prefix) {
    $pingers = New-Object System.Collections.Generic.List[System.Net.NetworkInformation.Ping]
    $tasks = New-Object System.Collections.Generic.List[System.Threading.Tasks.Task]
    try {
        foreach ($i in 1..254) {
            $p = New-Object System.Net.NetworkInformation.Ping
            $pingers.Add($p)
            $tasks.Add($p.SendPingAsync("${Prefix}.${i}", 400))
        }
        [void][System.Threading.Tasks.Task]::WaitAll($tasks.ToArray(), 2500)
    } catch {
    } finally {
        foreach ($p in $pingers) {
            try { $p.Dispose() } catch { }
        }
    }
}

function Find-VmLabIp([string]$VmName, $WifiAdapter) {
    $gpOut = & $VBox guestproperty get $VmName "/VirtualBox/GuestInfo/Net/0/V4/IP" 2>$null
    if ($gpOut -match '^Value:\s*(\d+\.\d+\.\d+\.\d+)') {
        $gpIp = $Matches[1]
        if (Test-SafeLabIpv4 $gpIp) { return $gpIp }
    }
    $macLine = (& $VBox showvminfo $VmName --machinereadable | Select-String '^macaddress1=') | Select-Object -First 1
    if (-not $macLine) { return $null }
    $mac = ($macLine -replace '.*="(.*)"', '$1') -replace '(..)', '$1-' -replace '-$', ''
    $nbr = Get-NetNeighbor -AddressFamily IPv4 -InterfaceIndex $WifiAdapter.ifIndex -ErrorAction SilentlyContinue |
        Where-Object { $_.LinkLayerAddress -ieq $mac -and (Test-SafeLabIpv4 $_.IPAddress) } |
        Select-Object -First 1
    if ($nbr) { return $nbr.IPAddress }

    $prefix = Get-ActiveWifiIpv4Prefix $WifiAdapter
    if ($prefix) {
        Invoke-SubnetSweep $prefix
        $nbr = Get-NetNeighbor -AddressFamily IPv4 -InterfaceIndex $WifiAdapter.ifIndex -ErrorAction SilentlyContinue |
            Where-Object { $_.LinkLayerAddress -ieq $mac -and (Test-SafeLabIpv4 $_.IPAddress) } |
            Select-Object -First 1
        if ($nbr) { return $nbr.IPAddress }
    }
    return $null
}

function Wait-ForLabIp([string]$VmName, $WifiAdapter, [int]$MaxWaitSec = 45) {
    Write-Host "Discovering bridged lab Wi-Fi IP for $VmName (no Host-Only adapter)..."
    $deadline = (Get-Date).AddSeconds($MaxWaitSec)
    while ((Get-Date) -lt $deadline) {
        $ip = Find-VmLabIp $VmName $WifiAdapter
        if ($ip) { return $ip }
        Start-Sleep 3
    }
    return $null
}

function Test-TcpPort([string]$HostIp, [int]$Port, [int]$TimeoutMs = 1500) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($HostIp, $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) { return $false }
        $client.EndConnect($iar)
        return $true
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

function Invoke-AddAttacker {
    Write-Host "=== TRAPSIG Attacker VM Setup ($AttackerVm) ==="
    $wifi = Get-WifiAdapter
    if (-not $wifi) {
        throw "Connect Main PC to the lab Wi-Fi network before running add-attacker."
    }
    $effectiveLab = if ($LabPath) { $LabPath } else { Join-Path $RepoRoot "lab.json" }
    if (-not (Test-Path $effectiveLab)) {
        throw "lab.json not found at $effectiveLab. Export Simulator Pack from ${DashboardUrl}/settings first (do not commit lab.json)."
    }

    $vms = & $VBox list vms
    $running = & $VBox list runningvms
    $exists = [bool]($vms -match [regex]::Escape("`"$AttackerVm`""))
    $isRunning = [bool]($running -match [regex]::Escape("`"$AttackerVm`""))

    if (-not $isRunning) {
        $os = Get-CimInstance Win32_OperatingSystem
        $freeRamMb = [math]::Round($os.FreePhysicalMemory / 1024, 0)
        Write-Host "[INFO] Main PC free RAM: ${freeRamMb} MB ($AttackerVm needs ${AttackerMemoryMb} MB; warning threshold: ${AttackerRamWarnMb} MB)."
        if ($freeRamMb -lt $AttackerRamWarnMb) {
            Write-Host "[WARN] Free RAM (${freeRamMb} MB) is below ${AttackerRamWarnMb} MB (2560 MB base target + ${AttackerMemoryMb} MB for $AttackerVm)."
            Write-Host "[WARN] Starting another VM may slow Windows or risk a CPU soft lockup on $CentralVm."
            if ($freeRamMb -lt 1536) {
                Write-Host "[WARN] Free RAM is critically low (< 1536 MB). Close unused apps before continuing."
            }
            $confirmRam = Read-Host "Type YES to continue starting $AttackerVm anyway"
            if (([string]$confirmRam).Trim().ToUpper() -ne "YES") {
                Write-Host "Aborted before cloning or starting $AttackerVm."
                exit 1
            }
        }
    }

    if (-not $exists) {
        if (-not ($vms -match [regex]::Escape("`"$BaseVm`""))) {
            throw "Base VM '$BaseVm' not found in VirtualBox. Create '$BaseVm' first or pass -BaseVm <name>."
        }
        Write-Host "Cloning $AttackerVm from $BaseVm (1 CPU, ${AttackerMemoryMb} MB RAM, bridged Wi-Fi only, no Host-Only adapter)..."
        & $VBox clonevm $BaseVm --name $AttackerVm --register
        if ($LASTEXITCODE -ne 0) { throw "Failed to clone $BaseVm to $AttackerVm." }
        & $VBox modifyvm $AttackerVm --memory $AttackerMemoryMb --cpus $AttackerCpus `
            --nic1 bridged --bridgeadapter1 $wifi.InterfaceDescription --nicpromisc1 deny `
            --nic2 none --nic3 none --nic4 none
        if ($LASTEXITCODE -ne 0) { throw "Failed to configure network/resources on $AttackerVm." }
    } elseif (-not $isRunning) {
        Write-Host "Ensuring $AttackerVm uses ${AttackerMemoryMb} MB RAM, $AttackerCpus CPU, and bridged Wi-Fi only (no Host-Only adapter)..."
        & $VBox modifyvm $AttackerVm --memory $AttackerMemoryMb --cpus $AttackerCpus `
            --nic1 bridged --bridgeadapter1 $wifi.InterfaceDescription --nicpromisc1 deny `
            --nic2 none --nic3 none --nic4 none
        if ($LASTEXITCODE -ne 0) { throw "Failed to update settings on $AttackerVm." }
    }

    $vmInfo = & $VBox showvminfo $AttackerVm --machinereadable
    if (-not ($vmInfo -match '^nic2="none"$') -or ($vmInfo -match '^hostonlyadapter')) {
        throw "Safety check failed: $AttackerVm appears to have a second or Host-Only adapter attached."
    }
    Write-Host "[PASS] Verified $AttackerVm has no Host-Only adapter (nic2=none)."

    if (-not $isRunning) {
        Write-Host "Starting $AttackerVm headless..."
        & $VBox startvm $AttackerVm --type headless
        if ($LASTEXITCODE -ne 0) { throw "Failed to start $AttackerVm." }
        Start-Sleep 4
    } else {
        Write-Host "[INFO] $AttackerVm is already running."
    }

    $targetIp = ""
    if ($AttackerIp) {
        if (-not (Test-SafeLabIpv4 $AttackerIp)) {
            throw "Refusing invalid or Host-Only -AttackerIp '$AttackerIp'. Provide a private lab Wi-Fi IPv4 address (not 192.168.56.x)."
        }
        $targetIp = $AttackerIp.Trim()
    } else {
        $targetIp = Wait-ForLabIp $AttackerVm $wifi 45
        if (-not $targetIp) {
            Write-Host ""
            Write-Host "Could not auto-detect $AttackerVm's lab Wi-Fi IP."
            Write-Host "1. Open VirtualBox on Main PC, double-click '$AttackerVm', and log in as '$SshUser'."
            Write-Host "2. Run: ip -4 addr show"
            Write-Host "   Confirm there is NO enp0s8 / 192.168.56.x address, and note the IP on enp0s3."
            $manualIp = Read-Host "Enter $AttackerVm lab Wi-Fi IP (or press Enter to abort)"
            if (-not $manualIp) {
                Write-Host "Aborted. Re-run with -AttackerIp <ip> once you have the address."
                exit 1
            }
            if (-not (Test-SafeLabIpv4 $manualIp)) {
                throw "Refusing invalid or Host-Only IP '$manualIp'. Provide a private lab Wi-Fi IPv4 address (not 192.168.56.x)."
            }
            $targetIp = $manualIp.Trim()
        }
    }

    Write-Host "[INFO] Using $AttackerVm lab Wi-Fi IP: $targetIp"
    if (-not (Test-TcpPort $targetIp 22 2000)) {
        Write-Host ""
        Write-Host "[WARN] SSH port 22 is not reachable at ${targetIp}:22."
        Write-Host "If SSH is stopped or locked to a Host-Only IP, open the '$AttackerVm' console in VirtualBox and run:"
        Write-Host "  sudo systemctl enable --now ssh"
        Write-Host "  ls -l /etc/ssh/sshd_config.d/"
        Write-Host "  (If 99-trapsig.conf exists on $AttackerVm, remove it and run: sudo systemctl restart ssh)"
        $retry = Read-Host "Press Enter to retry SSH connection (or type Q to abort)"
        if (([string]$retry).Trim().ToUpper() -eq "Q" -or -not (Test-TcpPort $targetIp 22 2500)) {
            throw "SSH unreachable on ${targetIp}:22. Check Wi-Fi hotspot client isolation and SSH service, then re-run: .\install\windows\trapsig.ps1 add-attacker -AttackerIp $targetIp"
        }
    }

    Write-Host "Transferring simulator/ and lab.json over bridged lab Wi-Fi to ${SshUser}@${targetIp} (lab.json token is never printed)..."
    $simTar = Join-Path $env:TEMP "trapsig-sim.tar.gz"
    Push-Location $RepoRoot
    try {
        if (Test-Path $simTar) { Remove-Item $simTar -Force }
        tar --exclude=__pycache__ --exclude=.pytest_cache --exclude=tests -czf $simTar simulator
        if ($LASTEXITCODE -ne 0) { throw "Failed to pack simulator/ archive." }
        scp -o StrictHostKeyChecking=accept-new $simTar "${SshUser}@${targetIp}:~/trapsig-sim.tar.gz"
        if ($LASTEXITCODE -ne 0) { throw "Failed to copy simulator/ to ${SshUser}@${targetIp}." }
        scp -o StrictHostKeyChecking=accept-new $effectiveLab "${SshUser}@${targetIp}:~/lab.json.upload"
        if ($LASTEXITCODE -ne 0) { throw "Failed to copy lab.json to ${SshUser}@${targetIp}." }
    } finally {
        if (Test-Path $simTar) { Remove-Item $simTar -Force }
        Pop-Location
    }

    Write-Host "Locking lab.json permissions (600), checking isolation, and installing Python + simulator requirements on $AttackerVm (no Docker, no agent, no join code)..."
    $remoteCmd = @'
set -e
mkdir -p ~/trapsig-sim
mv -f ~/lab.json.upload ~/trapsig-sim/lab.json
chmod 600 ~/trapsig-sim/lab.json
tar -xzf ~/trapsig-sim.tar.gz -C ~/trapsig-sim --strip-components=1
rm -f ~/trapsig-sim.tar.gz
echo "--- lab.json permissions (contents/token hidden) ---"
stat -c '%a %U:%G %n' ~/trapsig-sim/lab.json
echo "--- Network interfaces (confirm NO 192.168.56.x) ---"
ip -4 -br addr show
if ip -4 addr show | grep -q '192\.168\.56\.'; then
  echo "ERROR: Found 192.168.56.x address on attacker VM!"
  exit 1
fi
if command -v docker >/dev/null 2>&1; then
  echo "WARN: docker binary already exists on base image; add-attacker does NOT install or use Docker."
fi
echo "--- Setting hostname and installing Python venv + simulator requirements ---"
sudo hostnamectl set-hostname trapsig-attacker
sudo apt-get update
sudo apt-get install -y python3 python3-venv python3-pip
if [ ! -d ~/trapsig-sim/.venv ]; then
  python3 -m venv ~/trapsig-sim/.venv
fi
~/trapsig-sim/.venv/bin/pip install --upgrade pip
~/trapsig-sim/.venv/bin/pip install -r ~/trapsig-sim/requirements.txt
echo "--- Simulator smoke test (scenario list only) ---"
~/trapsig-sim/.venv/bin/python ~/trapsig-sim/trapsig_sim.py --lab ~/trapsig-sim/lab.json list
'@
    $remoteScript = ($remoteCmd -replace "`r", "")
    $remoteB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($remoteScript))
    ssh -t "${SshUser}@${targetIp}" "echo $remoteB64 | base64 -d > ~/trapsig-attacker-install.sh && bash ~/trapsig-attacker-install.sh; rc=`$?; rm -f ~/trapsig-attacker-install.sh; exit `$rc"
    if ($LASTEXITCODE -ne 0) {
        throw "Setup inside $AttackerVm failed (exit $LASTEXITCODE)."
    }

    Write-Host ""
    Write-Host "=== $AttackerVm ready at $targetIp ==="
    Write-Host "SSH in from Main PC PowerShell:"
    Write-Host "  ssh ${SshUser}@${targetIp}"
    Write-Host "Then run inside ${AttackerVm}:"
    Write-Host "  ~/trapsig-sim/.venv/bin/python ~/trapsig-sim/trapsig_sim.py --lab ~/trapsig-sim/lab.json sync"
    Write-Host "  ~/trapsig-sim/.venv/bin/python ~/trapsig-sim/trapsig_sim.py --lab ~/trapsig-sim/lab.json preflight"
    Write-Host "  ~/trapsig-sim/.venv/bin/python ~/trapsig-sim/trapsig_sim.py --lab ~/trapsig-sim/lab.json run benign"
    Write-Host "  ~/trapsig-sim/.venv/bin/python ~/trapsig-sim/trapsig_sim.py --lab ~/trapsig-sim/lab.json demo plc-tamper --wait 60"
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

Require-VBox

switch ($Action) {
    "doctor" { $null = Invoke-Doctor }
    "demo-ready" { Invoke-DemoReady }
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
        if ($running -match [regex]::Escape("`"$AttackerVm`"")) { & $VBox controlvm $AttackerVm acpipowerbutton }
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
    "add-attacker" {
        Invoke-AddAttacker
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
