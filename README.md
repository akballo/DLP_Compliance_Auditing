## 🛡️ DLP & Compliance Auditing Tool

### 📌 Problem It Solves
Security teams need visibility into potential data loss prevention violations and sensitive data exposure across M365. This tool automates DLP policy auditing and generates actionable reports.

### 🛠️ Technologies Used
- Microsoft Purview (Compliance Portal)
- DLP Policy Management
- Security & Compliance PowerShell
- Audit Logs

### 📂 Repository Structure
```
DLP-Compliance-Auditing/
├── README.md
├── scripts/
│   ├── 01-AuditDLPPolicies.ps1
│   ├── 02-GetDLPViolationReport.ps1
│   ├── 03-SensitiveDataScan.ps1
│   └── 04-ComplianceScoreReport.ps1
└── reports/
    └── (generated reports appear here)
```

### ⚙️ Prerequisites
```powershell
# Install Security & Compliance module
Install-Module ExchangeOnlineManagement -Scope CurrentUser -Force

# Connect to Security & Compliance Center
Connect-IPPSSession -UserPrincipalName admin@yourdomain.com
```

### 📄 Script 1 — Audit All DLP Policies
```powershell
# 01-AuditDLPPolicies.ps1
# Description: Lists all DLP policies, their status, and associated rules

Connect-IPPSSession -UserPrincipalName admin@yourdomain.com

$DLPPolicies = Get-DlpCompliancePolicy
$PolicyReport = @()

foreach ($Policy in $DLPPolicies) {
    $Rules = Get-DlpComplianceRule -Policy $Policy.Name

    foreach ($Rule in $Rules) {
        $PolicyReport += [PSCustomObject]@{
            PolicyName       = $Policy.Name
            PolicyMode       = $Policy.Mode
            PolicyEnabled    = $Policy.Enabled
            RuleName         = $Rule.Name
            SensitiveTypes   = ($Rule.ContentContainsSensitiveInformation.Name -join "; ")
            NotifyUser       = ($Rule.NotifyUser -join "; ")
            BlockAccess      = $Rule.BlockAccess
            GenerateAlert    = $Rule.GenerateAlert
        }
    }
}

$PolicyReport | Export-Csv -Path ".\reports\DLP-Policy-Audit.csv" -NoTypeInformation
Write-Host "✅ DLP Policy Audit complete: $($DLPPolicies.Count) policies found." -ForegroundColor Green
```

### 📄 Script 2 — DLP Violation Report
```powershell
# 02-GetDLPViolationReport.ps1
# Description: Pulls DLP violation events from the audit log (last 30 days)

Connect-IPPSSession -UserPrincipalName admin@yourdomain.com

$StartDate = (Get-Date).AddDays(-30)
$EndDate   = Get-Date

Write-Host "🔍 Searching audit log for DLP violations (last 30 days)..." -ForegroundColor Cyan

$DLPEvents = Search-UnifiedAuditLog `
    -StartDate $StartDate `
    -EndDate $EndDate `
    -RecordType ComplianceDLPSharePoint, ComplianceDLPExchange `
    -ResultSize 5000

$ViolationReport = @()

foreach ($Event in $DLPEvents) {
    $AuditData = $Event.AuditData | ConvertFrom-Json

    $ViolationReport += [PSCustomObject]@{
        Timestamp       = $Event.CreationDate
        User            = $Event.UserIds
        Operation       = $Event.Operations
        Workload        = $AuditData.Workload
        PolicyName      = $AuditData.PolicyDetails.PolicyName
        RuleName        = $AuditData.PolicyDetails.Rules.RuleName
        SensitiveType   = $AuditData.SensitiveInfoDetectionIsIncluded
        ObjectName      = $AuditData.ObjectId
    }
}

$ViolationReport | Export-Csv -Path ".\reports\DLP-Violations.csv" -NoTypeInformation
Write-Host "✅ Found $($ViolationReport.Count) DLP violation events." -ForegroundColor Yellow
```

### 📄 Script 3 — Sensitive Data Location Scan
```powershell
# 03-SensitiveDataScan.ps1
# Description: Identifies locations where sensitive data types have been detected

Connect-IPPSSession -UserPrincipalName admin@yourdomain.com

# Run a content search for sensitive data types
$SearchName = "SensitiveDataScan-$(Get-Date -Format 'yyyyMMdd')"

# Common sensitive info types
$SensitiveTypes = @(
    "Credit Card Number",
    "U.S. Social Security Number (SSN)",
    "International Banking Account Number (IBAN)",
    "U.S. Individual Taxpayer Identification Number (ITIN)"
)

Write-Host "🔍 Creating content search for sensitive data types..." -ForegroundColor Cyan

New-ComplianceSearch -Name $SearchName `
    -ContentMatchQuery "SensitiveType:`"Credit Card Number`" OR SensitiveType:`"U.S. Social Security Number (SSN)`"" `
    -ExchangeLocation All `
    -SharePointLocation All `
    -OneDriveLocation All

Start-ComplianceSearch -Identity $SearchName

Write-Host "⏳ Search started. Check results in the Compliance Portal." -ForegroundColor Yellow
Write-Host "   Portal: https://compliance.microsoft.com/contentsearch" -ForegroundColor Cyan
Write-Host "   Search Name: $SearchName" -ForegroundColor Cyan

# Wait and get results
Start-Sleep -Seconds 30
$SearchResults = Get-ComplianceSearch -Identity $SearchName

Write-Host "`n📊 Search Status: $($SearchResults.Status)" -ForegroundColor Green
Write-Host "   Items Found: $($SearchResults.Items)" -ForegroundColor Green
Write-Host "   Size: $($SearchResults.Size)" -ForegroundColor Green
```

### 📄 Script 4 — Compliance Score Report
```powershell
# 04-ComplianceScoreReport.ps1
# Description: Exports a summary of current DLP policy coverage and gaps

Connect-IPPSSession -UserPrincipalName admin@yourdomain.com
Connect-ExchangeOnline -UserPrincipalName admin@yourdomain.com

$Report = @()

# Check DLP policies coverage
$AllPolicies = Get-DlpCompliancePolicy

$ExchangeCovered    = $AllPolicies | Where-Object { $_.ExchangeLocation.Count -gt 0 }
$SharePointCovered  = $AllPolicies | Where-Object { $_.SharePointLocation.Count -gt 0 }
$OneDriveCovered    = $AllPolicies | Where-Object { $_.OneDriveLocation.Count -gt 0 }
$TeamsCovered       = $AllPolicies | Where-Object { $_.TeamsLocation.Count -gt 0 }

$Report += [PSCustomObject]@{ Area = "Exchange Online"; PoliciesApplied = $ExchangeCovered.Count;   Status = if ($ExchangeCovered.Count -gt 0) {"✅ Covered"} else {"❌ Not Covered"} }
$Report += [PSCustomObject]@{ Area = "SharePoint";      PoliciesApplied = $SharePointCovered.Count; Status = if ($SharePointCovered.Count -gt 0) {"✅ Covered"} else {"❌ Not Covered"} }
$Report += [PSCustomObject]@{ Area = "OneDrive";        PoliciesApplied = $OneDriveCovered.Count;   Status = if ($OneDriveCovered.Count -gt 0) {"✅ Covered"} else {"❌ Not Covered"} }
$Report += [PSCustomObject]@{ Area = "Microsoft Teams"; PoliciesApplied = $TeamsCovered.Count;      Status = if ($TeamsCovered.Count -gt 0) {"✅ Covered"} else {"❌ Not Covered"} }

$Report | Format-Table -AutoSize
$Report | Export-Csv -Path ".\reports\DLP-Coverage-Summary.csv" -NoTypeInformation
Write-Host "✅ Compliance coverage report exported." -ForegroundColor Green
```

---
