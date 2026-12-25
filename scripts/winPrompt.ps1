param(
  [Parameter(Mandatory = $true)]
  [ValidateSet('set', 'approve', 'password')]
  [string]$Mode,

  [string]$Service = '',
  [switch]$VaultExists,
  [string]$MetaPath = '',
  [string]$ErrorMessage = ''
)

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

if ($Mode -eq 'set') {
  $isNew = -not $VaultExists.IsPresent
  if ($isNew) {
    $formHeight = 316
  } else {
    $formHeight = 256
  }

  $form = New-Object System.Windows.Forms.Form
  $form.Text = "api-gate — Store Full-Access Token ($Service)"
  $form.Size = New-Object System.Drawing.Size(520, $formHeight)
  $form.StartPosition = 'CenterScreen'
  $form.FormBorderStyle = 'FixedDialog'
  $form.MaximizeBox = $false
  $form.MinimizeBox = $false
  $form.TopMost = $true
  $form.Font = New-Object System.Drawing.Font('Segoe UI', 9.5)

  $lblInfo = New-Object System.Windows.Forms.Label
  if ($isNew) {
    $lblInfo.Text = "Create your single encrypted vault (~/.api-gate.enc, AES-256-GCM + scrypt) and store the full-access token for '$Service'."
  } else {
    $lblInfo.Text = "Unlock ~/.api-gate.enc with your vault password to save or update the full-access token for '$Service'."
  }
  $lblInfo.Location = New-Object System.Drawing.Point(16, 12)
  $lblInfo.Size = New-Object System.Drawing.Size(472, 36)
  $form.Controls.Add($lblInfo)

  $lblToken = New-Object System.Windows.Forms.Label
  $lblToken.Text = "Full-Access API Token ($Service):"
  $lblToken.Location = New-Object System.Drawing.Point(16, 54)
  $lblToken.Size = New-Object System.Drawing.Size(472, 20)
  $form.Controls.Add($lblToken)

  $txtToken = New-Object System.Windows.Forms.TextBox
  $txtToken.Location = New-Object System.Drawing.Point(16, 76)
  $txtToken.Size = New-Object System.Drawing.Size(472, 24)
  $txtToken.UseSystemPasswordChar = $true
  $form.Controls.Add($txtToken)

  $lblPw1 = New-Object System.Windows.Forms.Label
  if ($isNew) {
    $lblPw1.Text = 'Choose Vault Password:'
  } else {
    $lblPw1.Text = 'Existing Vault Password:'
  }
  $lblPw1.Location = New-Object System.Drawing.Point(16, 110)
  $lblPw1.Size = New-Object System.Drawing.Size(472, 20)
  $form.Controls.Add($lblPw1)

  $txtPw1 = New-Object System.Windows.Forms.TextBox
  $txtPw1.Location = New-Object System.Drawing.Point(16, 132)
  $txtPw1.Size = New-Object System.Drawing.Size(472, 24)
  $txtPw1.UseSystemPasswordChar = $true
  $form.Controls.Add($txtPw1)

  $txtPw2 = $null
  $btnY = 172
  if ($isNew) {
    $lblPw2 = New-Object System.Windows.Forms.Label
    $lblPw2.Text = 'Confirm Vault Password:'
    $lblPw2.Location = New-Object System.Drawing.Point(16, 166)
    $lblPw2.Size = New-Object System.Drawing.Size(472, 20)
    $form.Controls.Add($lblPw2)

    $txtPw2 = New-Object System.Windows.Forms.TextBox
    $txtPw2.Location = New-Object System.Drawing.Point(16, 188)
    $txtPw2.Size = New-Object System.Drawing.Size(472, 24)
    $txtPw2.UseSystemPasswordChar = $true
    $form.Controls.Add($txtPw2)
    $btnY = 230
  }

  $lblErr = New-Object System.Windows.Forms.Label
  $lblErr.Text = $ErrorMessage
  $lblErr.ForeColor = [System.Drawing.Color]::Firebrick
  $lblErr.Location = New-Object System.Drawing.Point(16, ($btnY + 4))
  $lblErr.Size = New-Object System.Drawing.Size(270, 24)
  $form.Controls.Add($lblErr)

  $btnCancel = New-Object System.Windows.Forms.Button
  $btnCancel.Text = 'Cancel'
  $btnCancel.Location = New-Object System.Drawing.Point(296, $btnY)
  $btnCancel.Size = New-Object System.Drawing.Size(86, 30)
  $btnCancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
  $form.Controls.Add($btnCancel)

  $btnOk = New-Object System.Windows.Forms.Button
  $btnOk.Text = 'Encrypt && Save'
  $btnOk.Location = New-Object System.Drawing.Point(388, $btnY)
  $btnOk.Size = New-Object System.Drawing.Size(100, 30)
  $btnOk.Add_Click({
    if ([string]::IsNullOrWhiteSpace($txtToken.Text)) {
      $lblErr.Text = 'API token is required.'
      return
    }
    if ($txtPw1.Text.Length -lt 4) {
      $lblErr.Text = 'Password must be at least 4 characters.'
      return
    }
    if ($isNew -and ($txtPw1.Text -ne $txtPw2.Text)) {
      $lblErr.Text = 'Passwords do not match.'
      return
    }
    $form.DialogResult = [System.Windows.Forms.DialogResult]::OK
    $form.Close()
  })
  $form.Controls.Add($btnOk)

  $form.AcceptButton = $btnOk
  $form.CancelButton = $btnCancel
  $form.Add_Shown({ $form.Activate(); $txtToken.Focus() })

  $result = $form.ShowDialog()
  if ($result -ne [System.Windows.Forms.DialogResult]::OK) {
    exit 2
  }

  $out = @{
    token = $txtToken.Text.Trim()
    password = $txtPw1.Text
  } | ConvertTo-Json -Compress
  [Console]::Out.Write($out)
  exit 0
}

if ($Mode -eq 'password') {
  $form = New-Object System.Windows.Forms.Form
  $form.Text = "api-gate — Unlock Vault ($Service)"
  $form.Size = New-Object System.Drawing.Size(440, 185)
  $form.StartPosition = 'CenterScreen'
  $form.FormBorderStyle = 'FixedDialog'
  $form.MaximizeBox = $false
  $form.MinimizeBox = $false
  $form.TopMost = $true
  $form.Font = New-Object System.Drawing.Font('Segoe UI', 9.5)

  $lblPw = New-Object System.Windows.Forms.Label
  $lblPw.Text = "Enter Vault Password to remove '$Service' from ~/.api-gate.enc:"
  $lblPw.Location = New-Object System.Drawing.Point(16, 16)
  $lblPw.Size = New-Object System.Drawing.Size(392, 22)
  $form.Controls.Add($lblPw)

  $txtPw = New-Object System.Windows.Forms.TextBox
  $txtPw.Location = New-Object System.Drawing.Point(16, 44)
  $txtPw.Size = New-Object System.Drawing.Size(392, 24)
  $txtPw.UseSystemPasswordChar = $true
  $form.Controls.Add($txtPw)

  $lblErr = New-Object System.Windows.Forms.Label
  $lblErr.Text = $ErrorMessage
  $lblErr.ForeColor = [System.Drawing.Color]::Firebrick
  $lblErr.Location = New-Object System.Drawing.Point(16, 76)
  $lblErr.Size = New-Object System.Drawing.Size(210, 22)
  $form.Controls.Add($lblErr)

  $btnCancel = New-Object System.Windows.Forms.Button
  $btnCancel.Text = 'Cancel'
  $btnCancel.Location = New-Object System.Drawing.Point(230, 96)
  $btnCancel.Size = New-Object System.Drawing.Size(84, 30)
  $btnCancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
  $form.Controls.Add($btnCancel)

  $btnOk = New-Object System.Windows.Forms.Button
  $btnOk.Text = 'Confirm'
  $btnOk.Location = New-Object System.Drawing.Point(322, 96)
  $btnOk.Size = New-Object System.Drawing.Size(86, 30)
  $btnOk.Add_Click({
    if ([string]::IsNullOrEmpty($txtPw.Text)) {
      $lblErr.Text = 'Password is required.'
      return
    }
    $form.DialogResult = [System.Windows.Forms.DialogResult]::OK
    $form.Close()
  })
  $form.Controls.Add($btnOk)

  $form.AcceptButton = $btnOk
  $form.CancelButton = $btnCancel
  $form.Add_Shown({ $form.Activate(); $txtPw.Focus() })

  if ($form.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) {
    exit 2
  }
  [Console]::Out.Write($txtPw.Text)
  exit 0
}

# Approve mode
$meta = @{
  service = $Service
  title = 'Elevation Request'
  target = ''
  body = ''
}
if ($MetaPath -and (Test-Path -LiteralPath $MetaPath)) {
  $parsed = Get-Content -LiteralPath $MetaPath -Raw -Encoding UTF8 | ConvertFrom-Json
  if ($parsed.service) {
    $meta.service = [string]$parsed.service
  }
  if ($parsed.title) {
    $meta.title = [string]$parsed.title
  }
  if ($parsed.target) {
    $meta.target = [string]$parsed.target
  }
  if ($null -ne $parsed.body) {
    $meta.body = ([string]$parsed.body) -replace "`r?`n", "`r`n"
  }
}

$hasBody = -not [string]::IsNullOrWhiteSpace($meta.body)
if ($hasBody) {
  $formHeight = 430
} else {
  $formHeight = 255
}

$form = New-Object System.Windows.Forms.Form
$form.Text = "api-gate Elevation — $($meta.service)"
$form.Size = New-Object System.Drawing.Size(600, $formHeight)
$form.StartPosition = 'CenterScreen'
$form.FormBorderStyle = 'FixedDialog'
$form.MaximizeBox = $false
$form.MinimizeBox = $false
$form.TopMost = $true
$form.Font = New-Object System.Drawing.Font('Segoe UI', 9.5)

$lblHeader = New-Object System.Windows.Forms.Label
$lblHeader.Text = $meta.title
$lblHeader.ForeColor = [System.Drawing.Color]::DarkGoldenrod
$lblHeader.Font = New-Object System.Drawing.Font('Segoe UI', 9.5, [System.Drawing.FontStyle]::Bold)
$lblHeader.Location = New-Object System.Drawing.Point(16, 12)
$lblHeader.Size = New-Object System.Drawing.Size(552, 22)
$form.Controls.Add($lblHeader)

$lblTarget = New-Object System.Windows.Forms.Label
$lblTarget.Text = 'Request / Command:'
$lblTarget.Location = New-Object System.Drawing.Point(16, 40)
$lblTarget.Size = New-Object System.Drawing.Size(552, 18)
$form.Controls.Add($lblTarget)

$txtTarget = New-Object System.Windows.Forms.TextBox
$txtTarget.Text = $meta.target
$txtTarget.ReadOnly = $true
$txtTarget.Location = New-Object System.Drawing.Point(16, 60)
$txtTarget.Size = New-Object System.Drawing.Size(552, 24)
$txtTarget.Font = New-Object System.Drawing.Font('Consolas', 9.5)
$form.Controls.Add($txtTarget)

$nextY = 94

if ($hasBody) {
  $lblBody = New-Object System.Windows.Forms.Label
  $lblBody.Text = 'Payload (JSON):'
  $lblBody.Location = New-Object System.Drawing.Point(16, $nextY)
  $lblBody.Size = New-Object System.Drawing.Size(552, 18)
  $form.Controls.Add($lblBody)

  $txtBody = New-Object System.Windows.Forms.TextBox
  $txtBody.Text = $meta.body
  $txtBody.Multiline = $true
  $txtBody.ReadOnly = $true
  $txtBody.ScrollBars = 'Both'
  $txtBody.WordWrap = $false
  $txtBody.Location = New-Object System.Drawing.Point(16, ($nextY + 20))
  $txtBody.Size = New-Object System.Drawing.Size(552, 152)
  $txtBody.Font = New-Object System.Drawing.Font('Consolas', 9)
  $form.Controls.Add($txtBody)

  $nextY += 180
}

$lblPw = New-Object System.Windows.Forms.Label
$lblPw.Text = 'Enter Vault Password to Approve & Execute:'
$lblPw.Location = New-Object System.Drawing.Point(16, $nextY)
$lblPw.Size = New-Object System.Drawing.Size(552, 20)
$form.Controls.Add($lblPw)

$txtPw = New-Object System.Windows.Forms.TextBox
$txtPw.Location = New-Object System.Drawing.Point(16, ($nextY + 22))
$txtPw.Size = New-Object System.Drawing.Size(552, 24)
$txtPw.UseSystemPasswordChar = $true
$form.Controls.Add($txtPw)

$lblErr = New-Object System.Windows.Forms.Label
$lblErr.Text = $ErrorMessage
$lblErr.ForeColor = [System.Drawing.Color]::Firebrick
$lblErr.Location = New-Object System.Drawing.Point(16, ($nextY + 56))
$lblErr.Size = New-Object System.Drawing.Size(340, 22)
$form.Controls.Add($lblErr)

$btnCancel = New-Object System.Windows.Forms.Button
$btnCancel.Text = 'Cancel'
$btnCancel.Location = New-Object System.Drawing.Point(364, ($nextY + 54))
$btnCancel.Size = New-Object System.Drawing.Size(86, 30)
$btnCancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
$form.Controls.Add($btnCancel)

$btnApprove = New-Object System.Windows.Forms.Button
$btnApprove.Text = 'Approve && Send'
$btnApprove.Location = New-Object System.Drawing.Point(458, ($nextY + 54))
$btnApprove.Size = New-Object System.Drawing.Size(110, 30)
$btnApprove.Add_Click({
  if ([string]::IsNullOrEmpty($txtPw.Text)) {
    $lblErr.Text = 'Enter your vault password.'
    return
  }
  $form.DialogResult = [System.Windows.Forms.DialogResult]::OK
  $form.Close()
})
$form.Controls.Add($btnApprove)

$form.AcceptButton = $btnApprove
$form.CancelButton = $btnCancel
$form.Add_Shown({ $form.Activate(); $txtPw.Focus() })

if ($form.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) {
  exit 2
}

[Console]::Out.Write($txtPw.Text)
exit 0
