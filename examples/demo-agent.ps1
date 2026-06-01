param(
    [switch] $EmitSecret
)

Write-Output "Runoscope demo agent starting"
Write-Output "Editing files would happen here"

if ($EmitSecret) {
    Write-Output "sk-1234567890123456789012345"
}

Write-Output "Runoscope demo agent complete"
