# Use the existing signed-in CLI session. Never print the credential.
$ErrorActionPreference = 'Stop'
$code = @"
using System;
using System.Runtime.InteropServices;
using System.Text;

// Read the existing CLI session from Windows Credential Manager.
public class CredentialHelper {
    [DllImport("advapi32.dll", EntryPoint = "CredReadW", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool CredRead(string target, uint type, int reserved, out IntPtr credentialPtr);

    [DllImport("advapi32.dll", EntryPoint = "CredFree", SetLastError = true)]
    public static extern void CredFree(IntPtr credentialPtr);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct CREDENTIAL {
        public uint Flags;
        public uint Type;
        public string TargetName;
        public string Comment;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
        public uint CredentialBlobSize;
        public IntPtr CredentialBlob;
        public uint Persist;
        public uint AttributeCount;
        public IntPtr Attributes;
        public string TargetAlias;
        public string UserName;
    }

    // Decode the CLI credential and free its native buffer.
    public static string GetSecret(string target) {
        IntPtr credPtr;
        if (CredRead(target, 1, 0, out credPtr)) {
            try {
                CREDENTIAL cred = (CREDENTIAL)Marshal.PtrToStructure(credPtr, typeof(CREDENTIAL));
                if (cred.CredentialBlobSize > 0) {
                    byte[] blob = new byte[cred.CredentialBlobSize];
                    Marshal.Copy(cred.CredentialBlob, blob, 0, (int)cred.CredentialBlobSize);
                    return Encoding.UTF8.GetString(blob);
                }
            } finally {
                CredFree(credPtr);
            }
        }
        return null;
    }
}
"@

Add-Type -TypeDefinition $code -ErrorAction SilentlyContinue

# 1. Retrieve the decrypted credentials JSON
$secretRaw = [CredentialHelper]::GetSecret("gemini:antigravity")
if (-not $secretRaw) {
    Write-Error "Failed to retrieve Antigravity credentials from Windows Credential Manager."
    exit 1
}

$secretJson = ConvertFrom-Json $secretRaw
$accessToken = $secretJson.token.access_token

# 2. Read default project ID from config cache
$projectFile = "$env:USERPROFILE\.gemini\antigravity-cli\cache\default_project_id.txt"
$project = "default-cli-project"
if (Test-Path $projectFile) {
    $project = (Get-Content $projectFile).Trim()
}

if (-not $accessToken) { throw 'Sign in to Antigravity CLI first.' }
& "$PSScriptRoot\Get-Quota.ps1" -AccessToken $accessToken -Project $project
