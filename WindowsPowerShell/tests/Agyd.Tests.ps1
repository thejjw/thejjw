BeforeAll {
    . (& "$PSScriptRoot\Get-TestProfileFunctions.ps1" -Name Repair-AgyWtAgentHooks,agyd)
}

Describe 'Repair-AgyWtAgentHooks' {
    BeforeEach {
        $script:hooksPath = Join-Path $TestDrive ([guid]::NewGuid().ToString('N') + '.json')
        Mock Write-Host {}
        Mock Write-Warning {}
    }

    It 'patches the v0.1.3 char-concatenated decision:ask payload and preserves structure' {
        $original = @'
{
  "wt-agent-hooks": {
    "PreInvocation": [
      {
        "type": "command",
        "command": "powershell.exe -NoLogo -NoProfile -NonInteractive -Command try { wtcli.exe agent-hook --cli-source antigravity --event agent.prompt.submit } catch { }; [Console]::Out.WriteLine('{}'); exit 0",
        "timeout": 5
      }
    ],
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "powershell.exe -NoLogo -NoProfile -NonInteractive -Command try { wtcli.exe agent-hook --cli-source antigravity --event agent.tool.starting } catch { }; [Console]::Out.WriteLine(([char]123+[char]34+'decision'+[char]34+':'+[char]34+'ask'+[char]34+[char]125)); exit 0",
            "timeout": 5
          }
        ]
      }
    ],
    "Stop": [
      {
        "type": "command",
        "command": "powershell.exe -NoLogo -NoProfile -NonInteractive -Command try { wtcli.exe agent-hook --cli-source antigravity --event agent.stop } catch { }; [Console]::Out.WriteLine('{}'); exit 0",
        "timeout": 5
      }
    ]
  }
}
'@
        [IO.File]::WriteAllText($script:hooksPath, $original, [Text.UTF8Encoding]::new($false))

        (Repair-AgyWtAgentHooks -Path $script:hooksPath) | Should -BeTrue

        $bytes = [IO.File]::ReadAllBytes($script:hooksPath)
        @($bytes | Select-Object -First 3) | Should -Not -Be @(0xEF, 0xBB, 0xBF)

        $text = [IO.File]::ReadAllText($script:hooksPath)
        $text | Should -Not -Match '\\u0027'
        $parsed = $text | ConvertFrom-Json
        $root = $parsed.'wt-agent-hooks'
        $root.PreInvocation | Should -BeOfType [pscustomobject]
        @($root.PreInvocation).Count | Should -Be 1
        @($root.PreToolUse).Count | Should -Be 1
        @($root.PreToolUse[0].hooks).Count | Should -Be 1
        @($root.Stop).Count | Should -Be 1
        $root.PreInvocation[0].command | Should -Match 'agent\.prompt\.submit'
        $root.Stop[0].command | Should -Match 'agent\.stop'
        $cmd = $root.PreToolUse[0].hooks[0].command
        $cmd | Should -Match 'agent\.tool\.starting'
        $cmd | Should -Match "\.WriteLine\('\{\}'\)"

        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter {
            $Object -like '*https://github.com/microsoft/intelligent-terminal/issues/1485*'
        }
    }

    It 'patches a literal JSON decision:ask payload' {
        $literal = @'
{
  "wt-agent-hooks": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "wtcli.exe agent-hook; [Console]::Out.WriteLine('{\"decision\":\"ask\"}'); exit 0"
          }
        ]
      }
    ]
  }
}
'@
        [IO.File]::WriteAllText($script:hooksPath, $literal, [Text.UTF8Encoding]::new($false))

        (Repair-AgyWtAgentHooks -Path $script:hooksPath) | Should -BeTrue
        $parsed = [IO.File]::ReadAllText($script:hooksPath) | ConvertFrom-Json
        $parsed.'wt-agent-hooks'.PreToolUse[0].hooks[0].command | Should -Match "\.WriteLine\('\{\}'\)"
    }

    It 'is idempotent and silent once patched' {
        $content = @'
{
  "wt-agent-hooks": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "powershell.exe -Command [Console]::Out.WriteLine(([char]123+[char]34+'decision'+[char]34+':'+[char]34+'ask'+[char]34+[char]125)); exit 0"
          }
        ]
      }
    ]
  }
}
'@
        [IO.File]::WriteAllText($script:hooksPath, $content, [Text.UTF8Encoding]::new($false))

        (Repair-AgyWtAgentHooks -Path $script:hooksPath) | Should -BeTrue
        $afterFirst = [IO.File]::ReadAllText($script:hooksPath)
        $stampFirst = [IO.File]::GetLastWriteTimeUtc($script:hooksPath)

        (Repair-AgyWtAgentHooks -Path $script:hooksPath) | Should -BeFalse
        [IO.File]::ReadAllText($script:hooksPath) | Should -BeExactly $afterFirst
        [IO.File]::GetLastWriteTimeUtc($script:hooksPath) | Should -Be $stampFirst
        Should -Invoke Write-Host -Times 1 -Exactly
    }

    It 'returns false silently when PreToolUse is absent (v0.1.4+ bundle)' {
        $content = '{"wt-agent-hooks":{"PreInvocation":[{"type":"command","command":"echo {}"}]}}'
        [IO.File]::WriteAllText($script:hooksPath, $content, [Text.UTF8Encoding]::new($false))

        (Repair-AgyWtAgentHooks -Path $script:hooksPath) | Should -BeFalse
        Should -Invoke Write-Host -Times 0 -Exactly
        Should -Invoke Write-Warning -Times 0 -Exactly
    }

    It 'returns false silently when hooks.json does not exist' {
        (Repair-AgyWtAgentHooks -Path $script:hooksPath) | Should -BeFalse
        Should -Invoke Write-Host -Times 0 -Exactly
        Should -Invoke Write-Warning -Times 0 -Exactly
    }

    It 'warns and returns false without throwing on malformed JSON' {
        [IO.File]::WriteAllText($script:hooksPath, '{not json', [Text.UTF8Encoding]::new($false))

        (Repair-AgyWtAgentHooks -Path $script:hooksPath) | Should -BeFalse
        Should -Invoke Write-Warning -Times 1 -Exactly
        Should -Invoke Write-Host -Times 0 -Exactly
    }
}

Describe 'agyd' {
    It 'invokes Repair-AgyWtAgentHooks before launching agy and forwards arguments cleanly' {
        $script:order = [Collections.Generic.List[string]]::new()
        $script:forwarded = $null
        Mock Get-Command { [pscustomobject]@{ Name = 'agy.exe' } } -ParameterFilter { $Name -eq 'agy' }
        Mock Repair-AgyWtAgentHooks {
            $script:order.Add('repair')
            return $true
        }
        function agy {
            $script:order.Add('agy')
            $script:forwarded = @($args)
        }

        $output = @(agyd 'Summarize the changed files' '--mode=plan')

        $output.Count | Should -Be 0
        @($script:order) | Should -Be @('repair', 'agy')
        @($script:forwarded) | Should -Be @('--dangerously-skip-permissions', 'Summarize the changed files', '--mode=plan')
    }
}
