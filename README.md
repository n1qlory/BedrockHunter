# BedrockHunter

A screenshare tool that looks for traces of Minecraft Bedrock cheat clients on Windows.

# U NEED THE PASSWORD TO USE THE SCANNER ITSELF WHICH IS PRIVATE.

## Run

Open PowerShell or CMD **as administrator** and run:

```
powershell -ExecutionPolicy Bypass -Command "Invoke-Expression (Invoke-RestMethod 'https://raw.githubusercontent.com/n1qlory/BedrockHunter/main/BedrockHunter.ps1')"
```

Then press **SCAN**.

## Detected clients

| Client | Type |
|---|---|
| Bubbly | Launcher (EXE) |
| Bubbly Clicker | EXE |
| Nitr0 | EXE |
| Citron Lite | EXE |
| Paid Citron | EXE |
| Citron Clicker | EXE |
| Citron Spoofer | EXE |
| Horion | Injector (EXE) |
| Nyx | Launcher (EXE) and DLL |
| Torio | EXE |

Detection was built from specific builds. New or repacked versions may not be caught.

## What it checks

- **BAM:** last run times, and the contents of programs still on disk.
- **Prefetch:** run history linked by name or client folder.
- **Files:** Downloads, Desktop, Temp, client folders, DLL paths seen in Explorer.

## Reading results

- A hit is a lead. Check the path, time and file before making a decision.
- **This boot: no** means the run was before the last restart.
- **deleted/moved** means the program is no longer at that path. It does not identify a client on its own.
- No results does not prove a PC is clean. Deleted files and manually mapped DLLs can be missed.

## Note

The script only reads from the PC. Tell the player what it does before running it.

Made by n1qlory ♥
