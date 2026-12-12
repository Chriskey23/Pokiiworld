# Aniimo Offset Viewer

A small Windows-oriented CLI that inspects local game files and displays IL2CPP offsets that have already been dumped.

## Supported input

- `GameAssembly.dll` and `UnityPlayer.dll`
- `global-metadata.dat`
- `dump.cs` files produced by IL2CPP dump tools
- `il2cpp_dump.json`
- `*.offsets` files in `Name=0xHEX` format

## Run

```powershell
dotnet run --project tools/OffsetViewer -- "C:\Path\To\Aniimo"
```

The tool is read-only. It does not modify, decrypt, patch or inject any game files.
