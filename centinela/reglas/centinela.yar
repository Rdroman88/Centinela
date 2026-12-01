// Reglas YARA de Centinela.
// Cada regla necesita meta: puntos (0-100) y descripcion (en español, para el usuario).

rule script_descarga_ejecuta
{
    meta:
        puntos = 30
        descripcion = "Script que descarga algo de internet y lo ejecuta: patrón típico de los 'downloaders'."
    strings:
        $d1 = "DownloadString" nocase
        $d2 = "DownloadFile" nocase
        $d3 = "Invoke-WebRequest" nocase
        $d4 = "URLDownloadToFile" nocase
        $d5 = "MSXML2.XMLHTTP" nocase
        $e1 = "Start-Process" nocase
        $e2 = "Invoke-Expression" nocase
        $e3 = "IEX" fullword nocase
        $e4 = "ShellExecute" nocase
        $e5 = "WScript.Shell" nocase
    condition:
        any of ($d*) and any of ($e*)
}

rule lnk_con_powershell
{
    meta:
        puntos = 40
        descripcion = "Acceso directo (.lnk) que lanza PowerShell o la consola: así se cuela mucho malware por correo."
    strings:
        $p1 = "powershell" nocase ascii wide
        $p2 = "cmd.exe" nocase ascii wide
        $p3 = "mshta" nocase ascii wide
    condition:
        uint32(0) == 0x0000004C and any of them
}

rule hta_con_script
{
    meta:
        puntos = 30
        descripcion = "Aplicación HTA con scripts: se ejecuta con permisos completos fuera del navegador."
    strings:
        $h = "<hta:application" nocase
        $s = "<script" nocase
    condition:
        $h and $s
}

rule office_dde
{
    meta:
        puntos = 35
        descripcion = "Usa DDE, un truco de Office para ejecutar comandos sin macros."
    strings:
        $a = "DDEAUTO" nocase
        $b = /\bDDE\s+"/ nocase
    condition:
        any of them
}
