# RDPW-NG

**Escritorio remoto multisesión en Windows 10/11 — el mismo día que sale la build, no semanas después.**

[![CI](https://github.com/alvaro1-2/rdpw-ng/actions/workflows/ci.yml/badge.svg)](https://github.com/alvaro1-2/rdpw-ng/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/alvaro1-2/rdpw-ng)](https://github.com/alvaro1-2/rdpw-ng/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**[⬇ Descargar rdpw.exe](https://github.com/alvaro1-2/rdpw-ng/releases/latest)**

RDP Wrapper necesita una sección de INI escrita a mano para cada build de
`termsrv.dll`. Cuando Windows se actualiza, la sección deja de coincidir y la
multisesión muere en silencio: cada parche es un offset dentro de un binario
privado de Microsoft.

RDPW-NG reemplaza la espera por un **motor de derivación**: desensambla el
`termsrv.dll` que realmente está instalado, ubica los cuatro puntos de hook y
los campos de `CSLQuery`, **valida** cada parche, instala el wrapper y comprueba
en memoria que los parches quedaron aplicados. Si algo falla, hace rollback.

```powershell
rdpw detect
rdpw install
rdpw verify
```

## Características

- **Soporte automático de builds nuevas** — análisis con Capstone por firmas,
  sin esperar actualizaciones de INI.
- **Verificado, no supuesto** — cada parche se compara con los bytes esperados
  en el proceso vivo de TermService después de instalar.
- **Rollback automático** — se respalda el `ServiceDll` original y el INI.
- **Seguro por defecto** — no instala si un hook no se localiza con confianza;
  avisa por NLA y por red Pública; la regla de firewall se acota a la LAN.
- **Un comando por tarea** — `detect`, `derive`, `install`, `verify`, `doctor`,
  `user create`, `rollback`, `report`.
- **Chico** — solo biblioteca estándar + `capstone` y `pefile`.
- **Portable** — el workflow de release genera un único `rdpw.exe`.

## Cómo funciona

RDP Wrapper (`rdpwrap.dll`) engancha cuatro lugares de `termsrv.dll`:

| Hook | Función |
|---|---|
| `LocalOnly` | mantiene viva la consola local mientras corren sesiones RDP |
| `SingleUser` | anula el chequeo "¿es SKU server?" (`VerifyVersionInfoW`) |
| `DefPolicy` | devuelve políticas por defecto permisivas |
| `SLInit` | reemplaza `CSLQuery::Initialize` y fuerza los límites de sesión |

RDPW-NG encuentra esos sitios con firmas de bytes y validación a nivel de
instrucción, y deriva las ocho direcciones de `CSLQuery` desde los stores
globales del inicializador. Las builds ya validadas están fijadas en
`rdpw/data/known_builds.json` y se usan antes de derivar.

## Instalación

### Desde un release (recomendado)

Descargá `rdpw.exe` del último release y ejecutalo en un **PowerShell como
Administrador**:

```powershell
.\rdpw.exe detect
.\rdpw.exe install
```

### Desde el código

```powershell
py -m pip install -e .
rdpw detect
rdpw install
```

Requiere Windows 10/11 x64 y Python 3.10+.

## Uso

```powershell
rdpw detect                 # versión, hash, conocido/derivable
rdpw derive --out rdpwrap.ini
rdpw install --yes          # backup -> instalación -> verificación -> hardening
rdpw verify                 # chequeo de solo lectura
rdpw doctor                 # diagnóstico completo con sugerencias
rdpw user create Usuario2   # cuenta con contraseña aleatoria
rdpw rollback               # quita el wrapper y restaura el ServiceDll
rdpw report --out report.json
```

`rdpw install` descarga el paquete oficial de RDP Wrapper y verifica su SHA-256.
Para instalaciones sin Internet: `--zip ruta\RDPWrap-v1.6.2.zip`.

## Builds soportadas

El motor deriva cualquier build x64 cuyos patrones sigan coincidiendo. Entradas
verificadas:

| Build | Estado |
|---|---|
| `10.0.26100.10068` (Windows 11 26H2) | verificada en vivo: 3 sesiones simultáneas |
| `10.0.26100.9949` | verificada por desensamblado |

Si tu build no está listada, `rdpw derive` lo intenta. Si falla, abrí un issue
con la salida de `rdpw report`.

## Seguridad y licencias

RDPW-NG parchea **internals no documentados** de Windows y carga una DLL de
terceros dentro de `TermService`. Se entrega tal cual, sin garantía, para uso
de laboratorio y personal.

- Habilitar sesiones RDP concurrentes en una edición **cliente** de Windows no
  está licenciado por Microsoft. El uso comercial requiere Windows Server + CALs de RDS.
- Nunca expongas el puerto 3389 a Internet. Usá VPN o Tailscale.
- Las actualizaciones de Windows reemplazan `termsrv.dll`: corré `rdpw verify`
  después de cada actualización.

RDP Wrapper es (c) Stas'M Corp., Apache-2.0. Este proyecto no está afiliado a
Microsoft ni a los autores de RDP Wrapper.

## Contribuir

Ver [CONTRIBUTING.md](CONTRIBUTING.md). La contribución más útil es un
`rdpw report` de una build que el motor no pueda derivar.

## Licencia

MIT — ver [LICENSE](LICENSE). Componentes de terceros y aviso legal: [NOTICE](NOTICE).
