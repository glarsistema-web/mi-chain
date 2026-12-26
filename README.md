# mi-chain

Prototipo funcional en Node.js (cero dependencias npm externas) de una blockchain P2P sobre IPv4 con almacenamiento distribuido cifrado (AES-256-GCM + chunks SHA-256), dominios virtuales `.chain` sin exponer IP, descubrimiento `PEER_EXCHANGE`, enrutamiento por relé, selección por latencia (RTT) y gateway visual local aislado (`/ver/:name`).

## Instalación rápida en un solo comando (sin instalar Node.js manualmente)

El instalador descarga los archivos necesarios y, si tu equipo no tiene **Node.js ≥ 20**, descarga automáticamente **Node.js LTS oficial** verificando su SHA-256. No requiere permisos de administrador y nunca sobrescribe tu wallet ni tu cadena al reinstalar.

### Windows (PowerShell)
```powershell
irm https://raw.githubusercontent.com/glarsistema-web/mi-chain/main/install.ps1 | iex
```

### Linux / macOS / Raspberry Pi
```sh
curl -fsSL https://raw.githubusercontent.com/glarsistema-web/mi-chain/main/install.sh | sh
```

*(Para conectarte a un nodo bootstrap específico, define `CHAIN_BOOTSTRAP` antes de ejecutar, y agrega `-Local` / `CHAIN_LOCAL=1` si usan red local o VPN privada tipo Tailscale/WireGuard.)*

Ejemplo en Windows con bootstrap:
```powershell
$env:CHAIN_BOOTSTRAP = "ws://IP_DEL_BOOTSTRAP:3001"
irm https://raw.githubusercontent.com/glarsistema-web/mi-chain/main/install.ps1 | iex
```

Ejemplo en Linux/macOS con bootstrap:
```sh
CHAIN_BOOTSTRAP="ws://IP_DEL_BOOTSTRAP:3001" sh -c "$(curl -fsSL https://raw.githubusercontent.com/glarsistema-web/mi-chain/main/install.sh)"
```

## Menú interactivo y comandos

Al finalizar la instalación, el nodo arranca silenciosamente en segundo plano con minería ligera continua (`--mine-loop --mine-interval-ms 3000`) y reconexión automática. Puedes abrir el menú en cualquier momento con `chain-menu`:

- **`1`** — Ver **clave privada** local (`chain-privada`). *Nunca la compartas ni la subas a Internet.*
- **`2`** — Ver **clave pública**, dirección wallet, `nodeId` y registrar/renombrar tu enlace **`.chain`** (`chain-publica` o `chain-publica mi-enlace.chain`).
- **`3`** — Ver y controlar el **proceso de minado** en vivo (`chain-minar`).
- **`4`** — Controlar el **servicio en segundo plano** e inicio automático al encender el equipo (`chain-servicio`).
- **`0`** — Salir del menú (el nodo sigue trabajando en segundo plano).

## Visor local aislado

La API y el visor solo escuchan en `127.0.0.1` (nunca se exponen a Internet):

- Estado del nodo: `http://127.0.0.1:4001/status`
- Peers y latencia RTT: `http://127.0.0.1:4001/peers`
- Visor aislado (CSP estricta + `sandbox` + `nosniff`): `http://127.0.0.1:4001/ver/mi-enlace.chain?key=CLAVE_HEX`

## Requisitos mínimos

- 1 vCPU, 256–512 MB de RAM (recomendado 1 GB) y ~100 MB de disco (+ espacio para archivos cifrados).
- Windows 10/11, Linux (Ubuntu/Debian), macOS o Raspberry Pi 3/4/5.

## Seguridad

- Tu `wallet.json`, `chain.json` y `profile-keys.json` se guardan localmente y están bloqueados en `.gitignore`.
- Este proyecto es un prototipo educativo/experimental: para exposición abierta a Internet se recomienda un nodo bootstrap VPS con TLS (`wss://`) o una VPN privada (Tailscale/WireGuard), manteniendo siempre el puerto API (`4001`) cerrado hacia el exterior.
