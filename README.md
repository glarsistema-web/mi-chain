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

*(Para conectarte a uno o varios nodos bootstrap, define `CHAIN_BOOTSTRAP`; agrega `-Local` / `CHAIN_LOCAL=1` en red local o VPN privada, y usa `-Profile mobile` / `CHAIN_PROFILE=mobile` o `-HybridMode light|full|auto` / `CHAIN_HYBRID_MODE` si quieres perfil móvil/ligero.)*

Ejemplo en Windows con bootstrap:
```powershell
$env:CHAIN_BOOTSTRAP = "ws://IP_DEL_BOOTSTRAP:3001"
irm https://raw.githubusercontent.com/glarsistema-web/mi-chain/main/install.ps1 | iex
```

Ejemplo en Linux/macOS con bootstrap:
```sh
CHAIN_BOOTSTRAP="ws://IP_DEL_BOOTSTRAP:3001" sh -c "$(curl -fsSL https://raw.githubusercontent.com/glarsistema-web/mi-chain/main/install.sh)"
```

## Reglas de red (por defecto)

- **Recompensa por bloque:** **`2` tokens** por bloque minado.
- **Intervalo mínimo entre bloques:** **20 minutos** (`1,200,000 ms`; el bloque `#1` tras el génesis puede minarse de inmediato para arrancar la red).
- **Gas por byte:** `gasPrice = 0.00001` con precisión exacta de 8 decimales (un bloque de `2` tokens alcanza para ~35 registros de dominio `.chain`).
- **Transacciones entre bloques:** si publicas o transfieres durante la espera de 20 minutos, la transacción entra al mempool (HTTP `202`), se difunde de inmediato a todos los peers y se confirma en el siguiente bloque.

## Menú interactivo y comandos

Al finalizar la instalación, el nodo arranca silenciosamente en segundo plano con minería ligera continua (`--block-interval-ms 1200000 --mine-interval-ms 1200000`) y reconexión automática. Puedes abrir el menú en cualquier momento con `chain-menu`:

- **`1`** — Ver **clave privada** local (`chain-privada`). *Nunca la compartas ni la subas a Internet.*
- **`2`** — Ver **clave pública**, dirección wallet, `nodeId` y publicar/actualizar tu enlace **`.chain`** público (`chain-publica mi-web.chain` o `chain-publica mi-web.chain --file mi-pagina.html`; agrega `--private` si quieres que requiera clave `?key=`).
- **`3`** — Ver y controlar el **proceso de minado** en vivo (`chain-minar`).
- **`4`** — Controlar el **servicio en segundo plano** e inicio automático al encender el equipo (`chain-servicio`).
- **`5`** — Ver el **directorio web local** (`http://127.0.0.1:4001/`) con las páginas `.chain` públicas de la red.
- **`6`** — Consultar y cambiar el **modo híbrido**, obtener el enlace **`--join` (`chain://...`)** y revisar el **buzón relay**.
- **`0`** — Salir del menú (el nodo sigue trabajando en segundo plano).

## Modos de operación híbridos (`pc` vs `mobile`, Ligero vs Completo/Minero)

El núcleo (`index.js`, `p2p.js`, `storage.js`, `blockchain.js`, `dns.js`) soporta operación dual mediante `--profile` (`pc` | `mobile`) y `--hybrid-mode` (`auto` | `light` | `full`):

| Perfil | Condición | Modo efectivo | Comportamiento |
| :--- | :--- | :--- | :--- |
| **`pc`** (por defecto) | Siempre (salvo `--hybrid-mode light`) | **`full`** | Minado continuo, almacenamiento permanente de bloques y chunks, relay P2P y puente NAT/CGNAT activos. |
| **`mobile`** | Con batería o datos móviles (`--charging false` o `--network cellular`) | **`light`** | Sincroniza **solo cabeceras** (`headers.json`, sin sobrescribir `chain.json`), resuelve dominios `.chain` vía pruebas Merkle (`RESOLVE_NAME`/`NAME_PROOF`), descarga fragmentos por menor RTT con validación SHA-256 y caché temporal LRU/TTL en memoria, y mantiene DNS local UDP + gateway de solo lectura. Bloquea minado y escrituras (`409 Conflict`). |
| **`mobile`** | **`--charging true` y `--network wifi`** | **`full`** | Habilita minado, almacenamiento completo y retransmisión P2P; al desconectar carga o Wi-Fi vuelve automáticamente a `light` deteniendo el minado al instante. |

### Ejemplos rápidos de arranque híbrido

```sh
# Nodo móvil en modo ligero diario con DNS local embebido (puerto efímero o --dns-port)
node index.js nodo --profile mobile --hybrid-mode auto --bootstrap ws://IP_BOOTSTRAP:3001

# Simular conexión a cargador + Wi-Fi en caliente vía API local (127.0.0.1:4001)
curl -X POST http://127.0.0.1:4001/mode -H "Content-Type: application/json" \
  -d '{"profile":"mobile","charging":true,"networkType":"wifi"}'
```

## Puente híbrido PC-relay (NAT/CGNAT) y conexiones fáciles

Los nodos `pc` (y móviles en modo `full`) actúan automáticamente como **relays cifrados** para nodos detrás de NAT o CGNAT:

- **`PEER_EXCHANGE` con atestación X25519 firmada:** cada nodo firma su clave pública X25519 con su clave ECDSA para evitar ataques MITM por parte de relays y anuncia qué pares son alcanzables vía `viaRelayNodeIds`.
- **Buzón de paso cifrado extremo a extremo (`onion.js` + `p2p.js`):** los mensajes y solicitudes de fragmentos/manifiestos/nombres (`RELAY_SEND`, `RELAY_DELIVER`, `RELAY_POLL`) van cifrados con X25519 + HKDF-SHA256 + AES-256-GCM y firmados con ECDSA. El relay nunca puede leer ni alterar el contenido, y retiene mensajes en cola con cuotas por par y TTL si el destinatario está temporalmente desconectado.
- **Conexión en un paso (`--bootstrap` / `--join`):**
  - Obtén el token compacto desde cualquier nodo PC activo: `GET http://127.0.0.1:4001/connect-info` (devuelve `endpoint`, `connectString` en formato `chain://...` y `bootstrapCommand`).
  - Conecta un nuevo nodo con `node index.js nodo --profile mobile --join "chain://..."` o dinámicamente con `POST /peers/connect` (`{"target":"chain://..."}`).
  - Envía y consulta mensajes cifrados vía relay con `POST /relay/send` y `GET /relay/mailbox?poll=true`.

## Portal web local y páginas `.chain` públicas vs privadas

La API y el visor solo escuchan en `127.0.0.1` (nunca se exponen a Internet):

- **Directorio web local (sin JavaScript, CSP estricta):** `http://127.0.0.1:4001/`
  - Muestra estado del nodo, latencia RTT de los peers (sin IPs), cuenta regresiva para el próximo bloque y la lista en vivo de páginas `.chain`.
- **Páginas `.chain` públicas (visibles entre todos los nodos sin exponer IPs):**
  - Se siguen cifrando con AES-256-GCM en chunks replicados por la red, y se abren directamente en `http://127.0.0.1:4001/ver/mi-web.chain` **sin pegar `?key=`**.
  - Renderizan en `sandbox` con CSP estricta (`script-src 'none'; connect-src 'none'; form-action 'none'`), evitando que una página ajena ejecute JS o acceda a tu PC.
- **Páginas `.chain` privadas (`--private`):**
  - Solo se abren con su clave secreta fuera de banda: `http://127.0.0.1:4001/ver/mi-doc.chain?key=CLAVE_HEX`.
- Estado JSON: `http://127.0.0.1:4001/status` | Peers RTT: `http://127.0.0.1:4001/peers`

## Gateways federados de solo lectura (acceso móvil sin punto único)

Cualquier nodo voluntario puede levantar un **gateway público de solo lectura** separado de la API privada (`4001`), y anunciarlo por P2P (`GATEWAY_EXCHANGE` firmado con ECDSA) para que **todos los nodos** descubran los gateways activos de la comunidad:

```sh
node index.js gateway \
  --port 3005 \
  --gateway-port 4002 \
  --gateway-domain systemgto.date \
  --public-gateway https://systemgto.date \
  --peers ws://IP_BOOTSTRAP:3001
```

- **Estrictamente solo lectura:** solo acepta `GET`/`HEAD` (`405` en escrituras), bloquea `/mine`, `/publish`, `/update-name`, `/transfer`, `/fetch`, `/status`, `/peers`, `/chain` y **rechaza páginas privadas (`403`)** sin aceptar `?key=`.
- **Traducción automática por subdominio:** con `--gateway-domain systemgto.date`, `https://web.systemgto.date` resuelve `web.chain` automáticamente (y `https://systemgto.date/` muestra el directorio de páginas públicas + los demás gateways federados activos).
- **Resolver DNS JSON:** `/dns` y `/dns/<nombre.chain>`, más `/health`.
- **Túnel HTTPS saliente (sin abrir puertos en tu router):** apunta el túnel **únicamente** al puerto del gateway (`4002`), nunca al puerto privado `4001`:
  ```sh
  cloudflared tunnel --url http://127.0.0.1:4002
  ```
- Si un gateway se apaga, las páginas `.chain` y los chunks siguen vivos en los nodos y cualquier visitante usa otro gateway federado de la lista.

## Túnel inverso propio (`tunnel.js`) y DNS `.chain` independiente (`dns.js`)

Sin depender de Cloudflare ni abrir puertos en routers domésticos:

### 1. Servidor relay del túnel propio (en cualquier VPS comunitario)
```sh
node index.js relay --host 0.0.0.0 --relay-port 4400 --relay-domain systemgto.date --tls-key privkey.pem --tls-cert fullchain.pem
```
*(En pruebas locales agrega `--local` y omite `--tls-key`/`--tls-cert`.)*

### 2. Nodo doméstico conectado hacia uno o varios relays (failover automático por RTT)
```sh
node index.js gateway \
  --port 3005 \
  --gateway-port 4002 \
  --gateway-domain systemgto.date \
  --tunnel-relays wss://relay1.ejemplo.com/tunnel,wss://relay2.ejemplo.org/tunnel \
  --peers ws://IP_BOOTSTRAP:3001
```
El túnel solo reenvía `GET`/`HEAD` hacia el gateway de solo lectura (`127.0.0.1:4002`), nunca a la API privada (`4001`), y bloquea `?key=`, escrituras y cabeceras maliciosas.

### 3. Servidor DNS UDP `.chain` independiente (RFC 1035)
```sh
# Leyendo chain.json local (solo lectura) o consultando gateways federados (--dns-sources)
node index.js dns --dns-port 5353 --gateway-ip 127.0.0.1 --dns-sources http://127.0.0.1:4002
```
- Registro **`A`**: devuelve la IP del gateway (nunca la IP del dueño del dominio).
- Registro **`TXT`**: devuelve `contentHash=<SHA256> block=<idx> public=<true|false>`.
- Dominios `.chain` inexistentes devuelven `NXDOMAIN` (sin fugas al DNS externo). Dominios que no son `.chain` devuelven `REFUSED` salvo que habilites `--upstream-dns 1.1.1.1:53`.

## Enrutamiento por cebolla (`onion.js`) y soporte IPv4/IPv6 dual-stack

- **`onion.js` (rotación de circuito y claves efímeras por petición):** los nodos intercambian su clave pública **X25519** firmada con ECDSA en `HELLO`/`PEER_EXCHANGE`. Cada llamada `p2p.onionRequest(...)` construye un circuito aleatorio de hasta **3 saltos** (`Entrada → Intermedio → Salida`) con claves efímeras independientes (`ECDH X25519` + `HKDF-SHA256` + `AES-256-GCM`) que se destruyen al terminar (*forward secrecy*), usando `hopId` distintos en cada salto para que ningún intermediario vea la ruta completa ni el origen.
- **Dual-stack IPv4/IPv6:** puedes iniciar `p2p` o `relay` con `--host ::` / `--relay-host ::` para aceptar conexiones IPv4 e IPv6 en el mismo puerto, y conectar con URLs `ws://[2001:db8::1]:3001` o `wss://[2001:db8::1]:4400/tunnel` (las IPv6 privadas/loopback siguen bloqueadas fuera de `--local`).

## Extensión de navegador `.chain` (`extension/`) y subdominios multinivel

Para escribir literalmente **`web.chain`**, **`blog.web.chain`** o **`a.b.web.chain`** en Chrome, Edge o Brave sin depender de `invglar.uk`, Cloudflare ni ningún dominio externo:

1. Abre **`chrome://extensions`** (o `edge://extensions`).
2. Activa **Modo de desarrollador**.
3. Pulsa **Cargar descomprimida** y selecciona la carpeta **`extension/`** de este repositorio.
4. Escribe `http://web.chain`, `http://blog.web.chain` o `chain web.chain` en la barra de direcciones (o usa el icono de la extensión para abrir dominios y gestionar tu lista de gateways federados con failover automático).

- **Seguridad:** las páginas `.chain` se renderizan dentro de `<iframe sandbox="">` (sin scripts, sin formularios, sin acceso a cookies ni a la extensión). Las claves privadas de lectura solo se aceptan en gateways `127.0.0.1`/`localhost`.
- **En móviles / equipos sin extensión:** usa **`node index.js dns --dns-port 53 --dns-host 0.0.0.0 --gateway-ip <IP_DEL_GATEWAY> --dns-sources http://<IP_DEL_GATEWAY>:4002`** y apunta el DNS manual del Wi-Fi a `<IP_DEL_GATEWAY>`. *(Nota: el "DNS privado" de Android exige DoT por puerto 853; el DNS manual de Wi-Fi usa UDP 53 estándar.)*
- **Resolución directa por cabecera `Host`:** tanto el gateway (`4002`), el relay (`tunnel.js`) y el visor local (`4001`, estrictamente solo lectura para bloquear ataques de *DNS rebinding*) resuelven directamente `Host: web.chain` y `Host: blog.web.chain`.

## Requisitos mínimos

- 1 vCPU, 256–512 MB de RAM (recomendado 1 GB) y ~100 MB de disco (+ espacio para archivos cifrados).
- Windows 10/11, Linux (Ubuntu/Debian), macOS o Raspberry Pi 3/4/5.

## Seguridad

- Tu `wallet.json`, `chain.json` y `profile-keys.json` se guardan localmente y están bloqueados en `.gitignore`.
- Este proyecto es un prototipo educativo/experimental: para exposición abierta a Internet se recomienda un nodo bootstrap VPS con TLS (`wss://`) o una VPN privada (Tailscale/WireGuard), manteniendo siempre el puerto API (`4001`) cerrado hacia el exterior.
