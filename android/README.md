# Mi-Chain Android (`VpnService` + Nodo Híbrido + Minero)

Aplicación nativa Android (Java 17, API 26–34) que convierte tu teléfono en un **nodo todo-en-uno** compatible con el protocolo exacto `p2p-chain/1` de los nodos Node.js:

- **VPN local sin root (`MiChainVpnService`)**: solo enruta el DNS (`10.255.255.2/32`) y la IP virtual del gateway `.chain` (`10.255.255.10/32`). El tráfico normal (WhatsApp, YouTube, Instagram, etc.) **no pasa por la VPN**.
- **Resolver DNS `.chain` + puente HTTP local (`TunTcpBridge`)**: cuando abres `http://web.chain` en Chrome del móvil, la VPN intercepta el DNS `*.chain`, lo verifica con pruebas Merkle contra las cabeceras sincronizadas, descarga/descifra los chunks AES-256-GCM en memoria y sirve la página en `sandbox` sin JavaScript.
- **Modo híbrido automático (`HybridModePolicy`)**:
  - En **batería o datos móviles**: **Modo Ligero** (solo cabeceras + DNS `.chain` + caché LRU/TTL, sin minar).
  - **Cargando + Wi-Fi**: **Modo Completo + Minero** (`2 tokens / 20 min`, dificultad `3`, bloque `headerVersion: 2`), y se detiene al instante si desconectas el cargador o sales de Wi-Fi.
- **Criptografía compatible con Node.js**: única dependencia `org.bouncycastle:bcprov-jdk18on:1.78.1` para paridad exacta `secp256k1` ECDSA SPKI/PKCS#8 DER + SHA-256 + AES-256-GCM (`android:allowBackup="false"`).

## Cómo compilar el APK

### Opción 1: GitHub Actions (sin instalar Android Studio)
El flujo `.github/workflows/android-apk.yml` compila automáticamente el APK en `ubuntu-latest` (JDK 17 + Gradle 8.7) y lo sube como artifact descargable `mi-chain-android-debug`.

### Opción 2: Local con Android Studio / SDK
```sh
cd android
gradle assembleDebug
# APK generado en: app/build/outputs/apk/debug/app-debug.apk
```

## Cómo conectar con tu PC desde datos móviles (4G/5G)
1. En PC y Android instala **Tailscale** (o expón un nodo bootstrap/relay con `wss://`).
2. En la app Android pega `ws://IP_TAILSCALE_PC:3001` (o el token `chain://...` de `GET /connect-info`), marca **"Permitir IPs privadas/Tailscale"** y pulsa **Conectar VPN + Nodo**.
3. Abre `http://web.chain` en Chrome (o `http://127.0.0.1:4001/` para ver el directorio local).
