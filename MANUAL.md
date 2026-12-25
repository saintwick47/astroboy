# Manual de uso — redosint

Guía práctica para operar la herramienta sin tener que recordar todos los
subcomandos.

## 1. Qué hace y qué perfiles usa

| Perfil | Emite tráfico | Uso |
|---|---|---|
| `ghost` | No | Captura/inventario pasivo. Sólo ve lo que otros hablan. |
| `shadow` | Sí | ARP scan, probes HTTP/CPE y módulos de auditoría. Detectable. |
| `operator` | Sí | Igual que shadow, para operaciones autorizadas explícitas. |

Regla: **no hay barrido activo indetectable**. GHOST no emite, pero no descubre
hosts callados; SHADOW descubre más y es detectable.

## 2. Defaults de este equipo

Se abren al iniciar la ventana:

| Campo | Default |
|---|---|
| Perfil | `ghost` |
| Vantage | `wire` |
| Interfaz | `enp6s0` |
| Monitor | `mon0` |
| DB | `data/redosint.db` |
| Segundos | `120` |
| Vantage barrido | `wire` |
| WiFi iface | `wlan0` |
| Canales | `1-13` |
| Hashcat / Diccionario | sin configurar |

Los defaults están en [config.py](redosint/config.py) y [gui.py](redosint/gui.py);
los ejemplos de la CLI usan los mismos valores salvo que se indique otra cosa.

## 3. Iniciar

```bash
cd /ruta/redosint
.venv/bin/python -m redosint
```

Si hay pantalla abre la ventana Tkinter. Sin pantalla abre el menú de texto; si
no hay TTY, muestra la ayuda.

Ayuda general:

```bash
.venv/bin/python -m redosint --help
```

Contexto de la interfaz sin escanear:

```bash
.venv/bin/python -m redosint red --iface enp6s0
.venv/bin/python -m redosint red --iface enp6s0 --json
```

`red` muestra tipo de enlace, MAC, IPv4/IPv6, prefijo, red, gateway, alcance
(privada/pública) y una nota de seguridad. No emite paquetes.

## 4. Flujo por la ventana (wire, GHOST)

1. Pestaña **Configuración**:
   - **Perfil**: `ghost`.
   - **Vantage**: `wire`.
   - **Interfaz**: `enp6s0`.
   - **Monitor**: dejar como está.
   - **Segundos**: `120`.
   - **Vantage barrido**: `wire`.
   - No tocar WiFi iface, Canales, Hashcat ni Diccionario para este flujo.
2. Pestaña **Qué hacer** → botón **Barrido**.
3. En la parte inferior, **Salida**, aparece primero el bloque `[red]` con el
   contexto y después el avance.
4. Al terminar, mirar la pestaña **Nodos** (o apretar **Refrescar**).
5. **Detener** corta una corrida en curso. Si Segundos es `0`, el barrido usa
   900 s.
6. Para ARP scan activo: marcar **ARP scan activo (--active)**, ajustar
   **ARP rate (pps)** (default 5; `0` = burst), y opcionalmente **Incluir
   gateway** / **MAC aleatoria**. El barrido activo no usa Segundos.

El botón **Barrido** es **pasivo por defecto**. Si marcás **ARP scan activo
(--active)** en Configuración, el perfil pasa a `ghost-arp` y el comando lleva
`--active`; podés ajustar **ARP rate (pps)**, **Incluir gateway** y **MAC
aleatoria**. Un perfil `ghost` explícito con activo es rechazado por el CLI.

## 5. Leer el resultado

Tabla **Nodos**:

- `host`: IP/MAC detectados, hostname, vendor y rol.
- `gateway`: marcado por la tabla de rutas, no por heurística de vendor.
- `ap`: BSSID/SSID de WiFi, con cifrado (`abierta`, `WEP`, `WPA`, `WPA2/3`).
- `client`: MAC de clientes observados (WiFi).
- `candidato`: gateway, CPE, AP o match de filtros/regex.

El gateway puede aparecer porque está en la tabla de rutas aunque no se haya
visto tráfico suyo; el host local puede aparecer por su propio mDNS/DHCP/ARP.
Un host que no habla no aparece en GHOST.

Evidencia:

- Cada sniffer con pcap habilitado escribe en `data/pcap/` (`0600`).
- `hosts`/`creds`/`bssid` guardan `pcap_file` y `frame_no` con política
  first-wins (conservan el primer frame que originó la fila).
- `Informe` genera HTML/JSON/CSV en `informes/`.
- **Firmar informe (SHA256)** agrega `manifest.sha256`; es integridad, no firma
  legal.

Log: `logs/redosint.log`; en la ventana, **Ver log**.

## 6. ARP scan activo (sólo terminal)

Requiere root y autorización; es detectable. Si se omite `--profile`, usa
`ghost-arp` (sólo ARP/ND). `--profile ghost` explícito se rechaza.

```bash
sudo .venv/bin/python -m redosint sweep \
  --active --vantage-type wire --iface enp6s0 \
  --arp-rate 5 --skip-gateway --mac-random \
  --max-hosts 1024 --timeout 2
```

- `--arp-rate`: ARP por segundo (default 5) en tandas con jitter del 50%; `0` = burst.
- `--skip-gateway`: no sondea el gateway (default); `--include-gateway` lo incluye.
- `--mac-random`: MAC aleatoria durante el scan (opt-in; cambia la MAC).
- `--max-hosts`: tope de objetivos (default 1024; el prefijo se capa a /24).
- `--timeout`: espera por tanda del scan.
- En GHOST el comando se rechaza con mensaje para usar shadow.
- No corre captura pasiva en paralelo.

Salida esperada al final:

```text
[sweep-active] perfil=ghost-arp prefijo=192.168.101.0/24 emitidos=... respondieron=... registrados=...
emision: arp
```

Con `--arp-rate 0` la última línea dice `emision: burst`.

Cada respuesta ARP se guarda en `hosts` con MAC, vendor y rol. El gateway se
marca por ruta default. No incluye mDNS/SSDP/SNMP/HTTP; esos probes son otro
lote.

## 7. Auditar el módem/CPE

Activo; emite HTTP y puede quedar en el access log del equipo.

En la ventana:

1. **Perfil** → `shadow`.
2. Pestaña **Filtros de barrido y sector** → **Host creds** → IP del gateway
   (por ejemplo `192.168.101.1`).
3. **Qué hacer** → **Auditar CPE**.

Por terminal:

```bash
sudo .venv/bin/python -m redosint cpe \
  --profile shadow --host 192.168.101.1
```

Por defecto consulta una ruta `/` y **no** prueba credenciales. La matriz de
credenciales por defecto es opt-in:

```bash
sudo .venv/bin/python -m redosint cpe \
  --profile shadow --host 192.168.101.1 --defaults
```

## 8. Otros comandos útiles (no necesarios la primera vez)

```bash
.venv/bin/python -m redosint status
.venv/bin/python -m redosint hosts
.venv/bin/python -m redosint hosts --json
.venv/bin/python -m redosint report --sign
.venv/bin/python -m redosint evidence --host 192.168.101.1 --print
.venv/bin/python -m redosint export-evidence --run 7
.venv/bin/python -m redosint red --iface enp6s0 --json
```

Comandos de WiFi (`sniff-wifi`, `sniff-all`, `monitor-*`) y módulos OSINT
(`sector`, `rdap`, `auditar`, `recover`) son ramas separadas; no hacen falta
para el trabajo inicial por cable.

## 9. Seguridad y límites

- En cableado no hay cifrado de capa 2; 802.1X/control de puerto no se infiere
  sin tráfico o gestión.
- En WiFi el cifrado (abierta/WEP/WPA/WPA2/3) sale de los beacons capturados;
  no se inventa antes de observar.
- GHOST pasivo: sin emisión, cobertura limitada a lo que hable o esté en la
  caché de vecinos (ARP/ND).
- SHADOW activo: ARP/HTTP, detectable, requiere autorización.
- No usar `poison`/`cpe`/`auditar`/`rdap` fuera del alcance autorizado.

## 10. Problemas frecuentes

- **“No hay nodos”**: en GHOST es esperable si nadie habla. Probar una ventana
  más larga, usar SPAN/mirror, o pasar a SHADOW activo autorizado.
- **“necesita root”**: usar `sudo` o lanzar la acción desde la GUI (usa
  `pkexec`).
- **Activo rechazado**: el perfil está en `ghost`; usar `--profile shadow` (o
  `operator`).
- **La ventana no toma los defaults nuevos**: cerrar y reabrir; una ventana en
  ejecución conserva los valores con los que arrancó.
- **No aparece el botón de ARP activo**: la ventana sólo hace barrido pasivo;
  el activo se hace por terminal.

Para el detalle de flags de cada comando: `.venv/bin/python -m redosint <comando> --help`.
